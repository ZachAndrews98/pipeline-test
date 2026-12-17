#!/usr/bin/env python3
"""Policy gates for `kind: ai-gateway` manifests. Same CLI as policy_check.py, so the workflow can
swap one for the other. Exits non-zero on any violation.

  pre-generation : manifest / environment / registry / EA approval checks
  post-generation: checks on the generated Terraform (pass --generated DIR)

  ai_policy_check.py --manifest M --target T [--generated build] [--branch B] [--rollback]
  ai_policy_check.py --manifest M --print-hashes     # value for policy/ea-approvals.yaml

Gate numbers follow policy_check.py. There is no OAS, so 5.5 checks the manifest against the
generated Routes, and 5.10 approves a hash of the manifest instead of spec + schema hashes.
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys

from common import (
    REQUIRED_TAGS, ROOT, SEMVER_RE, TARGETS, branch_slug, load_env, load_manifest, load_yaml,
    service_name, target_variants,
)
from ai2tf import LISTENER_METHODS
from policy_check import IDP_ISSUER, LOGGING_TELEMETRY, PLACEHOLDER_HOSTS, REQUIRED_PLUGINS

PLUGIN_PREFIX = "konnect_gateway_plugin_"
LLM_PLUGINS = {"ai-proxy", "ai-proxy-advanced"}
MCP_MODES = {"conversion-only", "passthrough-listener"}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]*$")
SECRET_KEYS = re.compile(
    r"^(header_value|param_value|api_key|aws_secret_access_key|aws_access_key_id|"
    r"gcp_service_account_json|azure_client_secret|client_secret|key|password|token)$", re.I)
VAULT_OK = re.compile(r"^((Bearer|Basic) )?\{vault://[^}]+\}$")
# Everything the EA approves; per-target audience / MCP upstream hosts and the compatibility
# record are environment parameters and do not invalidate an approval.
NOT_APPROVED = ("compatibility",)


def approval_hash(m):
    doc = {k: v for k, v in m.items() if not k.startswith("_") and k not in NOT_APPROVED}
    doc["targets"] = {
        t: {k: v for k, v in (body or {}).items() if k not in ("audience", "mcp")} |
           ({"llm": body["llm"]} if body and "llm" in body else {})
        for t, body in (m.get("targets") or {}).items()}
    blob = json.dumps(doc, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def names(items):
    return [i.get("name") for i in items or []]


def pre_checks(m, target, env, a, fail):
    api = m.get("api")
    for k in ("api", "domain", "major", "semver", "exposure", "owner", "lifecycle", "backend"):
        if k not in m:
            fail("manifest", f"missing field '{k}'")
    if "semver" not in m or "major" not in m:
        return
    if m.get("spec"):
        fail("manifest", "kind 'ai-gateway' is self-describing; remove 'spec'")
    if not SEMVER_RE.match(str(m["semver"])):
        fail("manifest", f"semver '{m['semver']}' is not valid semver")
    elif int(str(m["semver"]).split(".")[0]) != int(m["major"]):
        fail("5.5", f"semver major {m['semver']} != manifest major v{m['major']}")
    if m["exposure"] not in ("internal", "external", "both"):
        fail("manifest", f"exposure '{m['exposure']}' invalid")
    if (m.get("backend") or {}).get("mode") != "live":
        fail("manifest", "backend.mode must be 'live' for ai-gateway manifests (no mocking)")
    if a.branch and target != "dev":
        fail("D-18", "branch deployments are Dev-only")

    variants = target_variants(target, m["exposure"])
    if not variants:
        fail("5.7", f"target {target} is not allowed for exposure '{m['exposure']}'")

    # --- manifest content ------------------------------------------------------------------
    llm_routes = (m.get("llm") or {}).get("routes") or []
    mcp = m.get("mcp") or {}
    servers = mcp.get("servers") or []
    if not llm_routes and not servers:
        fail("manifest", "define at least one llm.routes[] or mcp.servers[] entry")
    for kind, items in (("llm route", llm_routes), ("mcp server", servers)):
        ns = names(items)
        for n in ns:
            if not n or not NAME_RE.match(str(n)):
                fail("5.1", f"{kind} name {n!r} must match {NAME_RE.pattern}")
        for d in {n for n in ns if ns.count(n) > 1}:
            fail("5.5", f"duplicate {kind} name '{d}'")
    paths = [r.get("path") for r in llm_routes]
    for r in llm_routes:
        n = r.get("name")
        if not PATH_RE.match(str(r.get("path", ""))):
            fail("5.5", f"llm route '{n}': path must start with '/'")
        if r.get("plugin", "ai-proxy-advanced") not in LLM_PLUGINS:
            fail("5.3", f"llm route '{n}': plugin must be one of {sorted(LLM_PLUGINS)}")
        ts = r.get("targets") or []
        if not ts:
            fail("manifest", f"llm route '{n}': no targets")
        if r.get("plugin") == "ai-proxy" and len(ts) != 1:
            fail("manifest", f"llm route '{n}': ai-proxy takes exactly one target (use ai-proxy-advanced)")
        for t in ts:
            if not (t.get("model") or {}).get("provider") or not t.get("route_type"):
                fail("manifest", f"llm route '{n}': every target needs route_type and model.provider")
    if mcp:
        mpath = mcp.get("path") or "/mcp"
        if not PATH_RE.match(mpath):
            fail("5.5", "mcp.path must start with '/'")
        if mpath in paths or any(p.startswith(mpath + "/") for p in paths if p):
            fail("5.9", f"mcp.path '{mpath}' collides with an llm route path")
    for s in servers:
        n, mode = s.get("name"), s.get("mode", "conversion-only")
        if mode not in MCP_MODES:
            fail("manifest", f"mcp server '{n}': mode must be one of {sorted(MCP_MODES)}")
        if mode == "conversion-only" and not s.get("tools"):
            fail("manifest", f"mcp server '{n}': conversion-only needs tools[]")
        if mode == "conversion-only":
            tn = names(s.get("tools"))
            for t in s.get("tools") or []:
                if not (t.get("name") and t.get("method") and t.get("path")):
                    fail("manifest", f"mcp server '{n}': tool needs name, method and path")
            for d in {x for x in tn if tn.count(x) > 1}:
                fail("5.5", f"mcp server '{n}': duplicate tool '{d}'")
    ext = m.get("external") or {}
    for key, known in (("llm", names(llm_routes)), ("mcp", names(servers))):
        for n in set(ext.get(key) or []) - set(known):
            fail("5.5", f"external.{key} lists unknown name '{n}'")

    # --- 5.8 prod hygiene ------------------------------------------------------------------
    tgt = (m.get("targets") or {}).get(target)
    if tgt is None:
        fail("4.11", f"manifest.targets.{target} missing (audience/upstream are target-specific)")
        tgt = {}
    for v in variants:
        if not (tgt.get("audience") or {}).get(v):
            fail("4.11", f"targets.{target}.audience.{v} missing")
    for s in servers:
        up = (((tgt.get("mcp") or {}).get(s.get("name")) or {}).get("upstream") or {})
        if not up.get("host"):
            fail("4.11", f"targets.{target}.mcp.{s.get('name')}.upstream.host missing")
        elif target.startswith("prod") and PLACEHOLDER_HOSTS.search(str(up["host"])):
            fail("5.8", f"placeholder upstream host '{up['host']}' on {target}")

    # --- 5.6 IdP per variant (+ JWKS for ai-mcp-oauth2) -----------------------------------
    ident = env.get("identity") or {}
    for v in variants:
        cfg = ident.get(v)
        if not isinstance(cfg, dict):
            fail("5.6", f"{target}: no identity provider configured for variant '{v}'")
            continue
        want_type, pat = IDP_ISSUER[v]
        if cfg.get("type") != want_type or not pat.match(str(cfg.get("issuer", ""))):
            fail("5.6", f"{target}/{v}: issuer must be {want_type} (got {cfg.get('type')} {cfg.get('issuer')})")
        if servers and not cfg.get("jwks_uri"):
            fail("5.6", f"environments/{target}.yaml identity.{v}.jwks_uri is required for MCP (ai-mcp-oauth2)")
    if "int" in variants and "ext" in variants and \
            (ident.get("int") or {}).get("issuer") == (ident.get("ext") or {}).get("issuer"):
        fail("5.6", "internal and external variants share one issuer")

    # --- 5.9 registry -----------------------------------------------------------------------
    reg = load_yaml(ROOT / "policy" / "ownership-registry.yaml").get("apis") or []
    mine = f"/{api}/v{m['major']}"
    entry = next((r for r in reg if r["api"] == api and int(r["major"]) == int(m["major"])), None)
    if not entry:
        fail("5.9", f"{api} v{m['major']} is not in policy/ownership-registry.yaml")
    else:
        if entry["owner"] != m.get("owner"):
            fail("5.9", f"manifest owner '{m.get('owner')}' != registry owner '{entry['owner']}'")
        if entry["path_prefix"] != mine:
            fail("5.9", f"registry path_prefix '{entry['path_prefix']}' != '{mine}'")
    for r in reg:
        if (r["api"], int(r["major"])) == (api, int(m["major"])):
            continue
        p = r["path_prefix"].rstrip("/") + "/"
        if (mine + "/").startswith(p) or p.startswith(mine + "/"):
            fail("5.9", f"path prefix {mine} overlaps {r['path_prefix']} owned by {r['owner']}")
    hosts = [h for h in (env.get("hostnames") or {}).values() if h]
    if len(hosts) != len(set(hosts)):
        fail("5.9", "internal and external hostnames must differ")

    # --- 5.10 EA approval of this exact manifest -------------------------------------------
    h = approval_hash(m)
    approvals = (load_yaml(ROOT / "policy" / "ea-approvals.yaml") or {}).get("approvals") or []
    if not any(x.get("api") == api and int(x.get("major", -1)) == int(m["major"]) and
               x.get("manifest_sha256") == h for x in approvals):
        fail("5.10", f"no EA approval matches this exact manifest (manifest_sha256 {h[:12]}); "
                     "missing or stale")

    # --- 5.11 classification: no OAS to diff, so a human determination is required on a major bump
    if a.rollback:
        print("note: --rollback set; change classification skipped (restoring approved state)")


def post_checks(m, target, env, a, fail):
    allow = set((load_yaml(ROOT / "policy" / "plugin-allowlist.yaml") or {}).get("plugins") or [])
    glob = set(env.get("global_plugins") or [])
    for g in glob - allow:
        fail("5.3", f"{target}: global plugin '{g}' is not on the allow-list")
    slug = branch_slug(a.branch) if a.branch else None
    prefix = f"/branch-{slug}/{m['api']}/v{m['major']}" if slug else f"/{m['api']}/v{m['major']}"
    for v in target_variants(target, m["exposure"]):
        d = pathlib.Path(a.generated) / target / (f"{v}-b-{slug}" if slug else v)
        f = d / "main.tf.json"
        if not f.exists():
            fail("gen", f"{f} not generated")
            continue
        res = json.loads(f.read_text())["resource"]
        ctx = f"{target}/{v}"
        svc_name = service_name(m, v, slug)

        # 5.1 naming + tags
        svcs = res.get("konnect_gateway_service", {})
        for body in svcs.values():
            if not re.fullmatch(re.escape(svc_name) + r"(-mcp-[a-z0-9_-]+)?", body["name"]):
                fail("5.1", f"{ctx}: Service '{body['name']}' not '{svc_name}[-mcp-<server>]'")
        if not any(b["name"] == svc_name for b in svcs.values()):
            fail("5.1", f"{ctx}: expected a Service named '{svc_name}'")
        want_tags = {
            "api": m["api"], "api-major": f"v{m['major']}", "api-version": str(m["semver"]),
            "exposure": "internal" if v == "int" else "external", "owner": m["owner"],
            "lifecycle": m["lifecycle"], "env": target, "backend": "live"}
        for rtype, items in res.items():
            for label, body in items.items():
                tags = dict(t.split(":", 1) for t in body.get("tags", []) if ":" in t)
                for k in REQUIRED_TAGS:
                    if tags.get(k) != want_tags[k]:
                        fail("5.1", f"{ctx}: {rtype}.{label} tag {k}={tags.get(k)!r}, expected {want_tags[k]!r}")
                if "config-revision" not in tags:
                    fail("5.1", f"{ctx}: {rtype}.{label} missing config-revision tag (4.16)")
                if rtype == "konnect_gateway_route" and not body["name"].startswith(svc_name + "-"):
                    fail("5.1", f"{ctx}: Route name '{body['name']}' not prefixed '{svc_name}-'")

        # plugin inventory
        by_route, svc_plugins, all_names = {}, set(), set()
        for rtype, items in res.items():
            if not rtype.startswith(PLUGIN_PREFIX):
                continue
            name = rtype[len(PLUGIN_PREFIX):].replace("_", "-")
            all_names.add(name)
            for body in items.values():
                if "route" in body:
                    by_route.setdefault(body["route"]["id"], []).append((name, body))
                elif "service" in body:
                    svc_plugins.add(name)
        for n in all_names - allow:
            fail("5.3", f"{ctx}: plugin '{n}' is not on the allow-list")
        effective = svc_plugins | glob
        for n in REQUIRED_PLUGINS - effective:
            fail("5.2", f"{ctx}: required plugin '{n}' missing (not at service level or global)")
        if not (effective & LOGGING_TELEMETRY):
            fail("5.2", f"{ctx}: no logging/telemetry plugin (service-level or global)")

        # 5.2 auth + proxy plugin on every Route; conversion-only Routes are internal-only
        routes = res.get("konnect_gateway_route", {})
        for rlabel, rbody in routes.items():
            rid = f"${{konnect_gateway_route.{rlabel}.id}}"
            plugs = by_route.get(rid, [])
            pnames = {n for n, _ in plugs}
            conversion_only = any(n == "ai-mcp-proxy" and b["config"].get("mode") == "conversion-only"
                                  for n, b in plugs)
            internal = conversion_only and "/internal/mcp/" in rbody["paths"][0]
            if conversion_only and not internal:
                fail("5.2", f"{ctx}: {rbody['name']} is conversion-only but not under /internal/mcp/")
            if not internal:
                if not (pnames & {"openid-connect", "ai-mcp-oauth2"}):
                    fail("5.2", f"{ctx}: Route {rbody['name']} has no openid-connect / ai-mcp-oauth2")
                if not (pnames & {"ai-proxy", "ai-proxy-advanced", "ai-mcp-proxy"}):
                    fail("5.5", f"{ctx}: Route {rbody['name']} has no AI proxy plugin")
            if "ai-mcp-oauth2" in pnames and any(
                    n == "ai-mcp-proxy" and b["config"].get("mode") == "conversion-only" for n, b in plugs):
                fail("5.2", f"{ctx}: {rbody['name']} combines ai-mcp-oauth2 with conversion-only ai-mcp-proxy")
            for n, b in plugs:
                cfg = b["config"]
                if n == "openid-connect":  # 5.6 / audience
                    if not IDP_ISSUER[v][1].match(str(cfg.get("issuer", ""))):
                        fail("5.6", f"{ctx}: {rbody['name']} issuer {cfg.get('issuer')} wrong for variant")
                    if not cfg.get("audience_required"):
                        fail("5.2", f"{ctx}: {rbody['name']} has no audience check")
                if n == "ai-mcp-oauth2":
                    if not IDP_ISSUER[v][1].match(str((cfg.get("authorization_servers") or [""])[0])):
                        fail("5.6", f"{ctx}: {rbody['name']} authorization server wrong for variant")
                    if not cfg.get("resource") or not cfg.get("jwks_endpoint"):
                        fail("5.2", f"{ctx}: {rbody['name']} ai-mcp-oauth2 needs resource and jwks_endpoint")
        # a listener's tag must match at least one conversion-only tag (and vice versa)
        tags_by_mode = {}
        for items in by_route.values():
            for n, b in items:
                if n == "ai-mcp-proxy":
                    tag = (b["config"].get("server") or {}).get("tag")
                    if b["config"]["mode"] == "conversion-only":
                        # tagged through the plugin's entity tags (no server block in this mode)
                        tags_by_mode.setdefault("conversion-only", set()).update(b.get("tags") or [])
                    else:
                        tags_by_mode.setdefault(b["config"]["mode"], set()).add(tag)
        if tags_by_mode.get("listener") and not (tags_by_mode["listener"] & tags_by_mode.get("conversion-only", set())):
            fail("5.5", f"{ctx}: MCP listener aggregates no conversion-only server (server.tag mismatch)")

        # prod: no payload logging (sensitive data), no placeholder upstreams
        if target.startswith("prod"):
            for rtype, items in res.items():
                for label, body in items.items():
                    txt = json.dumps(body.get("config", {}))
                    if re.search(r'"log_payloads": true', txt):
                        fail("5.4", f"{ctx}: {rtype}.{label} enables log_payloads on {target}")
            if any(PLACEHOLDER_HOSTS.search(s["host"]) and not s["host"].startswith("ai-placeholder")
                   for s in svcs.values()):
                fail("5.8", f"{ctx}: placeholder upstream host in generated production config")

        # 5.4 plaintext secrets: provider credentials must be vault references
        def scan(node, path=()):
            if isinstance(node, dict):
                for k, val in node.items():
                    if isinstance(val, str) and SECRET_KEYS.match(k) and val and \
                            not VAULT_OK.match(val) and not val.startswith("${"):
                        fail("5.4", f"{ctx}: possible plaintext secret at {'.'.join(path + (k,))}; "
                                    "use a {vault://...} reference")
                    else:
                        scan(val, path + (k,))
            elif isinstance(node, list):
                for i, val in enumerate(node):
                    scan(val, path + (str(i),))
        scan(res)

        # 5.5 generated Routes == manifest
        want = set()
        llm = [r for r in (m.get("llm") or {}).get("routes") or []]
        mcp = m.get("mcp") or {}
        ext = m.get("external") or {}
        if v == "ext":
            llm = [r for r in llm if ext.get("llm") is None or r["name"] in ext["llm"]]
        servers = [s for s in mcp.get("servers") or []
                   if v != "ext" or ext.get("mcp") is None or s["name"] in ext["mcp"]]
        for r in llm:
            want.add((tuple(r.get("methods") or ["POST"]), prefix + r["path"]))
        mpath = prefix + (mcp.get("path") or "/mcp")
        if any(s.get("mode", "conversion-only") == "conversion-only" for s in servers):
            want.add((tuple(LISTENER_METHODS), mpath))
        for s in servers:
            if s.get("mode", "conversion-only") == "conversion-only":
                want.add((("POST",), f"{prefix}/internal/mcp/{s['name']}"))
            else:
                want.add((tuple(LISTENER_METHODS), f"{mpath}/{s['name']}"))
        got = [(tuple(b["methods"]), p) for b in routes.values() for p in b["paths"]]
        for x in want - set(got):
            fail("5.5", f"{ctx}: manifest entry {'/'.join(x[0])} {x[1]} has no Route")
        for x in set(got) - want:
            fail("5.5", f"{ctx}: Route {'/'.join(x[0])} {x[1]} is not in the manifest")
        if len(got) != len(set(got)):
            fail("5.5", f"{ctx}: duplicate Routes")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--target", choices=TARGETS)
    ap.add_argument("--generated")
    ap.add_argument("--branch")
    ap.add_argument("--rollback", action="store_true")
    ap.add_argument("--print-hashes", action="store_true")
    # accepted (and ignored) so the workflow can pass the same arguments to either checker
    for flag in ("--prev-spec", "--oasdiff-breaking", "--oasdiff-changes"):
        ap.add_argument(flag)
    a = ap.parse_args()

    m = load_manifest(a.manifest)
    if m["kind"] != "ai-gateway":
        sys.exit(f"{a.manifest}: kind '{m['kind']}' is not 'ai-gateway' (use policy_check.py)")
    if a.print_hashes:
        print(f"- api: {m['api']}\n  major: {m['major']}\n  manifest_sha256: {approval_hash(m)}\n"
              f"  approved_by: <EA reviewer>\n  ticket: <ref>")
        return
    if not a.target:
        sys.exit("--target is required")
    env = load_env(a.target)
    problems = []
    fail = lambda rule, msg: problems.append((rule, msg))
    pre_checks(m, a.target, env, a, fail)
    if a.generated and not problems:
        post_checks(m, a.target, env, a, fail)
    for rule, msg in problems:
        print(f"::error title=policy {rule}::{m['api']} v{m['major']} -> {a.target}: {msg}")
    print(f"policy: {len(problems)} violation(s) for {m['api']} v{m['major']} -> {a.target}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
