#!/usr/bin/env python3
"""Convert an `ai-gateway` deployment manifest into Konnect Terraform JSON (legacy AI Gateway plugins).

Same contract as oas2tf.py (one Terraform root per target+variant, own state, same tags, same
CLI) but the source of truth is the manifest itself, not an OAS file:

  llm.routes[]  -> Route + ai-proxy | ai-proxy-advanced (+ per-Route openid-connect)
  mcp.servers[] -> ai-mcp-proxy:  conversion-only (REST -> MCP tools, own Service),
                                  passthrough-listener (remote MCP server, own Service + Route)
  mcp (listener) -> one listener Route: ai-mcp-oauth2 + ai-mcp-proxy (mode: listener) that
                   aggregates every conversion-only server sharing its server.tag

  ai2tf.py --manifest manifests/x.yaml --target dev --out build \
           --config-revision <git-sha> [--branch feature/foo]
"""
import argparse
import sys

from common import (
    branch_slug, dump_json, load_env, load_manifest, service_name, target_variants, tf_label,
)
from oas2tf import Builder

DEFAULT_LOGGING = {"log_statistics": True, "log_payloads": False}
LISTENER_METHODS = ["GET", "POST", "DELETE"]
# Conversion-only routes are only called by the listener; ai-mcp-oauth2 must not share their route.
PLACEHOLDER_UPSTREAM = {"protocol": "http", "host": "ai-placeholder.invalid", "port": 80, "path": None}


def mcp_server_tag(m, variant, slug):
    """Aggregation key: listener + conversion-only plugins that share it (per variant / branch)."""
    base = f"{m['api']}-v{m['major']}-{variant}"
    return f"{base}-b-{slug}" if slug else base


# The plugins default genai_category to text/generation, which the gateway rejects for other
# route types ("category 'text/generation' cannot be used with 'llm/v1/embeddings' route_type").
GENAI_CATEGORY = (
    ("llm/v1/embeddings", "text/embeddings"),
    ("audio/v1/audio/speech", "audio/speech"),
    ("audio/v1/audio/", "audio/transcription"),      # transcriptions + translations
    ("image/", "image/generation"),
    ("realtime/", "realtime/generation"),
    ("video/", "video/generation"),
)


def genai_category(route_type):
    for prefix, cat in GENAI_CATEGORY:
        if str(route_type or "").startswith(prefix):
            return cat
    return None     # llm/v1/chat, completions, ...: keep the text/generation default


def llm_plugin_config(route):
    """Plugin config for one LLM route (ai-proxy needs exactly one target, -advanced takes many)."""
    targets = []
    for t in route["targets"]:
        t = dict(t)
        t["logging"] = {**DEFAULT_LOGGING, **(t.get("logging") or {})}
        targets.append(t)
    if route.get("plugin", "ai-proxy-advanced") == "ai-proxy":
        cfg = dict(targets[0])
        cfg.pop("weight", None)
    else:
        cfg = {"targets": targets}
        if route.get("balancer"):
            cfg["balancer"] = route["balancer"]
    cats = {genai_category(t.get("route_type")) for t in route["targets"]}
    if len(cats) > 1:
        sys.exit(f"llm route '{route['name']}': targets mix route types of different categories")
    if cats != {None}:
        cfg["genai_category"] = cats.pop()
    if route.get("llm_format"):
        cfg["llm_format"] = route["llm_format"]
    cfg.update(route.get("config") or {})
    return cfg


class AIBuilder(Builder):
    def __init__(self, manifest, target, variant, env, revision, branch):
        super().__init__(manifest, target, variant, env, None, revision, branch)
        self.llm = manifest.get("llm") or {}
        self.mcp = manifest.get("mcp") or {}

    # ---- selection (external variant may expose a subset, like external_operations) ----------
    def _subset(self, items, key):
        ext = (self.m.get("external") or {}).get(key)
        if self.variant == "ext" and ext is not None:
            return [i for i in items if i["name"] in set(ext)]
        return items

    def llm_routes(self):
        return self._subset(self.llm.get("routes") or [], "llm")

    def mcp_servers(self):
        return self._subset(self.mcp.get("servers") or [], "mcp")

    # ---- shared pieces -------------------------------------------------------------------------
    def upstream(self, name=None):
        if name is None:
            return dict(PLACEHOLDER_UPSTREAM)   # LLM / listener Services: plugins pick the upstream
        up = ((self.tgt.get("mcp") or {}).get(name) or {}).get("upstream") or {}
        return up

    def service(self, label, name, up, extra_tags=()):
        proto = up.get("protocol", "https")
        body = {
            "name": name, "protocol": proto, "host": up["host"],
            "port": up.get("port", 443 if proto == "https" else 80),
            "tags": self.tags(),
            # LLM completions and MCP sessions are long-lived
            "connect_timeout": up.get("connect_timeout", 10000),
            "read_timeout": up.get("read_timeout", 300000),
            "write_timeout": up.get("write_timeout", 300000),
            "retries": up.get("retries", 2),
        }
        if proto == "https":
            body["tls_verify"] = up.get("tls_verify", True)
        if up.get("path"):
            body["path"] = up["path"]
        return self.add("konnect_gateway_service", label, body)

    def route(self, label, name, paths, methods, svc, strip_path=False):
        body = {"name": name, "protocols": ["https"], "methods": methods, "paths": paths,
                "strip_path": strip_path, "preserve_host": False,
                "service": {"id": svc}, "tags": self.tags()}
        host = (self.env.get("hostnames") or {}).get(self.variant)
        if host:
            body["hosts"] = [host]
        return self.add("konnect_gateway_route", label, body)

    def oidc(self, label, scope, route_def):
        ident = (self.env.get("identity") or {}).get(self.variant) or {}
        audience = (self.tgt.get("audience") or {}).get(self.variant)
        cfg = {
            "issuer": ident.get("issuer"), "auth_methods": ["bearer"],
            "bearer_token_param_type": ["header"],
            "verify_signature": True, "verify_claims": True,
            "audience_required": [audience] if audience else [],
            "audience_claim": ["aud"],
        }
        if route_def.get("scopes"):
            cfg.update({"scopes_required": route_def["scopes"], "scopes_claim": ["scp"]})
        if route_def.get("roles"):
            cfg.update({"roles_required": route_def["roles"], "roles_claim": ["roles"]})
        self.plugin("openid-connect", f"oidc_{label}", cfg, scope)

    def extra_plugins(self, label, scope, defs):
        for i, p in enumerate(defs or []):
            self.plugin(p["name"], f"{tf_label(p['name'])}_{label}_{i}", p.get("config") or {}, scope)

    # ---- build ---------------------------------------------------------------------------------
    def build(self):
        m, env = self.m, self.env
        pre = self.prefix
        svc = self.service("svc", self.svc_name, self.upstream())

        # Service-scoped baseline (same as the OAS builder: 4.9, 4.10)
        self.plugin("correlation-id", "correlation_id", {
            "header_name": (env.get("correlation_id") or {}).get("header_name", "X-Correlation-ID"),
            "generator": "uuid", "echo_downstream": True}, {"service": {"id": svc}})
        rl = dict(env.get("rate_limit") or {"minute": 600, "policy": "local"})
        rl.update((self.tgt.get("rate_limit") or {}).get(self.variant, {}))
        self.plugin("rate-limiting", "rate_limiting", rl, {"service": {"id": svc}})
        log = (env.get("logging") or {}).get("http_endpoint")
        if log:
            self.plugin("http-log", "http_log", {"http_endpoint": log, "method": "POST",
                        "content_type": "application/json"}, {"service": {"id": svc}})
        self.plugin("response-transformer", "resp_headers", {"add": {"headers": [
            f"API-Version:{m['semver']}", f"X-Config-Revision:{self.revision}"]}},
            {"service": {"id": svc}})

        # ---- LLM proxying -----------------------------------------------------------------------
        for r in self.llm_routes():
            label = tf_label(r["name"])
            overrides = ((self.tgt.get("llm") or {}).get(r["name"]) or {})
            if overrides.get("targets"):   # target-specific model / endpoint / credentials refs
                r = {**r, "targets": overrides["targets"]}
            rid = self.route(f"llm_{label}", f"{self.svc_name}-llm-{r['name']}",
                             [pre + r["path"]], r.get("methods") or ["POST"], svc)
            scope = {"route": {"id": rid}}
            self.oidc(f"llm_{label}", scope, r)
            self.plugin(r.get("plugin", "ai-proxy-advanced"), f"aiproxy_{label}",
                        llm_plugin_config(r), scope)
            self.extra_plugins(f"llm_{label}", scope, r.get("plugins"))

        # ---- MCP -------------------------------------------------------------------------------
        servers = self.mcp_servers()
        if self.mcp and servers:
            self.build_mcp(svc, servers)
        return self.document()

    def build_mcp(self, svc, servers):
        ident = (self.env.get("identity") or {}).get(self.variant) or {}
        audience = (self.tgt.get("audience") or {}).get(self.variant)
        tag = mcp_server_tag(self.m, self.variant, self.slug)
        pre = self.prefix
        logging = {**DEFAULT_LOGGING, **(self.mcp.get("logging") or {})}
        oauth = {
            "authorization_servers": [ident.get("issuer")],
            "resource": audience,
            "jwks_endpoint": ident.get("jwks_uri"),
            "jwks_cache_ttl": 3600, "cache_introspection": True, "ssl_verify": True,
        }
        if self.mcp.get("scopes"):
            oauth["scopes_supported"] = self.mcp["scopes"]

        def oauth_for(label, scope):
            self.plugin("ai-mcp-oauth2", f"mcp_oauth_{label}", dict(oauth), scope)

        # Aggregating listener: the single endpoint MCP clients connect to. Only needed when at
        # least one conversion-only server exists; passthrough servers have their own Route.
        if any(s.get("mode", "conversion-only") == "conversion-only" for s in servers):
            listener = self.route("mcp_listener", f"{self.svc_name}-mcp-listener",
                                  [pre + (self.mcp.get("path") or "/mcp")], LISTENER_METHODS, svc)
            lscope = {"route": {"id": listener}}
            oauth_for("listener", lscope)
            listener_cfg = {"mode": "listener", "logging": logging,
                            "server": {"tag": tag, "timeout": self.mcp.get("timeout", 10000),
                                       "session": self.mcp.get("session") or
                                       {"managed": True, "strategy": "client", "session_ttl": 86400,
                                        # client strategy encrypts the session id: secrets are mandatory
                                        "client": {"secrets": ["{vault://env/mcp_session_secret}"]}}}}
            listener_cfg.update(self.mcp.get("config") or {})
            self.plugin("ai-mcp-proxy", "mcp_listener", listener_cfg, lscope)
            self.extra_plugins("mcp_listener", lscope, self.mcp.get("plugins"))

        for s in servers:
            label, mode = tf_label(s["name"]), s.get("mode", "conversion-only")
            up = self.upstream(s["name"])
            ssvc = self.service(f"svc_mcp_{label}", f"{self.svc_name}-mcp-{s['name']}", up)
            if mode == "conversion-only":
                # Own Service + internal Route: ai-mcp-oauth2 may not share a Route with the listener
                rid = self.route(f"mcp_{label}", f"{self.svc_name}-mcp-{s['name']}",
                                 [f"{pre}/internal/mcp/{s['name']}"], ["POST"], ssvc, strip_path=True)
                # conversion-only takes no `server` block: the listener finds it through the
                # plugin's own entity tag (= the listener's server.tag)
                cfg = {"mode": "conversion-only", "logging": logging,
                       "tools": s.get("tools") or []}
                cfg.update(s.get("config") or {})
                self.plugin("ai-mcp-proxy", f"mcp_{label}", cfg, {"route": {"id": rid}})
                self.res["konnect_gateway_plugin_ai_mcp_proxy"][f"mcp_{label}"]["tags"].append(tag)
                self.extra_plugins(f"mcp_{label}", {"route": {"id": rid}}, s.get("plugins"))
            else:  # passthrough-listener: proxy a remote MCP server, authenticated like the listener
                rid = self.route(f"mcp_{label}", f"{self.svc_name}-mcp-{s['name']}",
                                 [f"{pre}{self.mcp.get('path') or '/mcp'}/{s['name']}"],
                                 LISTENER_METHODS, ssvc, strip_path=True)
                scope = {"route": {"id": rid}}
                oauth_for(label, scope)
                cfg = {"mode": "passthrough-listener", "logging": logging}
                cfg.update(s.get("config") or {})
                self.plugin("ai-mcp-proxy", f"mcp_{label}", cfg, scope)
                self.extra_plugins(f"mcp_{label}", scope, s.get("plugins"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", default="build")
    ap.add_argument("--config-revision", required=True)
    ap.add_argument("--branch")
    a = ap.parse_args()

    m = load_manifest(a.manifest)
    if m["kind"] != "ai-gateway":
        sys.exit(f"{a.manifest}: kind '{m['kind']}' is not 'ai-gateway' (use oas2tf.py)")
    env = load_env(a.target)
    variants = target_variants(a.target, m["exposure"])
    if not variants:
        sys.exit(f"{m['api']}: exposure '{m['exposure']}' has no variant on {a.target}")
    if a.branch and a.target != "dev":
        sys.exit("branch deployments are Dev-only (D-18)")
    for v in variants:
        doc = AIBuilder(m, a.target, v, env, a.config_revision, a.branch).build()
        base = f"{a.out}/{a.target}/{v}" + (f"-b-{branch_slug(a.branch)}" if a.branch else "")
        dump_json(f"{base}/main.tf.json", doc)
        dump_json(f"{base}/meta.json", {
            "api": m["api"], "major": m["major"], "semver": m["semver"], "variant": v,
            "kind": "ai-gateway", "target": a.target, "config_revision": a.config_revision,
            "state_key": f"{m['api']}-v{m['major']}/{a.target}/{v}" +
                         (f"-b-{branch_slug(a.branch)}" if a.branch else "") + ".tfstate"})
        print(f"generated {base}/main.tf.json "
              f"({len(doc['resource'].get('konnect_gateway_route', {}))} routes)")


if __name__ == "__main__":
    main()
