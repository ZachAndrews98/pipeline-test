#!/usr/bin/env python3
"""Publish a manifest's OAS contract to the Konnect API Catalog and (optionally) a Developer Portal.

Emits one extra Terraform root per (target, variant): build/<target>/catalog-<variant>/. It has its
own state, so catalog changes never touch the gateway roots. Resources:

  konnect_api                 catalog entry (labels carry api / api-major / env ... for the plan guard)
  konnect_api_specification   the contract (dereferenced; paths prefixed like the gateway route;
                              the external variant only carries `external_operations`)
  konnect_api_publication     one per portal in environments/<target>.yaml `catalog.portals.<int|ext>`

Manifest (OAS kind only):
  catalog:
    enabled: true            # default false: nothing is generated
    name: Legal Contracts    # default: the spec's info.title
    description: ...         # default: the spec's info.description
    publish: true            # false = catalog entry only
Environment (environments/<target>.yaml):
  catalog:
    portals:
      int: { id: <portal uuid>, visibility: private, auto_approve: false, auth_strategy_ids: [..] }
      ext: { ... }           # no entry for a variant = catalog entry without a portal publication

  catalog2tf.py --manifest M --target T --out build --config-revision SHA [--branch B]
"""
import argparse
import copy
import json
import sys

from common import (
    branch_slug, dump_json, load_env, load_manifest, load_spec, operations,
    service_name, target_variants, tf_label,
)
from oas2tf import tf_escape


def variant_spec(m, spec, variant, prefix, host):
    """Contract as consumers see it: gateway-prefixed paths, gateway host, variant's operations."""
    s = copy.deepcopy(spec)
    allowed = None
    if variant == "ext" and m.get("external_operations") is not None:
        allowed = set(m["external_operations"])
    paths = {}
    for p, item in s["paths"].items():
        item = dict(item)
        for meth in ("get", "put", "post", "delete", "patch", "head", "options"):
            if meth in item and allowed is not None and item[meth].get("operationId") not in allowed:
                del item[meth]
        if any(k in item for k in ("get", "put", "post", "delete", "patch", "head", "options")):
            paths[prefix + p] = item
    s["paths"] = paths
    s["servers"] = [{"url": f"https://{host}"}] if host else []
    return s


def build(m, target, variant, env, spec, revision, branch):
    cat = m.get("catalog") or {}
    slug = branch_slug(branch) if branch else None
    pre = f"/{m['api']}/v{m['major']}"
    prefix = f"/branch-{slug}{pre}" if slug else pre
    info = spec.get("info") or {}
    exposure = "internal" if variant == "int" else "external"
    host = (env.get("hostnames") or {}).get(variant)
    content = variant_spec(m, spec, variant, prefix, host)

    name = cat.get("name") or info.get("title") or m["api"]
    name = f"{name} v{m['major']} ({exposure})" + (f" [branch {slug}]" if slug else "")
    labels = {
        "api": m["api"], "api-major": f"v{m['major']}", "api-version": str(m["semver"]),
        "exposure": exposure, "owner": m["owner"], "lifecycle": m["lifecycle"],
        "env": target, "config-revision": revision, "managed-by": "oas-pipeline",
    }
    if slug:
        labels["branch"] = slug
    api_body = {
        "name": name,
        "slug": service_name(m, variant, slug),
        "version": str(m["semver"]),
        "labels": labels,
    }
    desc = cat.get("description") or info.get("description")
    if desc:
        api_body["description"] = desc.strip()
    res = {
        "konnect_api": {"api": api_body},
        "konnect_api_specification": {"spec": {
            "api_id": "${konnect_api.api.id}", "type": "oas3",
            "content": json.dumps(content, sort_keys=True)}},
    }
    portals = ((env.get("catalog") or {}).get("portals") or {}).get(variant)
    portals = [portals] if isinstance(portals, dict) else (portals or [])
    # Branch deployments are catalog-only: never publish a throwaway contract to a portal.
    if cat.get("publish", True) and not branch:
        for i, p in enumerate(portals):
            pid = p.get("id")
            if not pid:
                sys.exit(f"{target}: catalog.portals.{variant}[{i}] has no id")
            res.setdefault("konnect_api_publication", {})[f"pub_{tf_label(str(i))}_{tf_label(pid)}"] = {
                "api_id": "${konnect_api.api.id}", "portal_id": pid,
                "visibility": p.get("visibility", "private"),
                "auto_approve_registrations": bool(p.get("auto_approve", False)),
                "depends_on": ["konnect_api_specification.spec"],
            }
            if p.get("auth_strategy_ids"):      # the provider rejects an empty list
                res["konnect_api_publication"][next(reversed(res["konnect_api_publication"]))][
                    "auth_strategy_ids"] = p["auth_strategy_ids"]
    return tf_escape({
        "terraform": {
            "required_version": ">= 1.9",
            "required_providers": {"konnect": {"source": "kong/konnect", "version": "~> 3.19"}},
            "backend": {"local": {}},
        },
        "provider": {"konnect": {"server_url": env["konnect"]["server_url"]}},
        "resource": res,
        "output": {"catalog_api_name": {"value": name},
                   "published_portals": {"value": len(res.get("konnect_api_publication", {}))}},
    })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", default="build")
    ap.add_argument("--config-revision", required=True)
    ap.add_argument("--branch")
    a = ap.parse_args()

    m = load_manifest(a.manifest)
    if not (m.get("catalog") or {}).get("enabled", False):
        print(f"{m['api']}: catalog disabled, nothing to generate")
        return
    if m["kind"] != "oas":
        sys.exit(f"{a.manifest}: catalog publishing needs an OAS manifest (kind '{m['kind']}')")
    env = load_env(a.target)
    spec, _ = load_spec(m["_spec_path"])
    if a.branch and a.target != "dev":
        sys.exit("branch deployments are Dev-only (D-18)")
    for v in target_variants(a.target, m["exposure"]):
        doc = build(m, a.target, v, env, spec, a.config_revision, a.branch)
        base = f"{a.out}/{a.target}/catalog-{v}" + (f"-b-{branch_slug(a.branch)}" if a.branch else "")
        dump_json(f"{base}/main.tf.json", doc)
        dump_json(f"{base}/meta.json", {
            "api": m["api"], "major": m["major"], "variant": v, "kind": "catalog",
            "target": a.target, "config_revision": a.config_revision})
        print(f"generated {base}/main.tf.json "
              f"({len(doc['resource'].get('konnect_api_publication', {}))} portal publication(s))")


if __name__ == "__main__":
    main()
