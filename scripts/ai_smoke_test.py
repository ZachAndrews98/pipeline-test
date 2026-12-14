#!/usr/bin/env python3
"""Smoke tests for `kind: ai-gateway` manifests, run against each regional data plane.

Same CLI and secrets as smoke_test.py (TEST_CLIENT_ID/SECRET/SCOPE, WRONG_ISSUER_TOKEN).
  LLM routes : unauthenticated -> 401, invalid/wrong-issuer token -> 401, valid token is accepted
               (not 401/403/404). Set `smoke.llm_probe: true` in the manifest to also send one
               tiny real completion/embedding per route (costs tokens, off by default).
  MCP        : unauthenticated listener -> 401 with WWW-Authenticate, MCP `initialize` succeeds and
               `tools/list` returns every tool declared by the manifest's conversion-only servers.
  Isolation  : names not exposed on the external variant must not route (404).
"""
import argparse
import json
import os
import socket
import sys

import smoke_test as st
from common import load_env, load_manifest, target_variants

PROBES = {
    "llm/v1/chat": {"messages": [{"role": "user", "content": "ping"}], "max_tokens": 1},
    "llm/v1/completions": {"prompt": "ping", "max_tokens": 1},
    "llm/v1/embeddings": {"input": "ping"},
}
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-03-26", "capabilities": {},
    "clientInfo": {"name": "pipeline-smoke", "version": "1"}}}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}


def mcp_json(payload):
    """Body is JSON or an SSE stream (`data: {...}`); return the last JSON-RPC message."""
    payload = payload.strip()
    if payload.startswith("event:") or payload.startswith("data:"):
        datas = [l[5:].strip() for l in payload.splitlines() if l.startswith("data:")]
        payload = datas[-1] if datas else ""
    try:
        return json.loads(payload)
    except ValueError:
        return {}


def mcp_call(host, ip, path, token, body, session=None):
    # smoke_test.curl sends no extra headers; MCP needs Accept (+ the session id after initialize)
    import subprocess
    cmd = ["curl", "-sS", "-o", "-", "-D", "-", "--max-time", "30", "-X", "POST",
           "--resolve", f"{host}:443:{ip}", f"https://{host}{path}",
           "-H", f"Authorization: Bearer {token}", "-H", "Content-Type: application/json",
           "-H", "Accept: application/json, text/event-stream", "--data", json.dumps(body)]
    if session:
        cmd += ["-H", f"Mcp-Session-Id: {session}"]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    head, _, payload = out.partition("\r\n\r\n")
    lines = head.split("\r\n")
    status = int(lines[0].split()[1]) if lines and lines[0].startswith("HTTP") else 0
    hdrs = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
    return status, hdrs, mcp_json(payload)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--config-revision", required=True)
    ap.add_argument("--branch-prefix", default="")
    ap.add_argument("--rate-limit", action="store_true")   # accepted for CLI parity; not used
    ap.add_argument("--out", default="smoke-results.json")
    a = ap.parse_args()
    record = st.record

    m, env = load_manifest(a.manifest), load_env(a.target)
    prefix = f"{a.branch_prefix}/{m['api']}/v{m['major']}"
    token = st.get_token(env["smoke"]["token_url"])
    if not token:
        record("-", "acquire test token", False, "TEST_CLIENT_ID/SECRET not set")
    probe = bool((m.get("smoke") or {}).get("llm_probe"))
    ext = m.get("external") or {}
    mcp = m.get("mcp") or {}
    mpath = prefix + (mcp.get("path") or "/mcp")

    for v in target_variants(a.target, m["exposure"]):
        host = env["hostnames"][v]

        def exposed(kind, items):
            if v == "ext" and ext.get(kind) is not None:
                return [i for i in items if i["name"] in ext[kind]], \
                       [i for i in items if i["name"] not in ext[kind]]
            return items, []
        llm, llm_hidden = exposed("llm", (m.get("llm") or {}).get("routes") or [])
        servers, srv_hidden = exposed("mcp", mcp.get("servers") or [])
        conv = [s for s in servers if s.get("mode", "conversion-only") == "conversion-only"]
        for region in env["regions"]:
            rn, ip = f"{region['name']}/{v}", socket.gethostbyname(region["address"])

            for r in llm:
                path, tag = prefix + r["path"], f"llm:{r['name']}"
                s, _, _ = st.curl(host, ip, "POST", path)
                record(rn, f"{tag}: no token -> 401", s == 401, f"got {s}")
                s, _, _ = st.curl(host, ip, "POST", path, token="not.a.jwt")
                record(rn, f"{tag}: invalid token -> 401", s == 401, f"got {s}")
                if os.environ.get("WRONG_ISSUER_TOKEN"):
                    s, _, _ = st.curl(host, ip, "POST", path, token=os.environ["WRONG_ISSUER_TOKEN"])
                    record(rn, f"{tag}: wrong issuer -> 401", s == 401, f"got {s}")
                if not token:
                    continue
                body = PROBES.get(r["targets"][0]["route_type"], {}) if probe else {}
                s, h, _ = st.curl(host, ip, "POST", path, token=token, body=body)
                ok = (s == 200) if probe else s not in (401, 403, 404)
                record(rn, f"{tag}: valid token accepted", ok, f"got {s}")
                record(rn, f"{tag}: API-Version header", h.get("api-version") == str(m["semver"]),
                       f"got {h.get('api-version')}")
                record(rn, f"{tag}: config revision", h.get("x-config-revision") == a.config_revision,
                       f"got {h.get('x-config-revision')}")

            if conv:
                s, h, _ = st.curl(host, ip, "POST", mpath, body=INIT)
                record(rn, "mcp: no token -> 401", s == 401, f"got {s}")
                record(rn, "mcp: WWW-Authenticate challenge", "www-authenticate" in h)
                if token:
                    s, h, init = mcp_call(host, ip, mpath, token, INIT)
                    record(rn, "mcp: initialize", s == 200 and "result" in init, f"got {s}")
                    sess = h.get("mcp-session-id")
                    s, _, res = mcp_call(host, ip, mpath, token, LIST, sess)
                    have = {t.get("name") for t in (res.get("result") or {}).get("tools", [])}
                    want = {t["name"] for srv in conv for t in srv["tools"]}
                    record(rn, "mcp: tools/list has every manifest tool", s == 200 and want <= have,
                           f"missing {sorted(want - have)}" if want - have else "")
            for s_ in [x for x in servers if x.get("mode") == "passthrough-listener"]:
                p = f"{mpath}/{s_['name']}"
                s, _, _ = st.curl(host, ip, "POST", p, body=INIT)
                record(rn, f"mcp:{s_['name']}: no token -> 401", s == 401, f"got {s}")
                if token:
                    s, _, _ = st.curl(host, ip, "POST", p, token=token, body=INIT)
                    record(rn, f"mcp:{s_['name']}: valid token accepted", s not in (401, 403, 404),
                           f"got {s}")

            if token:   # 7.8 isolation
                for r in llm_hidden:
                    s, _, _ = st.curl(host, ip, "POST", prefix + r["path"], token=token, body={})
                    record(rn, f"isolation: llm:{r['name']} not routable on {v}", s == 404, f"got {s}")
                for s_ in srv_hidden:
                    if s_.get("mode") == "passthrough-listener":
                        s, _, _ = st.curl(host, ip, "POST", f"{mpath}/{s_['name']}", token=token, body=INIT)
                        record(rn, f"isolation: mcp:{s_['name']} not routable on {v}", s == 404, f"got {s}")

    results = st.results
    ok = all(r["ok"] for r in results)
    json.dump(results, open(a.out, "w"), indent=2)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write(f"### AI Gateway smoke tests: {m['api']} v{m['major']} on {a.target}\n\n"
                     f"{sum(r['ok'] for r in results)}/{len(results)} passed\n\n")
            for r in results:
                if not r["ok"]:
                    fh.write(f"- FAIL `{r['region']}` {r['test']} {r['detail']}\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
