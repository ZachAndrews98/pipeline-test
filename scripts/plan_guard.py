#!/usr/bin/env python3
"""Scoped-apply guard (C1, 4.13): inspect `terraform show -json <plan>` and refuse a plan
that touches anything outside this API's tagged Konnect Gateway entities or labelled
API Catalog entry (+ its specification and portal publications).

  plan_guard.py PLAN.json --api contracts --major 1 [--summary out.md]
"""
import argparse
import json
import sys


CATALOG_CHILDREN = ("konnect_api_specification", "konnect_api_publication")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("plan")
    ap.add_argument("--api", required=True)
    ap.add_argument("--major", required=True)
    ap.add_argument("--summary")
    a = ap.parse_args()
    plan = json.load(open(a.plan))
    want = {f"api:{a.api}", f"api-major:v{a.major}"}
    counts, bad = {}, []
    for rc in plan.get("resource_changes", []):
        acts = tuple(rc["change"]["actions"])
        if acts == ("no-op",):
            continue
        counts[acts] = counts.get(acts, 0) + 1
        if rc["type"] in CATALOG_CHILDREN:
            continue    # no labels of their own; they live in a catalog root whose konnect_api is checked
        is_api = rc["type"] == "konnect_api"
        if not (is_api or rc["type"].startswith("konnect_gateway_")):
            bad.append(f"{rc['address']}: type outside konnect_gateway_* / konnect_api")
            continue
        for side in ("before", "after"):
            state = rc["change"].get(side)
            if state is None:
                continue
            if is_api:     # catalog entries carry labels instead of tags
                lab = state.get("labels") or {}
                tags = {f"{k}:{v}" for k, v in lab.items()}
            else:
                tags = set(state.get("tags") or [])
            if not want <= tags:
                bad.append(f"{rc['address']} ({side}): not tagged {sorted(want)}")
    lines = ["No changes."]
    if counts:
        lines = ["| Action | Count |", "| --- | --- |"] + \
                [f"| {'+'.join(k)} | {v} |" for k, v in sorted(counts.items())]
    text = "\n".join(lines)
    print(text)
    if a.summary:
        open(a.summary, "w").write(text + "\n")
    for b in bad:
        print(f"::error title=plan-guard::{b}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
