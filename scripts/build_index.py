#!/usr/bin/env python3
"""Build index.json (machine-readable list of published SOS reports). Needs PyYAML.

Usage:
    python3 scripts/build_index.py           # write index.json at the repo root
    python3 scripts/build_index.py --check   # exit 1 if index.json is missing or out of date

Output is deterministic: reports sorted by id, no timestamps.
"""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("error: PyYAML is required (pip install pyyaml)")

ROOT = Path(__file__).resolve().parent.parent
PACT_REPO = "sos-pact/sos-pact"
URL_BASE = f"https://github.com/{PACT_REPO}/blob/main/reports"


def _s(v):
    return v.isoformat() if isinstance(v, date) else v


def _detect(det) -> dict:
    out = {}
    for k in ("applies_if_any", "affected_if_any"):
        if det.get(k):
            out[k] = [json.loads(json.dumps(x, default=str)) for x in det[k]]
    return out


def entry(d: dict) -> dict:
    a = d.get("affected") or {}
    rid = d["id"]
    e = {
        "id": rid,
        "title": d["title"],
        "kind": d["kind"],
        "dates": {"public": _s(d["dates"]["public"])},
        "affected": {
            "stacks": list(a.get("stacks") or []),
            "packages": [
                {"ecosystem": p["ecosystem"], "name": p["name"], "ranges": [str(r) for r in (p.get("ranges") or [])]}
                for p in (a.get("packages") or [])
            ],
            "services": list(a.get("services") or []),
        },
        "how_to_check": list(d["how_to_check"]),
        "fix": list(d["fix"]),
        "tags": list(d.get("tags") or []),
        "url": f"{URL_BASE}/{rid.split('-')[1]}/{rid}.yaml",
    }
    if d.get("alert"):
        al = d["alert"]
        e["alert"] = {"active": al["active"], "until": _s(al["until"]),
                      "indicators": json.loads(json.dumps(al["indicators"], default=str))}
    if d.get("detect"):
        e["detect"] = _detect(d["detect"])
    return e


def build(root: Path = ROOT) -> str:
    items = []
    for f in sorted((root / "reports").glob("*/SOS-*.yaml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        if isinstance(d, dict) and d.get("status") == "published":
            items.append(entry(d))
    items.sort(key=lambda e: e["id"])
    doc = {"version": 0, "repo": PACT_REPO, "count": len(items), "reports": items}
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    out = ROOT / "index.json"
    text = build()
    if "--check" in argv:
        if not out.exists() or out.read_text(encoding="utf-8") != text:
            print("index.json is missing or out of date. Run: python3 scripts/build_index.py", file=sys.stderr)
            return 1
        print(f"index.json is up to date ({json.loads(text)['count']} reports)")
        return 0
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out} ({json.loads(text)['count']} reports)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
