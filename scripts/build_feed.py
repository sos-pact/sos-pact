#!/usr/bin/env python3
"""Build feed.xml (Atom 1.0) and feed.json (JSON Feed 1.1) from published SOS reports. Needs PyYAML.

Usage:
    python3 scripts/build_feed.py           # write feed.xml and feed.json at the repo root
    python3 scripts/build_feed.py --check   # exit 1 if either file is missing or out of date

Output is deterministic: newest first (public date, then id), no build timestamps.
An entry whose report has alert.active true gets the category "alert".
"""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("error: PyYAML is required (pip install pyyaml)")

ROOT = Path(__file__).resolve().parent.parent
PACT_REPO = "sos-pact/sos-pact"
URL_BASE = f"https://github.com/{PACT_REPO}/blob/main/reports"
HOME = "https://helicopter.dev/sos"
FEED_XML_URL = f"https://raw.githubusercontent.com/{PACT_REPO}/main/feed.xml"
FEED_JSON_URL = f"https://raw.githubusercontent.com/{PACT_REPO}/main/feed.json"
FEED_TITLE = "SOS Pact early warnings"
FEED_SUBTITLE = "New public security lessons and active campaign alerts from the SOS Pact."


def _d(v) -> str:
    return v.isoformat() if isinstance(v, date) else str(v)


def entries(root: Path = ROOT) -> list[dict]:
    out = []
    for f in sorted((root / "reports").glob("*/SOS-*.yaml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        if not (isinstance(d, dict) and d.get("status") == "published"):
            continue
        rid = d["id"]
        tags = list(d.get("tags") or [])
        al = d.get("alert") or {}
        alert = bool(al.get("active"))
        summary = " ".join(str(d["summary"]).split())
        if alert:
            summary = f"ALERT until {_d(al.get('until'))}. " + summary
            if "alert" not in tags:
                tags = ["alert"] + tags
        out.append({
            "id": rid,
            "title": d["title"],
            "date": _d(d["dates"]["public"]),
            "summary": summary,
            "url": f"{URL_BASE}/{rid.split('-')[1]}/{rid}.yaml",
            "tags": tags,
            "kind": d["kind"],
            "alert": alert,
        })
    out.sort(key=lambda e: (e["date"], e["id"]), reverse=True)
    return out


def _ts(day: str) -> str:
    return f"{day}T00:00:00Z"


def build_atom(items: list[dict]) -> str:
    updated = _ts(items[0]["date"]) if items else "1970-01-01T00:00:00Z"
    L = ['<?xml version="1.0" encoding="utf-8"?>',
         '<feed xmlns="http://www.w3.org/2005/Atom">',
         f"  <title>{escape(FEED_TITLE)}</title>",
         f"  <subtitle>{escape(FEED_SUBTITLE)}</subtitle>",
         f"  <id>{escape(FEED_XML_URL)}</id>",
         f"  <updated>{updated}</updated>",
         f'  <link rel="self" type="application/atom+xml" href={quoteattr(FEED_XML_URL)}/>',
         f'  <link rel="alternate" type="text/html" href={quoteattr(HOME)}/>']
    for e in items:
        L += ["  <entry>",
              f"    <title>{escape(e['title'])}</title>",
              f"    <id>{escape(e['id'])}</id>",
              f"    <updated>{_ts(e['date'])}</updated>",
              f"    <published>{_ts(e['date'])}</published>",
              f'    <link rel="alternate" type="text/html" href={quoteattr(e["url"])}/>',
              f"    <summary>{escape(e['summary'])}</summary>"]
        for t in e["tags"]:
            L.append(f"    <category term={quoteattr(t)}/>")
        L.append("  </entry>")
    L.append("</feed>")
    return "\n".join(L) + "\n"


def build_json(items: list[dict]) -> str:
    doc = {
        "version": "https://jsonfeed.org/version/1.1",
        "title": FEED_TITLE,
        "description": FEED_SUBTITLE,
        "home_page_url": HOME,
        "feed_url": FEED_JSON_URL,
        "items": [
            {"id": e["id"], "url": e["url"], "title": e["title"], "summary": e["summary"],
             "content_text": e["summary"], "date_published": _ts(e["date"]), "tags": e["tags"]}
            for e in items
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def build(root: Path = ROOT) -> dict[str, str]:
    items = entries(root)
    return {"feed.xml": build_atom(items), "feed.json": build_json(items)}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    files = build()
    if "--check" in argv:
        bad = [n for n, t in files.items() if not (ROOT / n).exists() or (ROOT / n).read_text(encoding="utf-8") != t]
        if bad:
            print(f"{', '.join(bad)} missing or out of date. Run: python3 scripts/build_feed.py", file=sys.stderr)
            return 1
        print("feed.xml and feed.json are up to date")
        return 0
    for n, t in files.items():
        (ROOT / n).write_text(t, encoding="utf-8")
        print(f"wrote {ROOT / n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
