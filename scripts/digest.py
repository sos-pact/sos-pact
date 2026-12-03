#!/usr/bin/env python3
"""Render a weekly digest (Markdown and plain-text email body) of reports published in a date window.

Usage:
    python3 scripts/digest.py --out DIR [--since YYYY-MM-DD] [--until YYYY-MM-DD]

Default window: the 7 days up to and including today. It writes DIR/digest.md and DIR/digest.txt.
It never sends anything.
"""
from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_feed import HOME, entries  # noqa: E402

CHECK_LINE = "Check your repo: python3 sos.py check"


def select(items: list[dict], since: str, until: str) -> list[dict]:
    return [e for e in items if since <= e["date"] <= until]


def render(items: list[dict], since: str, until: str) -> tuple[str, str]:
    n = len(items)
    head = f"SOS Pact digest, {since} to {until}: {n} new report{'s' if n != 1 else ''}"
    alerts = [e for e in items if e["alert"]]
    by_kind: dict[str, list[dict]] = defaultdict(list)
    for e in items:
        by_kind[e["kind"]].append(e)
    kinds = sorted(by_kind, key=lambda k: (-len(by_kind[k]), k))

    md = [f"# {head}", ""]
    tx = [head, "=" * len(head), ""]
    if alerts:
        md += ["## Active campaign alerts", ""] + [f"- **{e['id']}**: [{e['title']}]({e['url']})" for e in alerts] + [""]
        tx += ["ACTIVE CAMPAIGN ALERTS"] + [f"* {e['id']}: {e['title']}\n  {e['url']}" for e in alerts] + [""]
    for k in kinds:
        md += [f"## {k} ({len(by_kind[k])})", ""]
        tx += [f"{k.upper()} ({len(by_kind[k])})"]
        for e in by_kind[k]:
            md.append(f"- **{e['id']}** ({e['date']}): [{e['title']}]({e['url']}). {e['summary']}")
            tx.append(f"* {e['id']} ({e['date']}): {e['title']}\n  {e['summary']}\n  {e['url']}")
        md.append("")
        tx.append("")
    if not items:
        md += ["No new reports in this window.", ""]
        tx += ["No new reports in this window.", ""]
    md += [f"{CHECK_LINE}", "", f"All reports: <{HOME}>", ""]
    tx += [CHECK_LINE, "", f"All reports: {HOME}", ""]
    return "\n".join(md), "\n".join(tx)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--since")
    ap.add_argument("--until")
    a = ap.parse_args(argv)
    until = a.until or date.today().isoformat()
    since = a.since or (date.fromisoformat(until) - timedelta(days=6)).isoformat()
    items = select(entries(), since, until)
    md, tx = render(items, since, until)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "digest.md").write_text(md, encoding="utf-8")
    (out / "digest.txt").write_text(tx, encoding="utf-8")
    print(f"wrote {out / 'digest.md'} and {out / 'digest.txt'} ({len(items)} reports)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
