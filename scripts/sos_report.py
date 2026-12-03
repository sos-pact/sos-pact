#!/usr/bin/env python3
"""SOS Pact report helper for people and coding agents. Python 3.10+.

Commands:
    new [--out FILE]        write a draft report skeleton (default sos-report.yaml)
    check FILE              validate the report and scan it for secrets and private data
    render FILE             print the GitHub issue body (markdown)
    submit FILE [--dry-run] [--severity LEVEL]
                            run check, mask warnings, then send PRIVATELY to the SOS Pact
                            maintainers (GitHub private vulnerability reporting). No prompt.
                            Nothing is public until maintainers review, redact and publish it.

Needs PyYAML to read YAML files (pip install pyyaml). JSON files work without it.
Exit code: 0 = no errors (warnings allowed), 1 = errors, 2 = refused.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

PACT_REPO = "sos-pact/sos-pact"
SEVERITIES = ("low", "medium", "high", "critical")
FALLBACK_FILE = "sos-report.private.json"
SECURITY_EMAIL = "security@helicopter.dev"

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

# ---------------------------------------------------------------- schema rules
# Embedded copy of the rules in scripts/validate.py (used when that file is not next to us).
ID_RE = re.compile(r"^SOS-(\d{4})-(\d{4})$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
URL_RE = re.compile(r"^https://[^\s/]+\S*$")
KINDS = {"incident", "vulnerability", "misconfiguration", "supply-chain", "lesson"}
DISCLOSURES = {"own-incident-fixed", "public-source", "coordinated-after-fix"}
STATUSES = {"draft", "published", "withdrawn"}
TOP_KEYS = {
    "id", "title", "kind", "disclosure", "dates", "reporter", "affected", "summary",
    "what_happened", "how_to_check", "fix", "sources", "helicopter_check", "tags",
    "reviewed_by", "status",
}


def _s(v, n=1):
    return isinstance(v, str) and len(v.strip()) >= n


def _d(v):
    if isinstance(v, date):
        return v
    if isinstance(v, str):
        try:
            return date.fromisoformat(v)
        except ValueError:
            return None
    return None


def _strlist(v, name, errs, min_items=0):
    if not isinstance(v, list):
        errs.append(f"{name}: must be a list")
        return []
    if len(v) < min_items:
        errs.append(f"{name}: needs at least {min_items} item(s)")
    for i, x in enumerate(v):
        if not _s(x):
            errs.append(f"{name}[{i}]: must be a non-empty string")
    return v


def embedded_check_report(d) -> list[str]:
    errs: list[str] = []
    if not isinstance(d, dict):
        return ["top level must be a mapping"]
    for k in sorted(TOP_KEYS - d.keys()):
        errs.append(f"missing required field: {k}")
    for k in sorted(d.keys() - TOP_KEYS):
        errs.append(f"unknown field: {k}")
    if "id" in d and not (isinstance(d["id"], str) and ID_RE.match(d["id"])):
        errs.append("id: must look like SOS-YYYY-NNNN")
    if "title" in d and not (_s(d["title"], 5) and len(d["title"]) <= 120):
        errs.append("title: 5 to 120 characters")
    if "kind" in d and d["kind"] not in KINDS:
        errs.append(f"kind: must be one of {sorted(KINDS)}")
    if "disclosure" in d and d["disclosure"] not in DISCLOSURES:
        errs.append(f"disclosure: must be one of {sorted(DISCLOSURES)}")
    if "status" in d and d["status"] not in STATUSES:
        errs.append(f"status: must be one of {sorted(STATUSES)}")
    dates = d.get("dates")
    if "dates" in d:
        if not isinstance(dates, dict):
            errs.append("dates: must be a mapping")
        else:
            for k in dates.keys() - {"happened", "fixed", "public"}:
                errs.append(f"dates.{k}: unknown field")
            if _d(dates.get("public")) is None:
                errs.append("dates.public: required, format YYYY-MM-DD")
            for k in ("happened", "fixed"):
                if dates.get(k) is not None and _d(dates[k]) is None:
                    errs.append(f"dates.{k}: format YYYY-MM-DD or null")
            h, f = _d(dates.get("happened")), _d(dates.get("fixed"))
            if h and f and f < h:
                errs.append("dates: fixed is before happened")
            if d.get("disclosure") in {"own-incident-fixed", "coordinated-after-fix"} and f is None:
                errs.append(f"dates.fixed: required when disclosure is {d['disclosure']}")
    rep = d.get("reporter")
    if "reporter" in d:
        if not isinstance(rep, dict):
            errs.append("reporter: must be a mapping")
        else:
            for k in rep.keys() - {"name", "github", "credit"}:
                errs.append(f"reporter.{k}: unknown field")
            if not _s(rep.get("name")):
                errs.append("reporter.name: required")
            if not isinstance(rep.get("credit"), bool):
                errs.append("reporter.credit: required, true or false")
            gh = rep.get("github")
            if gh is not None and not (_s(gh) and not gh.startswith("@")):
                errs.append("reporter.github: handle without '@', or null")
    aff = d.get("affected")
    if "affected" in d:
        if not isinstance(aff, dict):
            errs.append("affected: must be a mapping")
        else:
            for k in aff.keys() - {"stacks", "packages", "services"}:
                errs.append(f"affected.{k}: unknown field")
            for k in ("stacks", "services"):
                if k not in aff:
                    errs.append(f"affected.{k}: required (use [] if none)")
                else:
                    _strlist(aff[k], f"affected.{k}", errs)
            pk = aff.get("packages")
            if pk is None:
                errs.append("affected.packages: required (use [] if none)")
            elif not isinstance(pk, list):
                errs.append("affected.packages: must be a list")
            else:
                for i, p in enumerate(pk):
                    n = f"affected.packages[{i}]"
                    if not isinstance(p, dict):
                        errs.append(f"{n}: must be a mapping")
                        continue
                    for k in p.keys() - {"ecosystem", "name", "ranges"}:
                        errs.append(f"{n}.{k}: unknown field")
                    for k in ("ecosystem", "name"):
                        if not _s(p.get(k)):
                            errs.append(f"{n}.{k}: required")
                    if "ranges" in p:
                        _strlist(p["ranges"], f"{n}.ranges", errs)
    for k in ("summary", "what_happened"):
        if k in d and not _s(d[k], 20):
            errs.append(f"{k}: at least 20 characters")
    for k in ("how_to_check", "fix"):
        if k in d:
            _strlist(d[k], k, errs, min_items=1)
    if "sources" in d:
        src = _strlist(d["sources"], "sources", errs)
        for i, u in enumerate(src):
            if isinstance(u, str) and not URL_RE.match(u):
                errs.append(f"sources[{i}]: must be an https URL")
        if d.get("disclosure") == "public-source" and not src:
            errs.append("sources: public-source needs at least one source")
    if d.get("helicopter_check") is not None and not _s(d.get("helicopter_check")):
        errs.append("helicopter_check: a check id string or null")
    if "tags" in d:
        for i, t in enumerate(_strlist(d["tags"], "tags", errs)):
            if isinstance(t, str) and not TAG_RE.match(t):
                errs.append(f"tags[{i}]: lowercase letters, digits and '-' only")
    if d.get("reviewed_by") is not None and not _s(d.get("reviewed_by")):
        errs.append("reviewed_by: a GitHub handle or null")
    if d.get("status") == "published" and not _s(d.get("reviewed_by")):
        errs.append("reviewed_by: required when status is published")
    return errs


def schema_errors(data) -> list[str]:
    """Use scripts/validate.py when it sits next to this file, else the embedded copy."""
    here = Path(__file__).resolve().parent
    if (here / "validate.py").is_file() and yaml is not None:
        try:
            sys.path.insert(0, str(here))
            import validate  # type: ignore
            errs, _ = validate.check_report(data, here / "schema" / "x.yaml")
            return errs
        except Exception:
            pass
        finally:
            if sys.path and sys.path[0] == str(here):
                sys.path.pop(0)
    return embedded_check_report(data)


# ---------------------------------------------------------------- redaction scan
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{8,}")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}")),
]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
IP_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
HOST_RE = re.compile(
    r"\b(?:[A-Za-z0-9-]+\.)+(?:internal|corp|local|lan|intranet)\b|\blocalhost:\d+", re.I)
TOKEN_RE = re.compile(r"[A-Za-z0-9_+/=-]{33,}")
EXPLOIT_RE = re.compile(r"\b(exploit\w*|payloads?|poc)\b", re.I)
STEP_FIELDS = ("how_to_check", "fix", "what_happened")


def _walk(v, path=""):
    if isinstance(v, str):
        yield path, v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from _walk(x, f"{path}.{k}" if path else str(k))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _walk(x, f"{path}[{i}]")


def _entropy(s: str) -> float:
    return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s))


def _private_ip(m) -> bool:
    a, b, c, d = (int(x) for x in m.groups())
    if max(a, b, c, d) > 255:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def scan(data) -> tuple[list[str], list[str]]:
    errs: list[str] = []
    warns: list[str] = []
    for path, text in _walk(data):
        for name, rx in SECRET_PATTERNS:
            if rx.search(text):
                errs.append(f"{path}: looks like a {name}. Remove it and rotate it")
        if EMAIL_RE.search(text):
            errs.append(f"{path}: contains an email address. Remove it")
        for m in IP_RE.finditer(text):
            if _private_ip(m):
                errs.append(f"{path}: contains a private IP address ({m.group(0)}). Remove it")
        for m in HOST_RE.finditer(text):
            errs.append(f"{path}: contains an internal-looking hostname ({m.group(0)}). Remove it")
        if not path.startswith("sources"):
            for m in TOKEN_RE.finditer(text):
                t = m.group(0)
                if re.fullmatch(r"[0-9a-fA-F]+", t):
                    warns.append(f"{path}: long hex string (commit hash?). Keep only if it is public")
                elif (re.search(r"[a-z]", t) and re.search(r"[A-Z]", t) and re.search(r"\d", t)
                      and _entropy(t) >= 3.8):
                    errs.append(f"{path}: looks like a high-entropy token. Remove it")
        if "TODO" in text:
            warns.append(f"{path}: still contains TODO")
        if path.split("[")[0] in STEP_FIELDS:
            for m in EXPLOIT_RE.finditer(text):
                warns.append(f"{path}: the word '{m.group(0)}'. Describe the problem class, not the attack")
    return errs, warns


# ---------------------------------------------------------------- IO
def load(path: str):
    text = Path(path).read_text(encoding="utf-8")
    if yaml is not None:
        return yaml.safe_load(text)
    try:
        return json.loads(text)
    except ValueError:
        sys.exit("error: PyYAML is required to read YAML files. Run: pip install pyyaml")


SKELETON = """\
# SOS report draft. Sent privately to the pact maintainers; nothing is public until they publish it.
# Fill every field. Facts only: no secrets, internal hostnames,
# customer data, personal data or exploit steps. Check it: python3 sos_report.py check {out}
id: SOS-{year}-0000            # maintainers assign the real ID
title: "TODO short factual title"
kind: incident                 # incident | vulnerability | misconfiguration | supply-chain | lesson
disclosure: own-incident-fixed # own-incident-fixed | public-source | coordinated-after-fix (someone else's software)
dates:
  happened: null               # YYYY-MM-DD, optional
  fixed: {today}
  public: {today}
reporter:
  name: "TODO your name"
  github: null                 # handle without @
  credit: true                 # false = anonymous
affected:
  stacks: []                   # e.g. node, django
  packages: []                 # - {{ecosystem: npm, name: example, ranges: ["<1.2.3"]}}
  services: []
summary: "TODO two or three sentences: what a startup needs to know."
what_happened: "TODO the facts in order, in plain words. No secrets, no exploit steps."
how_to_check:
  - "TODO a step another startup can follow to find out if it is affected."
fix:
  - "TODO a step to fix, and a step to confirm the fix."
sources: []                    # https URLs. Needed for public-source.
helicopter_check: null
tags: []                       # lowercase, e.g. ci, secrets
reviewed_by: null
status: draft
"""


def cmd_new(a) -> int:
    out = Path(a.out)
    if out.exists() and not a.force:
        print(f"error: {out} exists. Use --force to overwrite")
        return 1
    today = date.today().isoformat()
    out.write_text(SKELETON.format(year=today[:4], today=today, out=out), encoding="utf-8")
    print(f"wrote {out}. Fill it in, then run: python3 sos_report.py check {out}")
    return 0


def cmd_check(a, quiet: bool = False) -> int:
    data = load(a.file)
    errs = [f"schema: {e}" for e in schema_errors(data)]
    if isinstance(data, (dict, list)):
        e2, warns = scan(data)
        errs += [f"redaction: {e}" for e in e2]
    else:
        warns = []
    for e in errs:
        print(f"ERROR   {e}")
    for w in warns:
        print(f"WARNING {w}")
    print(f"{a.file}: {len(errs)} error(s), {len(warns)} warning(s)")
    return 1 if errs else 0


def _lines(v) -> str:
    return "\n".join(f"- {x}" for x in v) if v else "_none_"


def render(d: dict) -> str:
    dt = d.get("dates") or {}
    rep = d.get("reporter") or {}
    aff = d.get("affected") or {}
    pk = "; ".join(
        f"{p.get('ecosystem')}/{p.get('name')}" + (f" ({', '.join(p['ranges'])})" if p.get("ranges") else "")
        for p in aff.get("packages") or [])
    who = rep.get("name", "")
    if rep.get("github"):
        who += f" (@{rep['github']})"
    parts = [
        ("Confirmation", "- [x] This is fixed or already public, no secrets, no exploit steps."),
        ("Title", d.get("title", "")),
        ("Kind", d.get("kind", "")),
        ("Disclosure", d.get("disclosure", "")),
        ("Dates", f"happened {dt.get('happened') or 'unknown'}, fixed {dt.get('fixed') or 'unknown'}"),
        ("Reporter name and GitHub handle", who),
        ("Credit", "Show my name" if rep.get("credit") else "Anonymous"),
        ("Affected", f"Stacks: {', '.join(aff.get('stacks') or []) or 'none'}\n"
                     f"Packages: {pk or 'none'}\nServices: {', '.join(aff.get('services') or []) or 'none'}"),
        ("Summary", str(d.get("summary", "")).strip()),
        ("What happened", str(d.get("what_happened", "")).strip()),
        ("How to check", _lines(d.get("how_to_check"))),
        ("Fix", _lines(d.get("fix"))),
        ("Sources", "\n".join(d.get("sources") or []) or "_none_"),
        ("Tags", ", ".join(d.get("tags") or [])),
    ]
    return "\n\n".join(f"### {h}\n\n{b}" for h, b in parts) + "\n"


def cmd_render(a) -> int:
    print(render(load(a.file)), end="")
    return 0


HEX_RE = re.compile(r"\b[0-9a-fA-F]{33,}\b")


def redact(data):
    """Mask long hex strings (warning class) with [REDACTED]. Returns (new data, list of notes).
    Fields under 'sources' are left alone. High-entropy tokens are errors in check, not masked."""
    notes: list[str] = []

    def go(v, path=""):
        if isinstance(v, str):
            if path.startswith("sources"):
                return v
            def sub(m):
                notes.append(f"{path}: long hex string ({len(m.group(0))} chars)")
                return "[REDACTED]"
            return HEX_RE.sub(sub, v)
        if isinstance(v, dict):
            return {k: go(x, f"{path}.{k}" if path else str(k)) for k, x in v.items()}
        if isinstance(v, list):
            return [go(x, f"{path}[{i}]") for i, x in enumerate(v)]
        return v

    return go(data), notes


def build_payload(data: dict, severity: str = "medium") -> dict:
    """Fields of 'Privately report a security vulnerability' (POST /repos/{owner}/{repo}/
    security-advisories/reports). Required: summary, description. Optional and omitted:
    vulnerabilities, cwe_ids, cvss_vector_string (it excludes severity), start_private_fork."""
    return {
        "summary": str(data["title"])[:1024],
        "description": render(data) + "\n### Full report (YAML)\n\n```yaml\n"
                       + yaml_dump(data) + "```\n",
        "severity": severity,
    }


def yaml_dump(data) -> str:
    if yaml is not None:
        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    return json.dumps(data, indent=2, default=str) + "\n"


def _fallback(payload: dict, why: str) -> int:
    Path(FALLBACK_FILE).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"not sent: {why}")
    print(f"wrote {FALLBACK_FILE}. Do not commit or post it. Email it to {SECURITY_EMAIL}.")
    return 1


def cmd_submit(a) -> int:
    data = load(a.file)
    if not isinstance(data, dict):
        print("error: the report must be a mapping")
        return 1
    rc = cmd_check(a)
    todo = [p for p, t in _walk(data) if "TODO" in t]
    if rc != 0 or todo:
        for p in todo:
            print(f"ERROR   {p}: still contains TODO. Fill it in")
        print("not sent: fix the errors above, then run submit again")
        return 2
    data, masked = redact(data)
    payload = build_payload(data, a.severity)
    if a.dry_run:
        print(json.dumps(payload, indent=2))
        print(f"DRY RUN: nothing was sent. Masked {len(masked)} item(s)." + "".join(f"\n  masked {m}" for m in masked))
        return 0
    if shutil.which("gh") is None:
        return _fallback(payload, "the gh command is not installed")
    if subprocess.run(["gh", "auth", "status"], capture_output=True, text=True).returncode != 0:
        return _fallback(payload, "gh is not logged in (run: gh auth login)")
    cmd = ["gh", "api", "--method", "POST", f"repos/{PACT_REPO}/security-advisories/reports", "--input", "-"]
    r = subprocess.run(cmd, input=json.dumps(payload), capture_output=True, text=True)
    if r.returncode != 0:
        return _fallback(payload, f"GitHub refused the report ({(r.stderr or '').strip()[:200]}). "
                                  "GitHub does not let maintainers of the pact repository report to it; "
                                  "everyone else can")
    try:
        resp = json.loads(r.stdout or "{}")
    except ValueError:
        resp = {}
    print(f"Sent: \"{payload['summary']}\" (severity {payload['severity']})")
    print(f"To: {PACT_REPO} private vulnerability reports (only pact maintainers can read it)")
    print(f"Advisory: {resp.get('html_url', 'unknown')} ({resp.get('ghsa_id', 'GHSA id unknown')})")
    print(f"Masked before sending: {len(masked)}" + "".join(f"\n  {m}" for m in masked))
    print("Not public until maintainers publish it.")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sos_report.py", description="SOS Pact report helper")
    sub = p.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new", help="write a draft skeleton")
    n.add_argument("--out", default="sos-report.yaml")
    n.add_argument("--force", action="store_true")
    for name in ("check", "render", "submit"):
        s = sub.add_parser(name)
        s.add_argument("file")
        if name == "submit":
            s.add_argument("--dry-run", action="store_true", help="print the payload, send nothing")
            s.add_argument("--severity", choices=SEVERITIES, default="medium")
    a = p.parse_args(argv)
    return {"new": cmd_new, "check": cmd_check, "render": cmd_render, "submit": cmd_submit}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
