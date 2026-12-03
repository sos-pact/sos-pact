#!/usr/bin/env python3
"""SOS Pact maintainer triage for private reports (GitHub private vulnerability reporting).

Commands:
    list                      list advisories in state triage and draft (needs gh)
    show ID                   print one advisory (GHSA id) with its scan findings
    process ID                fetch the advisory, triage it, write files under triage/drafts/
    process --file FILE.json  same, offline, from a saved payload ({"summary", "description"})

Writes only to triage/drafts/. Never writes to reports/. Publishing stays a human pull request.
No model calls: summarize_with_model() is the hook for a later version.
Needs PyYAML. Python 3.10+.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sos_report  # noqa: E402

yaml = sos_report.yaml
PACT_REPO = sos_report.PACT_REPO
ROOT = HERE.parent
DISCLOSURE_DAYS = 90
SIMILAR = 0.75          # title similarity that counts as a duplicate on its own
SIMILAR_PKG = 0.5       # lower bar when the packages also match
CLASSES = ("own-fixed", "third-party", "not-security", "spam")
YAML_BLOCK = re.compile(r"```ya?ml\s*\n(.*?)```", re.S | re.I)
SECURITY_WORDS = re.compile(
    r"vulnerab|secret|token|credential|exploit|injection|\brce\b|\bcve-|leak|exposed|"
    r"malicious|supply[- ]chain|compromis|unauthori|auth(?:entication|orization)?\b|"
    r"permission|privilege|\bxss\b|\bssrf\b|\bcsrf\b|backdoor|takeover|misconfigur|"
    r"password|api key|exfiltrat", re.I)
SPAM_WORDS = re.compile(
    r"casino|viagra|free money|crypto giveaway|click here|buy now|seo service|"
    r"backlink|loan offer|telegram|whatsapp|work from home", re.I)


def summarize_with_model(payload: dict, data: dict | None) -> str | None:
    """Hook for a later version that calls a model. Returns None: no model is called here."""
    return None


# ---------------------------------------------------------------- parsing
def extract_yaml(description: str):
    """Return (data, error). Uses the last yaml code block (the full report)."""
    blocks = YAML_BLOCK.findall(description or "")
    if not blocks:
        return None, "no YAML code block in the description"
    if yaml is None:
        return None, "PyYAML is not installed"
    try:
        data = yaml.safe_load(blocks[-1])
    except yaml.YAMLError as e:
        return None, f"YAML did not parse: {str(e)[:120]}"
    if not isinstance(data, dict):
        return None, "YAML top level is not a mapping"
    return data, None


# ---------------------------------------------------------------- masking
_MASK = "[REDACTED]"
_MASK_RES = [rx for _, rx in sos_report.SECRET_PATTERNS] + [
    sos_report.EMAIL_RE, sos_report.HOST_RE, sos_report.HEX_RE]


def mask_text(text: str) -> str:
    for rx in _MASK_RES:
        text = rx.sub(_MASK, text)
    text = sos_report.IP_RE.sub(lambda m: _MASK if sos_report._private_ip(m) else m.group(0), text)

    def tok(m):
        t = m.group(0)
        if (re.search(r"[a-z]", t) and re.search(r"[A-Z]", t) and re.search(r"\d", t)
                and sos_report._entropy(t) >= 3.8):
            return _MASK
        return t
    return sos_report.TOKEN_RE.sub(tok, text)


def mask(v, path=""):
    if isinstance(v, str):
        return v if path.startswith("sources") else mask_text(v)
    if isinstance(v, dict):
        return {k: mask(x, f"{path}.{k}" if path else str(k)) for k, x in v.items()}
    if isinstance(v, list):
        return [mask(x, f"{path}[{i}]") for i, x in enumerate(v)]
    return v


def scan_findings(data) -> list[str]:
    """Errors and warnings from the sos_report scan. Findings name the field and class, never the value."""
    errs, warns = sos_report.scan(data)
    return [f"ERROR {e}" for e in errs] + [f"WARNING {w}" for w in warns]


# ---------------------------------------------------------------- dedupe
def _norm(t: str) -> str:
    return re.sub(r"[^a-z0-9 ]+", " ", str(t).lower()).strip()


def _pkgs(d) -> set[str]:
    aff = (d or {}).get("affected") or {}
    return {str(p.get("name", "")).lower() for p in aff.get("packages") or []
            if isinstance(p, dict) and p.get("name")}


def known_reports(root: Path) -> list[dict]:
    """Published reports (reports/ and index.json) plus earlier drafts, as {id,title,packages,where}."""
    seen: dict[str, dict] = {}
    idx = root / "index.json"
    if idx.is_file():
        try:
            for r in json.loads(idx.read_text(encoding="utf-8")).get("reports", []):
                seen[r["id"]] = {"id": r["id"], "title": r.get("title", ""),
                                 "packages": _pkgs(r), "where": "index.json"}
        except (ValueError, KeyError):
            pass
    if yaml is not None:
        for sub, label in (("reports", "reports/"), ("triage/drafts", "triage/drafts/")):
            for f in sorted((root / sub).glob("**/SOS-*.yaml")):
                try:
                    d = yaml.safe_load(f.read_text(encoding="utf-8"))
                except yaml.YAMLError:
                    continue
                if isinstance(d, dict) and d.get("id"):
                    seen.setdefault(d["id"], {"id": d["id"], "title": d.get("title", ""),
                                              "packages": _pkgs(d), "where": label + f.name})
    return list(seen.values())


def find_duplicates(data: dict, root: Path) -> list[dict]:
    title, pk = _norm(data.get("title", "")), _pkgs(data)
    hits = []
    for r in known_reports(root):
        score = difflib.SequenceMatcher(None, title, _norm(r["title"])).ratio()
        shared = sorted(pk & r["packages"])
        if score >= SIMILAR or (shared and score >= SIMILAR_PKG):
            hits.append({"id": r["id"], "where": r["where"], "title": r["title"],
                         "score": round(score, 2), "shared_packages": shared})
    return sorted(hits, key=lambda h: -h["score"])


# ---------------------------------------------------------------- classify
def classify(data: dict | None, parse_error: str | None, summary: str = "") -> tuple[str, str]:
    if data is None:
        return "spam", f"not a usable SOS report: {parse_error}"
    text = " ".join(str(data.get(k, "")) for k in ("title", "summary", "what_happened")) + " " + summary
    if SPAM_WORDS.search(text):
        return "spam", "matches spam wording"
    if len(re.findall(r"https?://", text)) >= 5:
        return "spam", "many links in the text"
    if not all(isinstance(data.get(k), str) and data[k].strip() for k in ("title", "summary", "what_happened")):
        return "spam", "title, summary or what_happened is missing"
    if not SECURITY_WORDS.search(text):
        return "not-security", "no security wording in title, summary or what_happened"
    disc = data.get("disclosure")
    if disc == "coordinated-after-fix":
        return "third-party", "disclosure is coordinated-after-fix (someone else's software)"
    if disc == "public-source":
        return "own-fixed", "already public (public-source): no vendor coordination needed"
    if disc == "own-incident-fixed":
        return "own-fixed", "the reporter fixed it in their own system"
    return "not-security", f"unknown disclosure value: {disc!r}"


# ---------------------------------------------------------------- ids and files
def next_id(root: Path, year: int) -> str:
    n = 0
    for r in known_reports(root):
        m = sos_report.ID_RE.match(r["id"])
        if m and int(m.group(1)) == year:
            n = max(n, int(m.group(2)))
    for f in (root / "triage" / "drafts").glob(f"SOS-{year}-*.yaml"):
        m = sos_report.ID_RE.match(f.stem)
        if m:
            n = max(n, int(m.group(2)))
    return f"SOS-{year}-{n + 1:04d}"


def vendor_email(data: dict, disclose_by: date) -> str:
    pk = ", ".join(f"{p.get('ecosystem')}/{p.get('name')}"
                   for p in (data.get("affected") or {}).get("packages") or []) or "your product"
    return (
        f"Subject: Security report for {pk}\n\n"
        "To: <vendor security contact: find it in their SECURITY.md or security.txt>\n\n"
        "Hello,\n\n"
        f"A security problem in {pk} was reported to the SOS Pact, a shared register of startup security lessons.\n\n"
        f"Summary: {data.get('summary', '').strip()}\n\n"
        "Please confirm that you received this message and tell us who handles it.\n"
        f"We plan to publish a defensive write-up on {disclose_by.isoformat()} "
        f"({DISCLOSURE_DAYS} days from today). We will publish earlier if you release a fix, "
        "and we will talk about a later date if you are actively fixing it.\n"
        "The write-up will not contain exploit steps.\n\n"
        "Maintainers, SOS Pact\n"
    )


def triage(payload: dict, root: Path, today: date | None = None, source: str = "") -> dict:
    today = today or date.today()
    desc = payload.get("description") or ""
    data, err = extract_yaml(desc)
    cls, why = classify(data, err, str(payload.get("summary", "")))
    findings = scan_findings(data) if data else []
    # Secrets can also sit outside the YAML block (in the description prose).
    outside = YAML_BLOCK.sub("", desc)
    for name, rx in sos_report.SECRET_PATTERNS:
        if rx.search(outside):
            findings.append(f"ERROR description (outside YAML): looks like a {name}")
    if sos_report.EMAIL_RE.search(outside):
        findings.append("ERROR description (outside YAML): contains an email address")
    dups = find_duplicates(data, root) if data else []
    drafts = root / "triage" / "drafts"
    drafts.mkdir(parents=True, exist_ok=True)
    key = source or hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:8]
    out: dict = {"class": cls, "why": why, "findings": findings, "duplicates": dups, "draft": None}
    draft = None
    disclose_by = today + timedelta(days=DISCLOSURE_DAYS)
    if cls in ("own-fixed", "third-party"):
        draft = mask(data)
        draft["id"] = next_id(root, today.year)
        draft["status"] = "draft"
        draft["reviewed_by"] = "pending"
        dates = dict(draft.get("dates") or {})
        dates["public"] = (disclose_by if cls == "third-party" else today).isoformat()
        draft["dates"] = {k: (v.isoformat() if isinstance(v, date) else v) for k, v in dates.items()}
        model_text = summarize_with_model(payload, data)
        if model_text:
            draft["summary"] = model_text
        out["draft"] = draft["id"]
        (drafts / f"{draft['id']}.yaml").write_text(
            "# DRAFT from triage. Not reviewed. Do not copy into reports/ before a maintainer reads it.\n"
            + sos_report.yaml_dump(draft), encoding="utf-8")
        stem = draft["id"]
    else:
        stem = f"{cls}-{re.sub(r'[^A-Za-z0-9-]', '', key)}"
    lines = [f"# Triage notes: {stem}", "",
             f"- Source: {source or 'offline file'}",
             f"- Processed: {today.isoformat()}",
             f"- Classification: **{cls}** ({why})",
             f"- Draft: {('triage/drafts/' + out['draft'] + '.yaml') if out['draft'] else 'none (not publishable)'}", "",
             "## Redaction findings", ""]
    lines += [f"- {f}" for f in findings] or ["- none"]
    if any(f.startswith("ERROR") for f in findings):
        lines += ["", "Matching values were masked as [REDACTED] in the draft. "
                      "Ask the reporter to rotate anything real. Read the draft again before publishing."]
    lines += ["", "## Dedupe", ""]
    lines += [f"- {h['id']} ({h['where']}) score {h['score']}"
              + (f", shared packages {h['shared_packages']}" if h['shared_packages'] else "")
              + f": {h['title']}" for h in dups] or ["- no similar report"]
    if cls == "third-party":
        lines += ["", "## Vendor coordination", "",
                  f"Disclosure date ({DISCLOSURE_DAYS} days): **{disclose_by.isoformat()}**. "
                  "Draft dates.public is set to it. Send nothing until a maintainer approves.", "",
                  "### Vendor email draft", "", "```text", vendor_email(data, disclose_by).rstrip(), "```"]
    if draft:
        errs = sos_report.schema_errors(draft)
        lines += ["", "## Schema check of the draft", ""] + ([f"- {e}" for e in errs] or ["- passes"])
    lines += ["", "## Next step", "",
              "A maintainer reads the draft, fixes it, sets reviewed_by, then opens a pull request that "
              "moves it to reports/. Triage never does this."
              if draft else "Close or reply in GitHub. No draft was written."]
    (drafts / f"{stem}.notes.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    out["notes"] = f"triage/drafts/{stem}.notes.md"
    return out


# ---------------------------------------------------------------- GitHub
def gh_json(path: str):
    r = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"error: gh api {path} failed: {(r.stderr or '').strip()[:200]}")
    return json.loads(r.stdout or "null")


def fetch_list() -> list[dict]:
    out = []
    for state in ("triage", "draft"):
        out += gh_json(f"repos/{PACT_REPO}/security-advisories?state={state}") or []
    return out


def fetch_one(ghsa: str) -> dict:
    return gh_json(f"repos/{PACT_REPO}/security-advisories/{ghsa}")


def cmd_list(a) -> int:
    items = fetch_list()
    for x in items:
        print(f"{x.get('ghsa_id')}\t{x.get('state')}\t{x.get('created_at', '')[:10]}\t{x.get('summary', '')}")
    print(f"{len(items)} advisory(ies)")
    return 0


def cmd_show(a) -> int:
    x = fetch_one(a.id)
    print(f"{x.get('ghsa_id')} [{x.get('state')}] {x.get('summary')}\n")
    data, err = extract_yaml(x.get("description", ""))
    print("YAML:", err or "parsed")
    for f in scan_findings(data) if data else []:
        print(f)
    print("\n" + mask_text(x.get("description", "")))
    return 0


def cmd_process(a) -> int:
    root = Path(a.root)
    if a.file:
        payload, source = json.loads(Path(a.file).read_text(encoding="utf-8")), ""
    elif a.id:
        payload, source = fetch_one(a.id), a.id
    else:
        print("error: give an advisory ID or --file")
        return 1
    today = date.fromisoformat(a.today) if a.today else None
    res = triage(payload, root, today, source)
    print(f"class: {res['class']} ({res['why']})")
    print(f"findings: {len(res['findings'])}, duplicates: {len(res['duplicates'])}")
    if res["draft"]:
        print(f"draft: triage/drafts/{res['draft']}.yaml")
    print(f"notes: {res['notes']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="triage.py", description="SOS Pact maintainer triage")
    p.add_argument("--root", default=str(ROOT), help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    s = sub.add_parser("show")
    s.add_argument("id")
    s = sub.add_parser("process")
    s.add_argument("id", nargs="?")
    s.add_argument("--file")
    s.add_argument("--today", help=argparse.SUPPRESS)
    a = p.parse_args(argv)
    return {"list": cmd_list, "show": cmd_show, "process": cmd_process}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
