#!/usr/bin/env python3
"""Validate SOS report files. Stdlib plus PyYAML.

Usage:
    python3 scripts/validate.py            # checks every reports/**/*.yaml
    python3 scripts/validate.py PATH ...   # checks the given files or folders

Exit code 0 = no errors. Exit code 1 = at least one error.
"""
from __future__ import annotations

import re
import sys
from datetime import date
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("error: PyYAML is required (pip install pyyaml)")

ROOT = Path(__file__).resolve().parent.parent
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
OPTIONAL_KEYS = {"detect", "alert"}
NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


ALERT_PKG_RE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9._/:@+-]{0,127}$")
ALERT_VER_RE = re.compile(r"^[A-Za-z0-9.*<>=!~^, +-]{1,80}$")
ALERT_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
ALERT_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{1,59}$")
ALERT_EXPLOIT_RE = re.compile(r"\b(exploit\w*|payloads?|poc|shellcode|reverse shell|curl|wget|bash|powershell|step \d)\b", re.I)


def check_alert(al, errs):
    """Campaign alert: defensive indicators only (names to avoid, domains to block, token types to rotate)."""
    if not isinstance(al, dict):
        errs.append("alert: must be a mapping")
        return
    for k in al.keys() - {"active", "until", "indicators"}:
        errs.append(f"alert.{k}: unknown field")
    if not isinstance(al.get("active"), bool):
        errs.append("alert.active: required, true or false")
    if as_date(al.get("until")) is None:
        errs.append("alert.until: required, format YYYY-MM-DD")
    ind = al.get("indicators")
    if not isinstance(ind, list) or not ind:
        errs.append("alert.indicators: a non-empty list")
        return
    for i, x in enumerate(ind):
        n = f"alert.indicators[{i}]"
        if not isinstance(x, dict):
            errs.append(f"{n}: must be a mapping")
            continue
        t = x.get("type")
        if t == "package":
            for k in x.keys() - {"type", "ecosystem", "name", "versions"}:
                errs.append(f"{n}.{k}: unknown field")
            if not is_str(x.get("ecosystem")):
                errs.append(f"{n}.ecosystem: required")
            if not (is_str(x.get("name")) and ALERT_PKG_RE.match(x["name"])):
                errs.append(f"{n}.name: a package name only")
            v = x.get("versions", [])
            if not isinstance(v, list) or not all(isinstance(a, (str, int, float)) and ALERT_VER_RE.match(str(a)) for a in v):
                errs.append(f"{n}.versions: a list of version numbers or ranges")
        elif t == "domain":
            for k in x.keys() - {"type", "value"}:
                errs.append(f"{n}.{k}: unknown field")
            if not (is_str(x.get("value")) and ALERT_DOMAIN_RE.match(x["value"])):
                errs.append(f"{n}.value: a bare lowercase domain name (no scheme, path or port)")
        elif t == "token-type":
            for k in x.keys() - {"type", "value"}:
                errs.append(f"{n}.{k}: unknown field")
            if not (is_str(x.get("value")) and ALERT_TOKEN_RE.match(x["value"])):
                errs.append(f"{n}.value: the name of a token type, such as 'npm publish token'")
        else:
            errs.append(f"{n}.type: must be package, domain or token-type")
    for path, text in _alert_strings(al):
        if ALERT_EXPLOIT_RE.search(text):
            errs.append(f"alert{path}: looks like an exploit step. Alerts hold defensive indicators only")
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from sos_report import scan  # type: ignore
        for e in scan(al)[0]:
            errs.append(f"alert redaction: {e}")
    except ImportError:  # pragma: no cover
        pass


def _alert_strings(v, path=""):
    if isinstance(v, str):
        yield path, v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from _alert_strings(x, f"{path}.{k}")
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _alert_strings(x, f"{path}[{i}]")


def check_signal(sig, name, errs):
    if not isinstance(sig, dict):
        errs.append(f"{name}: must be a mapping")
        return
    kinds = [k for k in ("file", "package", "workflow_uses", "dockerfile_from") if k in sig]
    if len(kinds) != 1:
        errs.append(f"{name}: needs exactly one of file, package, workflow_uses, dockerfile_from")
        return
    kind = kinds[0]
    allowed = {kind} | ({"contains"} if kind == "file" else set())
    for k in sig.keys() - allowed:
        errs.append(f"{name}.{k}: unknown field for a {kind} signal")
    if kind == "package":
        p = sig["package"]
        if not isinstance(p, dict):
            errs.append(f"{name}.package: must be a mapping")
            return
        for k in p.keys() - {"ecosystem", "name", "ranges"}:
            errs.append(f"{name}.package.{k}: unknown field")
        for k in ("ecosystem", "name"):
            if not is_str(p.get(k)):
                errs.append(f"{name}.package.{k}: required")
        if "ranges" in p:
            str_list(p["ranges"], f"{name}.package.ranges", errs)
        return
    if not is_str(sig[kind]):
        errs.append(f"{name}.{kind}: must be a non-empty string")
    elif kind == "workflow_uses" and not re.match(r"^[^/\s]+/[^/\s]+$", sig[kind]):
        errs.append(f"{name}.workflow_uses: must look like owner/repo")
    if kind == "file" and "contains" in sig:
        c = sig["contains"]
        if not is_str(c) or len(c) > 200:
            errs.append(f"{name}.contains: a regex of at most 200 characters")
        else:
            try:
                re.compile(c)
            except re.error as e:
                errs.append(f"{name}.contains: invalid regex ({e})")
            else:
                if NESTED_QUANT.search(c):
                    errs.append(f"{name}.contains: nested quantifier such as (a+)+ is not allowed (slow regex)")


def check_detect(det, errs):
    if not isinstance(det, dict):
        errs.append("detect: must be a mapping")
        return
    for k in det.keys() - {"applies_if_any", "affected_if_any"}:
        errs.append(f"detect.{k}: unknown field")
    if not ({"applies_if_any", "affected_if_any"} & det.keys()):
        errs.append("detect: needs applies_if_any or affected_if_any")
    for k in ("applies_if_any", "affected_if_any"):
        if k in det:
            if not isinstance(det[k], list) or not det[k]:
                errs.append(f"detect.{k}: must be a non-empty list")
                continue
            for i, sg in enumerate(det[k]):
                check_signal(sg, f"detect.{k}[{i}]", errs)


def is_str(v, min_len=1):
    return isinstance(v, str) and len(v.strip()) >= min_len


def as_date(v):
    """YAML turns 2026-10-02 into a date object; accept strings too."""
    if isinstance(v, date):
        return v
    if isinstance(v, str):
        try:
            return date.fromisoformat(v)
        except ValueError:
            return None
    return None


def str_list(v, name, errs, min_items=0):
    if not isinstance(v, list):
        errs.append(f"{name}: must be a list")
        return []
    if len(v) < min_items:
        errs.append(f"{name}: needs at least {min_items} item(s)")
    for i, item in enumerate(v):
        if not is_str(item):
            errs.append(f"{name}[{i}]: must be a non-empty string")
    return v


def check_report(d, path: Path) -> tuple[list[str], str | None]:
    errs: list[str] = []
    if not isinstance(d, dict):
        return ["top level must be a mapping"], None
    for k in sorted(TOP_KEYS - d.keys()):
        errs.append(f"missing required field: {k}")
    for k in sorted(d.keys() - TOP_KEYS - OPTIONAL_KEYS):
        errs.append(f"unknown field: {k}")

    rid = d.get("id")
    if "id" in d:
        m = ID_RE.match(rid) if isinstance(rid, str) else None
        if not m:
            errs.append("id: must look like SOS-YYYY-NNNN")
        else:
            if path.parent.name != "schema":  # schema/ holds the example only
                if path.stem != rid:
                    errs.append(f"id: file name {path.name} must be {rid}.yaml")
                if path.parent.name != m.group(1):
                    errs.append(f"id: file must be in a folder named {m.group(1)}")
    if "title" in d and not (is_str(d["title"], 5) and len(d["title"]) <= 120):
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
            if "public" not in dates or as_date(dates.get("public")) is None:
                errs.append("dates.public: required, format YYYY-MM-DD")
            for k in ("happened", "fixed"):
                if dates.get(k) is not None and as_date(dates[k]) is None:
                    errs.append(f"dates.{k}: format YYYY-MM-DD or null")
            h, f = as_date(dates.get("happened")), as_date(dates.get("fixed"))
            if h and f and f < h:
                errs.append("dates: fixed is before happened")
            if (d.get("disclosure") in {"own-incident-fixed", "coordinated-after-fix"}
                    and isinstance(dates, dict) and as_date(dates.get("fixed")) is None):
                errs.append(f"dates.fixed: required when disclosure is {d['disclosure']}")

    rep = d.get("reporter")
    if "reporter" in d:
        if not isinstance(rep, dict):
            errs.append("reporter: must be a mapping")
        else:
            for k in rep.keys() - {"name", "github", "credit"}:
                errs.append(f"reporter.{k}: unknown field")
            if not is_str(rep.get("name")):
                errs.append("reporter.name: required")
            if not isinstance(rep.get("credit"), bool):
                errs.append("reporter.credit: required, true or false")
            gh = rep.get("github")
            if gh is not None and not (is_str(gh) and not gh.startswith("@")):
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
                    str_list(aff[k], f"affected.{k}", errs)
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
                        if not is_str(p.get(k)):
                            errs.append(f"{n}.{k}: required")
                    if "ranges" in p:
                        str_list(p["ranges"], f"{n}.ranges", errs)

    for k in ("summary", "what_happened"):
        if k in d and not is_str(d[k], 20):
            errs.append(f"{k}: at least 20 characters")
    for k in ("how_to_check", "fix"):
        if k in d:
            str_list(d[k], k, errs, min_items=1)

    if "sources" in d:
        src = str_list(d["sources"], "sources", errs)
        for i, u in enumerate(src):
            if isinstance(u, str) and not URL_RE.match(u):
                errs.append(f"sources[{i}]: must be an https URL")
        if d.get("disclosure") == "public-source" and not src:
            errs.append("sources: public-source needs at least one source")

    if "helicopter_check" in d and d["helicopter_check"] is not None and not is_str(d["helicopter_check"]):
        errs.append("helicopter_check: a check id string or null")
    if "tags" in d:
        for i, t in enumerate(str_list(d["tags"], "tags", errs)):
            if isinstance(t, str) and not TAG_RE.match(t):
                errs.append(f"tags[{i}]: lowercase letters, digits and '-' only")
    if "detect" in d:
        check_detect(d["detect"], errs)
    if "alert" in d:
        check_alert(d["alert"], errs)
    if "reviewed_by" in d and d["reviewed_by"] is not None and not is_str(d["reviewed_by"]):
        errs.append("reviewed_by: a GitHub handle or null")
    if d.get("status") == "published" and not is_str(d.get("reviewed_by")):
        errs.append("reviewed_by: required when status is published")
    return errs, rid if isinstance(rid, str) else None


def collect(args: list[str]) -> list[Path]:
    targets = [Path(a) for a in args] or [ROOT / "reports"]
    files: list[Path] = []
    for t in targets:
        if t.is_dir():
            files += sorted(t.rglob("*.yaml"))
        elif t.is_file():
            files.append(t)
        else:
            print(f"error: not found: {t}")
            sys.exit(1)
    return files


def main(argv: list[str]) -> int:
    files = collect(argv)
    seen: dict[str, Path] = {}
    n_err = 0
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            print(f"{f}: invalid YAML: {e}")
            n_err += 1
            continue
        errs, rid = check_report(data, f)
        if rid:
            if rid in seen:
                errs.append(f"duplicate id (also in {seen[rid]})")
            else:
                seen[rid] = f
        for e in errs:
            print(f"{f}: {e}")
        n_err += len(errs)
    print(f"checked {len(files)} file(s): {n_err} error(s)")
    return 1 if n_err else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
