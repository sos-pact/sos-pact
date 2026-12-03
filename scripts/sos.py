#!/usr/bin/env python3
"""Check a repo against every SOS Pact report. Python 3.10+, stdlib only.

    python3 sos.py check [PATH] [--index FILE|URL] [--json] [--osv] [--verbose]

Prints one verdict per report: AFFECTED (with evidence and fix), CHECK BY HAND
(the report's how_to_check steps) or NOT AFFECTED (with the reason).
Code never leaves your machine: the repo is read locally and the index is only
downloaded. With --osv, package names and versions (nothing else) are sent to
https://api.osv.dev/v1/querybatch. Exit code 1 if anything is AFFECTED, else 0.
An unknown version-range form or an unreadable version is never NOT AFFECTED:
it becomes CHECK BY HAND.

Reports may carry a `detect:` block (schema v0, optional): `applies_if_any` signals
(no match -> NOT AFFECTED, match -> CHECK BY HAND with the evidence) and
`affected_if_any` signals (match -> AFFECTED). Signals are `file` (glob, optional
`contains` regex), `package`, `workflow_uses` and `dockerfile_from`. Reports without a
`detect:` block and without anything to match by machine are listed once under
"General lessons" and never change the exit code.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

PACT_REPO = "sos-pact/sos-pact"
DEFAULT_INDEX = f"https://raw.githubusercontent.com/{PACT_REPO}/main/index.json"
OSV_URL = "https://api.osv.dev/v1/querybatch"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".next", ".pnpm-store"}

DETECT_SKIP_DIRS = SKIP_DIRS | {"vendor", "dist", "build"}
MAX_SCAN_FILES = 20000          # files listed per run; beyond this the scan is "truncated"
MAX_FILE_BYTES = 1_000_000      # files above 1 MB are never read
MAX_READ_BYTES = 300_000_000    # total bytes read per run for `contains` signals
MAX_EVIDENCE = 5                # evidence entries per signal

# ---------------------------------------------------------------- versions

_VER = re.compile(r"^v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?$")


def parse_version(s):
    """-> (nums tuple, prerelease tuple or None) or None when not semver-like."""
    if not isinstance(s, str):
        return None
    m = _VER.match(s.strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    nums += [0] * (4 - len(nums))
    while len(nums) > 4 and nums[-1] == 0:
        nums.pop()
    pre = None
    if m.group(2):
        pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m.group(2).split("."))
    return tuple(nums), pre


def _key(v):
    nums, pre = v
    # A release sorts after its prereleases.
    return (nums, (1,) if pre is None else (0, pre))


def cmp_version(a, b):
    ka, kb = _key(a), _key(b)
    return (ka > kb) - (ka < kb)


_CMP = re.compile(r"^(>=|<=|==|=|>|<)?\s*(\S+)$")


def parse_range(text):
    """Range text -> list of OR-ed alternatives, each a list of (op, version).

    Forms handled: ">=1.0.0 <2.0.0" (space = AND), "a, b" and "a || b" (OR),
    "=1.2.3", "==1.2.3" and bare "1.2.3" (exact), "<=1.2.3", "*". Returns None for
    anything else (caret, tilde, hyphen, x-ranges, non-semver versions...).
    """
    if not isinstance(text, str) or not text.strip():
        return None
    alts = []
    for part in re.split(r"\|\||,", text):
        toks = part.split()
        if not toks:
            return None
        if toks == ["*"]:
            alts.append([])
            continue
        comps = []
        i = 0
        while i < len(toks):
            t = toks[i]
            if t in (">=", "<=", ">", "<", "=", "=="):  # operator separated by a space
                if i + 1 >= len(toks):
                    return None
                t += toks[i + 1]
                i += 1
            m = _CMP.match(t)
            if not m:
                return None
            v = parse_version(m.group(2))
            if v is None:
                return None
            op = m.group(1) or "="
            comps.append(("=" if op == "==" else op, v))
            i += 1
        alts.append(comps)
    return alts


def in_range(version_str, range_texts):
    """True / False / None (None = cannot decide: CHECK BY HAND)."""
    v = parse_version(version_str)
    if v is None:
        return None
    unknown = False
    for rt in range_texts:
        alts = parse_range(rt)
        if alts is None:
            unknown = True
            continue
        for comps in alts:
            ok = True
            for op, bound in comps:
                c = cmp_version(v, bound)
                if not {">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "=": c == 0}[op]:
                    ok = False
                    break
            if ok:
                return True
    if unknown:
        return None
    if v[1] is not None:  # installed prerelease outside the range: advisories are loose about these
        return None
    return False


# ---------------------------------------------------------------- inventory

class Item:
    __slots__ = ("eco", "name", "version", "file")

    def __init__(self, eco, name, version, file):
        self.eco, self.name, self.version, self.file = eco, name, version, file

    def key(self):
        return (self.eco, self.name, self.version, self.file)


def norm_name(eco, name):
    n = name.strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", n).lower()
    if eco in ("actions", "docker", "npm"):
        return n.lower()
    return n


ECO_ALIASES = {
    "npm": "npm", "pypi": "pypi", "go": "go", "crates.io": "crates", "cargo": "crates",
    "rubygems": "rubygems", "github actions": "actions", "github-actions": "actions", "docker": "docker",
}
OSV_ECO = {"npm": "npm", "pypi": "PyPI", "go": "Go", "crates": "crates.io", "rubygems": "RubyGems"}


def _read(p):
    try:
        return Path(p).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def parse_package_lock(text, f):
    try:
        d = json.loads(text)
    except ValueError:
        return []
    out = []
    pk = d.get("packages")
    if isinstance(pk, dict):
        for path, e in pk.items():
            if not path or not isinstance(e, dict) or e.get("link"):
                continue
            name = e.get("name") or path.rsplit("node_modules/", 1)[-1]
            if e.get("version"):
                out.append(Item("npm", name, e["version"], f))
    else:
        def walk(deps):
            for name, e in (deps or {}).items():
                if isinstance(e, dict):
                    if e.get("version"):
                        out.append(Item("npm", name, e["version"], f))
                    walk(e.get("dependencies"))
        walk(d.get("dependencies"))
    return out


def parse_pnpm_lock(text, f):
    out, in_pk = [], False
    for line in text.splitlines():
        if re.match(r"^\S", line):
            in_pk = line.startswith("packages:")
            continue
        if not in_pk:
            continue
        m = re.match(r"^  ['\"]?/?((?:@[^/@\s'\"]+/)?[^@/\s'\"]+)@([^\s(:'\"]+)", line)  # v6+ and v9
        if not m:
            m = re.match(r"^  ['\"]?/((?:@[^/\s]+/)?[^/\s]+)/([0-9][^\s_(:'\"]*)", line)  # v5
        if m:
            out.append(Item("npm", m.group(1), m.group(2), f))
    return out


def parse_yarn_lock(text, f):
    out, name = [], None
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#") and line.rstrip().endswith(":"):
            spec = line.rstrip()[:-1].split(",")[0].strip().strip('"')
            i = spec.rfind("@")
            name = spec[:i] if i > 0 else None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and name:
            out.append(Item("npm", name, m.group(1), f))
            name = None
    return out


def parse_requirements(text, f):
    out = []
    for line in text.splitlines():
        line = line.split(" #")[0].split(";")[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s,\\]+)", line)
        if m:
            out.append(Item("pypi", m.group(1), m.group(2), f))
    return out


def parse_toml_packages(text, eco, f):
    """[[package]] blocks with name/version (poetry.lock, uv.lock, Cargo.lock)."""
    out, cur, in_pkg = [], {}, False

    def flush():
        if cur.get("name") and cur.get("version"):
            out.append(Item(eco, cur["name"], cur["version"], f))

    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            if in_pkg:
                flush()
            cur, in_pkg = {}, s == "[[package]]"
            continue
        if in_pkg and not line[:1].isspace():
            m = re.match(r'^(name|version)\s*=\s*"([^"]*)"', line)
            if m:
                cur[m.group(1)] = m.group(2)
    if in_pkg:
        flush()
    return out


def parse_pipfile_lock(text, f):
    try:
        d = json.loads(text)
    except ValueError:
        return []
    out = []
    for sec in ("default", "develop"):
        for name, e in (d.get(sec) or {}).items():
            v = (e or {}).get("version", "")
            if v.startswith("=="):
                out.append(Item("pypi", name, v[2:], f))
    return out


def parse_go(text, f, is_sum):
    out, seen = [], set()
    for line in text.splitlines():
        line = line.split("//")[0].strip()
        if line.startswith("require "):
            line = line[8:].strip()
        m = re.match(r"^(\S+)\s+(v\S+?)(/go\.mod)?(?:\s+h1:\S+)?$", line)
        if not m or (is_sum and m.group(3)):
            continue
        v = m.group(2).replace("+incompatible", "")
        if (m.group(1), v) not in seen:
            seen.add((m.group(1), v))
            out.append(Item("go", m.group(1), v, f))
    return out


def parse_gemfile_lock(text, f):
    out = []
    for line in text.splitlines():
        m = re.match(r"^    ([^\s()]+) \(([^)]+)\)$", line)
        if m:
            v = re.match(r"^\d+(?:\.\d+)*(?:\.[A-Za-z0-9]+)*", m.group(2))
            ver = m.group(2)
            pm = re.match(r"^(\d+(?:\.\d+)*)-(?:x86|arm|aarch|java|jruby|mingw|mswin|universal|ruby|darwin|linux|x64)", ver)
            if pm:
                ver = pm.group(1)
            out.append(Item("rubygems", m.group(1), ver, f))
    return out


def parse_workflow(text, f):
    out = []
    for line in text.splitlines():
        line = line.split(" #")[0]
        m = re.match(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s]+)", line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith(("./", "docker://")) or "@" not in ref:
            continue
        spec, version = ref.rsplit("@", 1)
        parts = spec.split("/")
        if len(parts) < 2:
            continue
        out.append(Item("actions", "/".join(parts[:2]).lower(), version, f))
    return out


def parse_dockerfile(text, f):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", line, re.I)
        if not m or m.group(1).lower() == "scratch" or m.group(1).startswith("$"):
            continue
        img = m.group(1).split("@")[0]
        name, tag = img, ""
        if ":" in img.rsplit("/", 1)[-1]:
            name, tag = img.rsplit(":", 1)
        out.append(Item("docker", name.lower(), tag or None, f))
    return out


def inventory(root):
    root = Path(root)
    items = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root))
            low = fn.lower()
            parts = Path(rel).parts
            if fn == "package-lock.json" or fn == "npm-shrinkwrap.json":
                items += parse_package_lock(_read(p), rel)
            elif fn == "pnpm-lock.yaml":
                items += parse_pnpm_lock(_read(p), rel)
            elif fn == "yarn.lock":
                items += parse_yarn_lock(_read(p), rel)
            elif re.match(r"^requirements.*\.txt$", low):
                items += parse_requirements(_read(p), rel)
            elif fn in ("poetry.lock", "uv.lock"):
                items += parse_toml_packages(_read(p), "pypi", rel)
            elif fn == "Pipfile.lock":
                items += parse_pipfile_lock(_read(p), rel)
            elif fn == "go.sum":
                items += parse_go(_read(p), rel, True)
            elif fn == "go.mod":
                items += parse_go(_read(p), rel, False)
            elif fn == "Cargo.lock":
                items += parse_toml_packages(_read(p), "crates", rel)
            elif fn == "Gemfile.lock":
                items += parse_gemfile_lock(_read(p), rel)
            elif low.endswith((".yml", ".yaml")) and (
                (len(parts) >= 3 and parts[-3:-1] == (".github", "workflows"))
                or (".github" in parts and low in ("action.yml", "action.yaml"))
            ):
                items += parse_workflow(_read(p), rel)
            elif low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                items += parse_dockerfile(_read(p), rel)
    seen, out = set(), []
    for it in items:
        if it.key() not in seen:
            seen.add(it.key())
            out.append(it)
    return out


# ---------------------------------------------------------------- matching

_PLAIN_NAME = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._\-]*(?:[/:][A-Za-z0-9._\-]+)*$")


def _partial_probe(item, ranges):
    """Floating action tags such as v35 or v2.1: test the lowest and highest version they could point to."""
    m = re.match(r"^v?(\d+)(?:\.(\d+))?$", item.version or "")
    if not m:
        return in_range(item.version, ranges)
    lo = f"{m.group(1)}.{m.group(2) or 0}.0"
    hi = f"{m.group(1)}.{m.group(2) or 999999}.999999"
    a, b = in_range(lo, ranges), in_range(hi, ranges)
    if a is True and b is True:
        return True
    if a is False and b is False:
        # a range could sit between the two probes; only trust it if no bound lies inside
        for rt in ranges:
            alts = parse_range(rt) or []
            for comps in alts:
                for _, bound in comps:
                    if cmp_version(parse_version(lo), bound) < 0 <= cmp_version(parse_version(hi), bound):
                        return None
        return False
    return None


def evaluate(report, inv, declared=None):
    """-> (verdict, details). verdict in AFFECTED / CHECK / NOT_AFFECTED.

    details["general"] is True when nothing in the report can be matched by machine."""
    declared = declared or {}
    pkgs = (report.get("affected") or {}).get("packages") or []
    if not pkgs:
        return "CHECK", {"general": True,
                         "reason": "No package or version to match by machine (incident, lesson or misconfiguration). Follow the steps."}
    matchable = False
    grouped = {}
    for p in pkgs:
        grouped.setdefault((p["ecosystem"], p["name"]), []).append(p.get("ranges") or [])
    evidence, check_reasons, ok_reasons = [], [], []
    for (eco_raw, name), range_lists in grouped.items():
        eco = ECO_ALIASES.get(eco_raw.strip().lower())
        if eco is None:
            check_reasons.append(f"{name} ({eco_raw}): ecosystem is not inventoried by sos.py")
            continue
        if not _PLAIN_NAME.match(name):
            check_reasons.append(f"'{name}' is a description, not an exact package name")
            continue
        matchable = True
        ranges = None if any(not r for r in range_lists) else [x for r in range_lists for x in r]
        want = norm_name(eco, name)
        hits = [i for i in inv if i.eco == eco and norm_name(eco, i.name) == want]
        if not hits and (eco, norm_name(eco, name)) in declared:
            check_reasons.append(f"{name} is declared in {declared[(eco, norm_name(eco, name))]} but no pinned version was found")
            continue
        if not hits:
            where = "any workflow" if eco == "actions" else "any Dockerfile" if eco == "docker" else "any lockfile"
            ok_reasons.append(f"{name} not in {where}")
            continue
        pkg_ok = []
        for h in hits:
            if ranges is None:
                check_reasons.append(f"{name} {h.version} found in {h.file}, but the report gives no version range")
                continue
            r = _partial_probe(h, ranges) if eco == "actions" else in_range(h.version, ranges)
            if r is True:
                evidence.append({"file": h.file, "ecosystem": eco_raw, "package": h.name, "version": h.version,
                                 "range": " | ".join(ranges)})
            elif r is None:
                check_reasons.append(f"{name} {h.version} in {h.file}: version or range form not comparable by machine (ranges: {' | '.join(ranges)})")
            else:
                pkg_ok.append(f"{h.name} {h.version} is outside {' | '.join(ranges)}")
        if pkg_ok:
            ok_reasons.append("; ".join(sorted(set(pkg_ok))))
    if evidence:
        return "AFFECTED", {"evidence": evidence}
    if check_reasons:
        return "CHECK", {"reason": "; ".join(check_reasons), "general": not matchable}
    return "NOT_AFFECTED", {"reason": "; ".join(ok_reasons)}


# ---------------------------------------------------------------- detect signals

def _expand_braces(pat):
    m = re.search(r"\{([^{}]*)\}", pat)
    if not m:
        return [pat]
    out = []
    for alt in m.group(1).split(","):
        out += _expand_braces(pat[:m.start()] + alt + pat[m.end():])
    return out


def _glob_one(pat):
    i, out = 0, ""
    while i < len(pat):
        if pat.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pat.startswith("**", i):
            out += ".*"
            i += 2
        elif pat[i] == "*":
            out += "[^/]*"
            i += 1
        elif pat[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pat[i])
            i += 1
    return re.compile(out)


_GLOB_CACHE = {}


def glob_matcher(pat):
    """Glob -> function(rel_path). `**` crosses folders, `*` and `?` do not, `{a,b}` is allowed.
    A pattern without "/" matches the file name in any folder (like .gitignore)."""
    if pat not in _GLOB_CACHE:
        res = [_glob_one(x) for x in _expand_braces(pat)]
        base_only = "/" not in pat
        _GLOB_CACHE[pat] = lambda rel: any(r.fullmatch(rel.rsplit("/", 1)[-1] if base_only else rel) for r in res)
    return _GLOB_CACHE[pat]


class Scan:
    """Lazy, capped view of a repo's files for detect signals. Never leaves the machine."""

    def __init__(self, root):
        self.root = Path(root)
        self.files = []
        self.truncated = False
        self._cache, self._cache_bytes, self._read_bytes = {}, 0, 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in DETECT_SKIP_DIRS)
            for fn in sorted(filenames):
                if len(self.files) >= MAX_SCAN_FILES:
                    self.truncated = True
                    return
                p = Path(dirpath) / fn
                if p.is_symlink():
                    continue
                self.files.append(p.relative_to(self.root).as_posix())

    def find(self, pattern):
        m = glob_matcher(pattern)
        return [f for f in self.files if m(f)]

    def text(self, rel):
        """File text, or None when it is too big, binary, unreadable or the read budget is spent."""
        if rel in self._cache:
            return self._cache[rel]
        p = self.root / rel
        try:
            size = p.stat().st_size
            if size > MAX_FILE_BYTES:
                return None
            if self._read_bytes + size > MAX_READ_BYTES:
                self.truncated = True
                return None
            data = p.read_bytes()
        except OSError:
            return None
        self._read_bytes += len(data)
        txt = None if b"\0" in data[:8192] else data.decode("utf-8", errors="replace")
        if txt is not None and self._cache_bytes + len(txt) < 64_000_000:
            self._cache[rel] = txt
            self._cache_bytes += len(txt)
        return txt


def declared_names(scan):
    """Packages named (without a pinned version) in manifests -> {(eco, name): file}."""
    out = {}
    for rel in scan.files:
        base = rel.rsplit("/", 1)[-1]
        low = base.lower()
        if base == "package.json":
            try:
                d = json.loads(scan.text(rel) or "")
            except ValueError:
                continue
            for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                v = d.get(sec) if isinstance(d, dict) else None
                for n in (v if isinstance(v, dict) else {}):
                    out.setdefault(("npm", norm_name("npm", n)), rel)
        elif re.match(r"^requirements.*\.txt$", low):
            for line in (scan.text(rel) or "").splitlines():
                m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
                if m and not line.lstrip().startswith("-"):
                    out.setdefault(("pypi", norm_name("pypi", m.group(1))), rel)
        elif base in ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "environment.yml"):
            for t in set(re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]*", scan.text(rel) or "")):
                out.setdefault(("pypi", norm_name("pypi", t)), rel)
        elif base == "Gemfile":
            for m in re.finditer(r"""^\s*gem\s+['"]([^'"]+)['"]""", scan.text(rel) or "", re.M):
                out.setdefault(("rubygems", m.group(1)), rel)
    return out


SIGNAL_KEYS = ("file", "package", "workflow_uses", "dockerfile_from")


def recognised(sigs):
    return [x for x in (sigs or []) if isinstance(x, dict) and any(k in x for k in SIGNAL_KEYS)]


def describe(sig):
    if "file" in sig:
        return f"file {sig['file']}" + (f" containing /{sig['contains']}/" if sig.get("contains") else "")
    if "package" in sig:
        p = sig["package"] or {}
        return f"package {p.get('ecosystem', '?')} {p.get('name', '?')}" + (f" {' | '.join(p['ranges'])}" if p.get("ranges") else "")
    if "workflow_uses" in sig:
        return f"workflow using {sig['workflow_uses']}"
    return f"Dockerfile FROM {sig.get('dockerfile_from')}"


def describe_all(sigs, limit=6):
    d = [describe(x) for x in sigs]
    return ", ".join(d[:limit]) + (f" and {len(d) - limit} more" if len(d) > limit else "")


class Ctx:
    def __init__(self, root):
        self.inv = inventory(root)
        self.scan = Scan(root)
        self.declared = declared_names(self.scan)


def match_signal(sig, ctx, strict=False):
    """-> list of evidence dicts (empty = no match)."""
    d = describe(sig)
    out = []
    if "file" in sig:
        rx = None
        if sig.get("contains"):
            try:
                rx = re.compile(sig["contains"], re.M)
            except re.error:
                return []
        for rel in ctx.scan.find(str(sig["file"])):
            if rx is None:
                out.append({"signal": d, "file": rel})
            else:
                txt = ctx.scan.text(rel)
                m = rx.search(txt) if txt else None
                if m:
                    out.append({"signal": d, "file": rel, "detail": m.group(0)[:80]})
            if len(out) >= MAX_EVIDENCE:
                break
    elif "package" in sig:
        p = sig["package"] or {}
        eco = ECO_ALIASES.get(str(p.get("ecosystem", "")).strip().lower())
        name = str(p.get("name", ""))
        if eco and name:
            want, ranges = norm_name(eco, name), p.get("ranges") or []
            for i in ctx.inv:
                if i.eco == eco and norm_name(eco, i.name) == want:
                    if ranges:
                        r = in_range(i.version, ranges)
                        if r is False or (strict and r is not True):
                            continue
                    out.append({"signal": d, "file": i.file, "package": i.name, "version": i.version,
                                "range": " | ".join(ranges) or "any version"})
            if not ranges and not out and (eco, want) in ctx.declared:
                out.append({"signal": d, "file": ctx.declared[(eco, want)], "package": name, "version": None, "range": "any version"})
    elif "workflow_uses" in sig:
        want = str(sig["workflow_uses"]).lower()
        for i in ctx.inv:
            if i.eco == "actions" and i.name == want:
                out.append({"signal": d, "file": i.file})
    elif "dockerfile_from" in sig:
        want = str(sig["dockerfile_from"]).lower()
        for i in ctx.inv:
            if i.eco == "docker" and (i.name == want or i.name.endswith("/" + want)):
                out.append({"signal": d, "file": i.file, "detail": f"{i.name}:{i.version or 'latest'}"})
    return out[:MAX_EVIDENCE]


def match_any(sigs, ctx, strict=False):
    ev = []
    for s in sigs:
        ev += match_signal(s, ctx, strict)
    return ev


def short_evidence(ev, limit=8):
    parts = []
    for e in ev:
        t = e["file"] + (f" ({e['detail']})" if e.get("detail") else "")
        if e.get("package"):
            t = f"{e['package']} in {e['file']}"
        if t not in parts:
            parts.append(t)
    return "; ".join(parts[:limit]) + (f" and {len(parts) - limit} more" if len(parts) > limit else "")


def decide(report, ctx):
    """-> (verdict, details). verdict in AFFECTED / CHECK / NOT_AFFECTED / GENERAL."""
    verdict, det = evaluate(report, ctx.inv, ctx.declared)
    if verdict == "AFFECTED":
        return verdict, det
    detect = report.get("detect") or {}
    aff, app = recognised(detect.get("affected_if_any")), recognised(detect.get("applies_if_any"))
    if not aff and not app:
        return ("GENERAL", det) if verdict == "CHECK" and det.get("general") else (verdict, det)
    ev = match_any(aff, ctx, strict=True)
    if ev:
        return "AFFECTED", {"evidence": ev}
    if not app:
        return ("GENERAL", det) if verdict == "CHECK" and det.get("general") else (verdict, det)
    ev = match_any(app, ctx)
    if not ev:
        if ctx.scan.truncated:
            return "CHECK", {"reason": f"scan limit reached before finding {describe_all(app)}; check by hand", "evidence": []}
        return "NOT_AFFECTED", {"reason": f"no {describe_all(app)} in this repo"}
    if verdict == "NOT_AFFECTED":
        return verdict, det
    return "CHECK", {"reason": f"found {short_evidence(ev)}", "evidence": ev}


# ---------------------------------------------------------------- OSV

def osv_post(queries):
    """POST to OSV. Sends only ecosystem, package name and version."""
    req = urllib.request.Request(OSV_URL, data=json.dumps({"queries": queries}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "sos-pact-check"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
        return json.load(r)


def osv_check(inv):
    pairs = sorted({(i.eco, i.name, i.version) for i in inv if i.eco in OSV_ECO and i.version})
    found = []
    for n in range(0, len(pairs), 500):
        chunk = pairs[n:n + 500]
        res = osv_post([{"package": {"name": nm, "ecosystem": OSV_ECO[e]}, "version": v} for e, nm, v in chunk])
        for (e, nm, v), r in zip(chunk, res.get("results", [])):
            ids = sorted(x["id"] for x in (r or {}).get("vulns", []) if "id" in x)
            if ids:
                found.append({"ecosystem": OSV_ECO[e], "package": nm, "version": v, "osv_ids": ids})
    return found


# ---------------------------------------------------------------- output

def load_index(src):
    if re.match(r"^https?://", src):
        req = urllib.request.Request(src, headers={"User-Agent": "sos-pact-check"})
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return json.load(r)
    return json.loads(Path(src).read_text(encoding="utf-8"))


def run_check(root, index, osv=False):
    ctx = Ctx(root)
    inv = ctx.inv
    res = {"affected": [], "check_by_hand": [], "general_lessons": [], "not_affected": []}
    for r in index["reports"]:
        verdict, det = decide(r, ctx)
        base = {"id": r["id"], "title": r["title"], "url": r["url"]}
        if verdict == "AFFECTED":
            res["affected"].append({**base, "evidence": det["evidence"], "fix": r["fix"]})
        elif verdict == "CHECK":
            res["check_by_hand"].append({**base, "reason": det["reason"], "evidence": det.get("evidence", []),
                                         "how_to_check": r["how_to_check"], "fix": r["fix"]})
        elif verdict == "GENERAL":
            res["general_lessons"].append({**base, "how_to_check": r["how_to_check"], "fix": r["fix"]})
        else:
            res["not_affected"].append({**base, "reason": det["reason"]})
    res["osv"] = osv_check(inv) if osv else None
    res["inventory"] = {e: sum(1 for i in inv if i.eco == e) for e in sorted({i.eco for i in inv})}
    res["scan_truncated"] = ctx.scan.truncated
    return res


def render(res, verbose=False, osv=False):
    a, c, n = res["affected"], res["check_by_hand"], res["not_affected"]
    g = res.get("general_lessons", [])
    o = res["osv"] or []
    L = ["# SOS check", ""]
    inv = ", ".join(f"{v} {k}" for k, v in res["inventory"].items()) or "nothing found"
    L += [f"Inventory (read locally, nothing uploaded): {inv}.", ""]
    L += [f"AFFECTED: {len(a) + (1 if o else 0)} | CHECK BY HAND: {len(c)} | GENERAL LESSONS: {len(g)} | NOT AFFECTED: {len(n)}", ""]
    if res.get("scan_truncated"):
        L += ["Note: the repo is larger than the scan limits; some files were not read. Nothing was marked NOT AFFECTED on that basis.", ""]
    L += ["## AFFECTED", ""]
    if not a and not o:
        L += ["None.", ""]
    for x in a:
        L += [f"### {x['id']}: {x['title']}", x["url"], ""]
        for e in x["evidence"]:
            if e.get("package") and e.get("version"):
                L.append(f"- Evidence: `{e['file']}`: {e['package']} {e['version']} matches {e['range']}")
            else:
                L.append(f"- Evidence: `{e['file']}`: {e['signal']}" + (f" ({e['detail']})" if e.get("detail") else ""))
        L += ["", "Fix:"] + [f"{i}. {s}" for i, s in enumerate(x["fix"], 1)] + [""]
    if o:
        L += ["### OSV: known vulnerabilities (via api.osv.dev)", ""]
        for x in o:
            L.append(f"- {x['package']} {x['version']} ({x['ecosystem']}): {', '.join(x['osv_ids'])}")
        L.append("")
    L += ["## CHECK BY HAND", ""]
    if not c:
        L += ["None.", ""]
    for x in c:
        L += [f"### {x['id']}: {x['title']}", x["url"], f"Why: {x['reason']}", "", "Steps:"]
        L += [f"{i}. {s}" for i, s in enumerate(x["how_to_check"], 1)] + [""]
    L += ["## General lessons (read once)", "", "Nothing in this repo can confirm or rule these out. They never change the exit code.", ""]
    if not g:
        L += ["None.", ""]
    for x in g:
        L.append(f"- {x['id']}: {x['title']} ({x['url']})")
        if verbose:
            L += [f"  {i}. {st}" for i, st in enumerate(x["how_to_check"], 1)]
    L += [""] if g else []
    L += ["## NOT AFFECTED", ""]
    if verbose:
        L += [f"- {x['id']}: {x['reason']}" for x in n] or ["None."]
    else:
        L += [f"{len(n)} reports (use --verbose to list the reasons)."]
    if osv:
        L += ["", "Note: --osv sent package names and versions only to api.osv.dev."]
    return "\n".join(L) + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "report":
        sib = Path(__file__).resolve().parent / "sos_report.py"
        if not sib.exists():
            print("error: sos_report.py not found next to sos.py", file=sys.stderr)
            return 2
        import runpy
        sys.argv = [str(sib)] + argv[1:]
        runpy.run_path(str(sib), run_name="__main__")
        return 0
    ap = argparse.ArgumentParser(prog="sos.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check a repo against every SOS report")
    c.add_argument("path", nargs="?", default=".")
    c.add_argument("--index", default=DEFAULT_INDEX, help="index.json file path or URL (default: %(default)s)")
    c.add_argument("--json", action="store_true", help="machine-readable output for agents")
    c.add_argument("--osv", action="store_true",
                   help="also query api.osv.dev; sends package names and versions ONLY, nothing else")
    c.add_argument("--verbose", action="store_true", help="list reasons for NOT AFFECTED reports")
    sub.add_parser("report", help="forward to sos_report.py (draft and send a report)")
    args = ap.parse_args(argv)
    if not Path(args.path).is_dir():
        print(f"error: {args.path} is not a directory", file=sys.stderr)
        return 2
    try:
        index = load_index(args.index)
    except (OSError, ValueError) as e:
        print(f"error: cannot read index {args.index}: {e}", file=sys.stderr)
        return 2
    try:
        res = run_check(args.path, index, args.osv)
    except OSError as e:
        print(f"error: OSV query failed: {e}", file=sys.stderr)
        return 2
    if args.json:
        res["summary"] = {"affected": len(res["affected"]) + (1 if res["osv"] else 0),
                          "check_by_hand": len(res["check_by_hand"]),
                          "general_lessons": len(res["general_lessons"]), "not_affected": len(res["not_affected"])}
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        sys.stdout.write(render(res, args.verbose, args.osv))
    return 1 if (res["affected"] or res["osv"]) else 0


if __name__ == "__main__":
    sys.exit(main())
