#!/usr/bin/env python3
"""Security news hub: fetch, classify, dedupe, score, and write news/news.json, news/news.xml, news/today.md.

Python standard library only. Sources without a key: 14 security RSS/Atom feeds, Hacker News (Algolia),
Have I Been Pwned latest breaches, ransomware.live, CISA KEV (cisagov mirror).
Optional: context.dev web search when the environment variable CONTEXT_DEV_API_KEY is set.
Feed text is untrusted data. The script stores titles and short summaries only, never full article text.

Usage: python3 scripts/news.py [--since 24h] [--out news] [--offline DIR]
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from email.utils import parsedate_to_datetime

UTC = timezone.utc
UA = "sos-pact-news/0.1 (+https://github.com/sos-pact/sos-pact)"
LIMIT = 500
SUMMARY_CAP = 300
SITE = "https://helicopter.dev/sos"
SEEN_CAP = 5000

FEEDS = [
    ("thehackernews", "https://feeds.feedburner.com/TheHackersNews", "all"),
    ("krebsonsecurity", "https://krebsonsecurity.com/feed/", "all"),
    ("bleepingcomputer", "https://www.bleepingcomputer.com/feed/", "security"),
    ("securityweek", "https://www.securityweek.com/feed/", "all"),
    ("darkreading", "https://www.darkreading.com/rss.xml", "all"),
    ("theregister-security", "https://www.theregister.com/security/headlines.atom", "all"),
    ("therecord", "https://therecord.media/feed", "security"),
    ("helpnetsecurity", "https://www.helpnetsecurity.com/feed/", "all"),
    ("sans-isc", "https://isc.sans.edu/rssfeed.xml", "all"),
    ("ncsc-uk", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "all"),
    ("aws-security-bulletins", "https://aws.amazon.com/security/security-bulletins/feed/", "all"),
    ("github-security-blog", "https://github.blog/security/feed/", "all"),
    ("nodejs-security", "https://nodejs.org/en/feed/vulnerability.xml", "all"),
    ("stepsecurity", "https://www.stepsecurity.io/blog/rss.xml", "all"),
]
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
CONTEXT_DEV_URL = "https://api.context.dev/v1/web/search"
CONTEXT_DEV_QUERIES = ("data breach", "hacked", "zero-day vulnerability",
                       "supply chain attack npm pypi", "ransomware attack")
HN_QUERIES = ("data breach", "hacked", "vulnerability", "ransomware", "supply chain attack", "malware", "CVE")

SECURITY_WORDS = re.compile(
    r"cve-\d|vulnerab|security|advisory|exploit|breach|compromis|malicious|incident|post-?mortem|leak", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

SAAS_DEV = ["github", "gitlab", "bitbucket", "atlassian", "jira", "confluence", "slack", "okta", "auth0", "clerk",
            "supabase", "vercel", "netlify", "stripe", "twilio", "sendgrid", "salesforce", "hubspot", "zendesk",
            "notion", "figma", "linear", "datadog", "sentry", "circleci", "jenkins", "docker", "docker hub",
            "kubernetes", "terraform", "hashicorp", "jetbrains", "vscode", "visual studio code", "cursor", "openai",
            "anthropic", "langchain", "mongodb", "postgres", "redis", "snowflake", "firebase", "shopify", "zoom",
            "microsoft 365", "google workspace", "github actions", "npm", "pypi", "crates.io", "rubygems", "maven",
            "homebrew", "1password", "lastpass", "bitwarden", "cloudflare"]
CLOUD = ["aws", "amazon web services", "azure", "google cloud", "gcp", "cloudflare", "digitalocean", "heroku",
         "fly.io", "render", "railway", "s3", "ec2", "lambda"]
ECOSYSTEMS = ["npm", "pypi", "rubygems", "crates.io", "maven", "go modules", "nuget", "packagist", "docker hub",
              "github actions", "vs code extension"]

CATEGORIES = ("breach", "vulnerability", "supply-chain", "ransomware", "advisory", "other")
RULES = [
    ("ransomware", re.compile(
        r"ransomware|ransom demand|leak site|extortion gang|double extortion|lockbit|akira|qilin|clop\b", re.I)),
    ("supply-chain", re.compile(
        r"supply[- ]chain|malicious (?:npm|pypi|package|extension|gem|crate|docker|image|github action)"
        r"|compromised (?:package|npm|pypi|maintainer|github action|extension)|typosquat"
        r"|backdoored (?:package|library)|trojanized|poisoned (?:package|action)"
        r"|\bnpm\b.*\bmalware|\bpypi\b.*\bmalware|github actions? .*compromis", re.I)),
    ("breach", re.compile(
        r"data breach|breached|\bbreach\b|data leak|leaked data|exposed (?:database|data|records)|stolen data"
        r"|hackers? (?:stole|steal|stolen)|hacked|cyberattack|cyber attack|customer data|records exposed"
        r"|personal data|credentials? (?:leak|dump)|unauthori[sz]ed access", re.I)),
    ("vulnerability", re.compile(
        r"\bcve-\d|vulnerab|zero[- ]day|\brce\b|remote code execution|privilege escalation|exploit"
        r"|patch(?:es|ed)?\b|security update|flaw\b|\bbug\b.*security", re.I)),
    ("advisory", re.compile(
        r"advisory|bulletin|guidance|warns|warning|alert\b|best practice|joint statement|cisa|ncsc", re.I)),
]
CATEGORY_POINTS = {"supply-chain": 40, "breach": 25, "vulnerability": 20, "advisory": 15, "ransomware": 8, "other": 3}
TRACKING = {"fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src", "source", "cmpid", "spm", "feature"}
TITLE_STOP = {"the", "a", "an", "of", "to", "in", "on", "for", "and", "is", "at", "by", "with", "as", "how", "new"}
AGGREGATORS = ("hn", "contextdev")
SOURCE_RANK = {"kev": 0, "hibp": 1, "ransomware.live": 1}


# ---- text ------------------------------------------------------------------------------------------------
def clean(text, cap=600):
    t = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text or ""))).strip()
    return t[:cap].rsplit(" ", 1)[0] + "..." if len(t) > cap else t


def canonical_url(url):
    try:
        p = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return url
    host = p.netloc.lower()
    for pre in ("www.", "m."):
        host = host[len(pre):] if host.startswith(pre) else host
    q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query)
         if not k.lower().startswith("utm_") and k.lower() not in TRACKING]
    path = re.sub(r"/(?:index\.html?|amp)?/?$", "", p.path)
    return urllib.parse.urlunsplit(("https", host, path, urllib.parse.urlencode(q), ""))


def find_terms(text, terms):
    alts = sorted({re.escape(t) for t in terms}, key=len, reverse=True)
    rx = re.compile(r"(?<![\w-])(?:" + "|".join(alts) + r")(?![\w-])", re.I)
    return sorted({m.group(0).lower() for m in rx.finditer(text)})


def extract_cves(text):
    return sorted({m.group(0).upper() for m in CVE_RE.finditer(text)})


def categorize(title, summary="", hint=None):
    if hint:
        return hint
    for scope in (title, f"{title} {summary[:600]}"):  # headline first
        for cat, rx in RULES:
            if rx.search(scope):
                return cat
    return "other"


def parse_dt(text):
    if not text:
        return None
    text = str(text).strip()
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_since(text):
    m = re.fullmatch(r"(\d+)\s*([mhd])", text.strip())
    if not m:
        raise ValueError(f"bad --since {text!r}; use 90m, 24h or 7d")
    return timedelta(**{{"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]: int(m.group(1))})


# ---- items -----------------------------------------------------------------------------------------------
def make_item(title, url, source, published, summary="", hint=None, now=None):
    title, summary = clean(title, 300), clean(summary, 600)
    text = f"{title} {summary}"
    return {
        "id": hashlib.sha1(canonical_url(url).encode()).hexdigest()[:12],
        "title": title, "url": url, "source": source, "sources": [source], "urls": [url],
        "published": (published or now or datetime.now(UTC)).astimezone(UTC).isoformat(),
        "summary": summary, "cves": extract_cves(text), "category": categorize(title, summary, hint),
        "kev": False, "score": 0.0,
    }


def when(item):
    return datetime.fromisoformat(item["published"])


# ---- network ---------------------------------------------------------------------------------------------
class Net:
    def get(self, url, params=None, headers=None):
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read(20_000_000)

    def post(self, url, body, headers=None):
        req = urllib.request.Request(
            url, data=json.dumps(body).encode(), method="POST",
            headers={"User-Agent": UA, "Content-Type": "application/json", **(headers or {})})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read(20_000_000)


# ---- sources ---------------------------------------------------------------------------------------------
def _ns(tag):
    return tag.rsplit("}", 1)[-1]


def parse_feed(xml):
    if isinstance(xml, str):
        xml = xml.encode()
    if re.search(rb"<!ENTITY|<!DOCTYPE[^>]*\[", xml, re.I):  # no entity expansion from untrusted feeds
        raise ValueError("feed uses a DTD with entities")
    out = []
    for el in ET.fromstring(xml).iter():
        if _ns(el.tag) not in ("item", "entry"):
            continue
        row = {"link": ""}
        for ch in el:
            t = _ns(ch.tag)
            if t == "title":
                row["title"] = clean("".join(ch.itertext()), 300)
            elif t == "link":
                if ch.get("href") and ch.get("rel", "alternate") == "alternate":
                    row["link"] = ch.get("href")
                elif ch.text and not row["link"]:
                    row["link"] = ch.text.strip()
            elif t in ("description", "summary", "encoded", "content") and "summary" not in row:
                row["summary"] = clean("".join(ch.itertext()), 600)
            elif t in ("pubDate", "published", "updated", "date") and "date" not in row:
                row["date"] = parse_dt(ch.text)
        if row.get("title"):
            out.append(row)
    return out


def rss_source(name, url, match):
    def fetch(net, since):
        out = []
        for e in parse_feed(net.get(url)):
            d = e.get("date")
            if d is not None and d < since:
                continue
            if match == "security" and not SECURITY_WORDS.search(f"{e['title']} {e.get('summary', '')}"):
                continue
            if e["link"].startswith(("https://", "http://")):
                out.append(make_item(e["title"], e["link"], f"rss:{name}", d, e.get("summary", "")))
        return out
    return fetch


def hn(net, since):
    out = {}
    for q in HN_QUERIES:
        data = json.loads(net.get("https://hn.algolia.com/api/v1/search_by_date", {
            "query": q, "tags": "story", "restrictSearchableAttributes": "title", "hitsPerPage": 30,
            "numericFilters": f"created_at_i>{int(since.timestamp())},points>=10"}))
        for h in data.get("hits", []):
            if not h.get("title") or not h.get("objectID"):
                continue
            link = h.get("url") or f"https://news.ycombinator.com/item?id={h['objectID']}"
            it = make_item(h["title"], link, "hn", datetime.fromtimestamp(h["created_at_i"], UTC),
                           f"Hacker News: {h.get('points', 0)} points, {h.get('num_comments', 0)} comments.")
            out[it["id"]] = it
    return list(out.values())


def hibp(net, since):
    out = []
    for b in json.loads(net.get("https://haveibeenpwned.com/api/v3/breaches")):
        added = parse_dt(b.get("AddedDate"))
        if added is None or added < since or b.get("IsSpamList") or b.get("IsFabricated"):
            continue
        out.append(make_item(
            f"{b.get('Title') or b['Name']} data breach: {b.get('PwnCount') or 0:,} accounts on Have I Been Pwned",
            f"https://haveibeenpwned.com/PwnedWebsites#{b['Name']}", "hibp", added,
            clean(b.get("Description"), 500), hint="breach"))
    return out


def ransomware(net, since):
    out = []
    for v in json.loads(net.get("https://api.ransomware.live/v2/recentvictims")):
        d = parse_dt(v.get("discovered") or v.get("attackdate"))
        url = v.get("url") or ""
        if d is None or d < since or not url.startswith("https://"):
            continue
        name = clean(v.get("victim"), 120) or v.get("domain") or "unnamed victim"
        where = f" ({v['country']})" if v.get("country") else ""
        out.append(make_item(f"{v.get('group', 'Ransomware group')} claims {name}{where}", url,
                             "ransomware.live", d, clean(v.get("description"), 300), hint="ransomware"))
    return out


def kev_entries(catalog, since):
    out = []
    for v in catalog:
        added = parse_dt(v.get("dateAdded"))
        if added is None or added.date() < since.date():
            continue
        name = f"{v.get('vendorProject', '')} {v.get('product', '')}: {v.get('vulnerabilityName', v['cveID'])}"
        it = make_item(f"CISA KEV: {name.strip()}", f"https://nvd.nist.gov/vuln/detail/{v['cveID']}", "kev",
                       added, v.get("shortDescription", ""), hint="vulnerability")
        it["kev"] = True
        it["cves"] = sorted({*it["cves"], v["cveID"]})
        out.append(it)
    return out


def kev_source(net, since):
    last = None
    for url in KEV_URLS:  # cisa.gov first, cisagov mirror when CISA returns 403
        try:
            return kev_entries(json.loads(net.get(url))["vulnerabilities"], since)
        except Exception as e:
            last = e
    raise last


def parse_contextdev(payload, since):
    """Response shape is unverified: accepts a list under results|data|organic|items with title, url|link,
    description|snippet|content and an optional date."""
    rows = next((payload[k] for k in ("results", "data", "organic", "items") if isinstance(payload.get(k), list)), [])
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        title, url = r.get("title"), r.get("url") or r.get("link")
        if not title or not isinstance(url, str) or not url.startswith("http"):
            continue
        d = next((parse_dt(r[k]) for k in ("publishedDate", "published", "date", "published_at") if r.get(k)), None)
        if d is not None and d < since:
            continue
        out.append(make_item(title, url, "contextdev", d,
                             r.get("description") or r.get("snippet") or r.get("content") or ""))
    return out


def contextdev(net, since):
    key = os.environ["CONTEXT_DEV_API_KEY"]
    out = []
    for q in CONTEXT_DEV_QUERIES:
        raw = net.post(CONTEXT_DEV_URL, {"query": f"{q} news last 24 hours", "maxResults": 10},
                       {"Authorization": f"Bearer {key}"})
        out += parse_contextdev(json.loads(raw), since)
    return out


def registry(env=None):
    env = os.environ if env is None else env
    srcs = [(f"rss:{n}", rss_source(n, u, m)) for n, u, m in FEEDS]
    srcs += [("hn", hn), ("hibp", hibp), ("ransomware.live", ransomware), ("kev", kev_source)]
    if env.get("CONTEXT_DEV_API_KEY"):
        srcs.append(("contextdev", contextdev))
    return srcs


# ---- dedupe ----------------------------------------------------------------------------------------------
def _tokens(title):
    return {w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in TITLE_STOP and len(w) > 1}


def title_similarity(a, b):
    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        return 0.0
    jac = len(ta & tb) / len(ta | tb)
    seq = SequenceMatcher(None, " ".join(sorted(ta)), " ".join(sorted(tb))).ratio()
    return max(jac, seq * 0.95)


def same_story(a, b):
    if {canonical_url(u) for u in a["urls"]} & {canonical_url(u) for u in b["urls"]}:
        return True
    close = abs(when(a) - when(b)) <= timedelta(days=3)
    sim = title_similarity(a["title"], b["title"])
    if close and sim >= 0.8:
        return True
    ca, cb = set(a["cves"]), set(b["cves"])
    return bool(close and ca & cb and len(ca) <= 2 and len(cb) <= 2 and sim >= 0.25)


def _rank(it):
    return (any(it["source"].startswith(p) for p in AGGREGATORS), SOURCE_RANK.get(it["source"], 2), -len(it["summary"]))


def merge(group):
    ordered = sorted(group, key=_rank)
    best = dict(ordered[0])
    best["sources"] = list(dict.fromkeys(s for g in ordered for s in g["sources"]))
    best["urls"] = list(dict.fromkeys(u for g in ordered for u in g["urls"]))
    best["published"] = min(g["published"] for g in group)
    best["summary"] = max((g["summary"] for g in group), key=len)
    best["cves"] = sorted({c for g in group for c in g["cves"]})
    cats = [g["category"] for g in group if g["category"] != "other"]
    if best["category"] == "other" and cats:
        best["category"] = cats[0]
    best["kev"] = any(g["kev"] for g in group)
    return best


def dedupe(items):
    parent = list(range(len(items)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    order = sorted(range(len(items)), key=lambda i: items[i]["published"])
    for n, i in enumerate(order):
        for j in order[n + 1:]:
            if when(items[j]) - when(items[i]) > timedelta(days=3):
                break
            if find(i) != find(j) and same_story(items[i], items[j]):
                parent[find(j)] = find(i)
    groups = {}
    for i, it in enumerate(items):
        groups.setdefault(find(i), []).append(it)
    return [g[0] if len(g) == 1 else merge(g) for g in groups.values()]


# ---- score -----------------------------------------------------------------------------------------------
def score(item, now):
    text = f"{item['title']} {item['summary']}"
    s = float(CATEGORY_POINTS.get(item["category"], 3))
    if find_terms(text, SAAS_DEV):
        s += 25
    if find_terms(text, ECOSYSTEMS):
        s += 20
    if find_terms(text, CLOUD):
        s += 12
    if item["cves"]:
        s += 5
    if item["kev"]:
        s += 30
    s += min(15, 5 * (len(set(item["sources"])) - 1))
    age_h = (now - when(item)).total_seconds() / 3600
    s += 8 if age_h < 6 else 3 if age_h < 24 else 0
    return round(max(0.0, min(100.0, s)), 1)


# ---- outputs ---------------------------------------------------------------------------------------------
def public(item):
    return {"id": item["id"], "title": item["title"], "url": item["url"], "source": item["source"],
            "published": item["published"], "category": item["category"], "score": item["score"],
            "cves": item["cves"], "summary": clean(item["summary"], SUMMARY_CAP)}


def to_json(items, now):
    top = sorted(items, key=lambda i: i["published"], reverse=True)[:LIMIT]
    return json.dumps({"generated": now.isoformat(), "count": len(top), "items": [public(i) for i in top]},
                      indent=1, ensure_ascii=False) + "\n", top


def to_atom(items, now):
    def ts(iso):
        return datetime.fromisoformat(iso).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    q = True

    def esc(s, quoted=False):
        t = html.escape(s, quote=False)
        return t.replace('"', "&quot;") if quoted else t

    out = ['<?xml version="1.0" encoding="utf-8"?>', '<feed xmlns="http://www.w3.org/2005/Atom">',
           "<title>SOS Pact security news</title>", f'<link href="{SITE}"/>',
           f'<link rel="self" href="https://raw.githubusercontent.com/sos-pact/sos-pact/main/news/news.xml"/>',
           f"<id>{SITE}/news</id>", f"<updated>{ts(now.isoformat())}</updated>"]
    for i in items:
        out.append(f'<entry><title>{esc(i["title"])}</title><link href="{esc(i["url"], q)}"/>'
                   f'<id>urn:sos-pact:news:{i["id"]}</id><updated>{ts(i["published"])}</updated>'
                   f'<summary>{esc(clean(i["summary"], SUMMARY_CAP))}</summary>'
                   f'<category term="{esc(i["category"], q)}"/><source><title>{esc(i["source"])}</title></source></entry>')
    out.append("</feed>")
    return "\n".join(out) + "\n"


def to_digest(items, now):
    cutoff = now - timedelta(hours=24)
    recent = sorted((i for i in items if when(i) >= cutoff), key=lambda i: (-i["score"], i["published"]))[:20]
    lines = ["# Security news, last 24 hours", "", f"Generated {now.strftime('%Y-%m-%d %H:%M')} UTC. "
             f"{len(recent)} top items by relevance. Machine-readable: [news.json](news.json).", ""]
    if not recent:
        lines.append("No items in the last 24 hours.")
    for n, i in enumerate(recent, 1):
        cves = f" ({', '.join(i['cves'][:3])})" if i["cves"] else ""
        title = i["title"].replace("[", "(").replace("]", ")")
        lines.append(f"{n}. **[{title}]({i['url']})**{cves}  ")
        lines.append(f"   {i['category']} | score {i['score']:g} | {i['source']} | {i['published'][:16].replace('T', ' ')} UTC")
        if i["summary"]:
            lines.append(f"   {clean(i['summary'], 200)}")
    return "\n".join(lines) + "\n"


def write_atomic(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


# ---- pipeline --------------------------------------------------------------------------------------------
def run(since, out, net=None, sources=None, now=None):
    now = now or datetime.now(UTC)
    net = net or Net()
    os.makedirs(out, exist_ok=True)
    state_path = os.path.join(out, "state.json")
    state = load_json(state_path, {})
    seen = state.get("seen", {})
    health = state.get("sources", {})
    todo = sources if sources is not None else registry()

    def go(pair):
        name, fn = pair
        try:
            return name, fn(net, since), None
        except Exception as e:  # one source failing never stops the others
            return name, [], f"{type(e).__name__}: {e}"[:200]

    fresh, fetched, errors = [], {}, {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for name, got, err in pool.map(go, todo):
            h = health.setdefault(name, {})
            if err:
                errors[name] = err
                h["fails"] = h.get("fails", 0) + 1
                h["last_error"] = err
            else:
                h.update(fails=0, last_error=None)
                fetched[name] = len(got)
                fresh += got

    old = load_json(os.path.join(out, "news.json"), {}).get("items", [])
    existing = []
    for r in old:  # public fields only; rebuild the internal shape
        if isinstance(r, dict) and r.get("id") and r.get("url") and r.get("published"):
            existing.append({**r, "sources": [r.get("source", "")], "urls": [r["url"]], "kev": r.get("source") == "kev",
                             "cves": r.get("cves", []), "summary": r.get("summary", ""), "category": r.get("category", "other")})
    merged = dedupe(existing + fresh)
    new_ids = [i["id"] for i in merged if i["id"] not in seen]
    for it in merged:
        it["score"] = score(it, now)
    text, top = to_json(merged, now)
    # skip rewriting generated files when the item set did not change, so the Action commits nothing
    prev = load_json(os.path.join(out, "news.json"), {})
    if [(i["id"], i["score"]) for i in prev.get("items", [])] != [(i["id"], i["score"]) for i in map(public, top)]:
        write_atomic(os.path.join(out, "news.json"), text)
        write_atomic(os.path.join(out, "news.xml"), to_atom(top, now))
    if _digest_changed(out, top, now):
        write_atomic(os.path.join(out, "today.md"), to_digest(top, now))
    for i in new_ids:
        seen[i] = now.isoformat()
    state["seen"] = dict(sorted(seen.items(), key=lambda kv: kv[1])[-SEEN_CAP:])
    state["sources"] = health
    write_atomic(state_path, json.dumps(state, indent=1, sort_keys=True) + "\n")
    return {"fetched": fetched, "errors": errors, "new": len(new_ids), "total": len(top)}


def _digest_changed(out, top, now):
    path = os.path.join(out, "today.md")
    body = to_digest(top, now).split("\n", 3)[3:]  # ignore the timestamp line
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().split("\n", 3)[3:] != body
    except OSError:
        return True


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--since", default="24h", help="look-back window: 90m, 24h, 7d (default 24h)")
    ap.add_argument("--out", default="news", help="output directory (default news)")
    a = ap.parse_args(argv)
    now = datetime.now(UTC)
    res = run(now - parse_since(a.since), a.out, now=now)
    print(f"new={res['new']} total={res['total']} sources_ok={len(res['fetched'])} "
          f"sources_failed={len(res['errors'])} items_fetched={sum(res['fetched'].values())}")
    for name, err in sorted(res["errors"].items()):
        print(f"  failed {name}: {err}", file=sys.stderr)
    return 0 if res["fetched"] else 1


if __name__ == "__main__":
    sys.exit(main())
