import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import news  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "news"
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
SINCE = NOW - timedelta(hours=24)


class FakeNet:
    """No network: maps URL to fixture bytes; anything else raises."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, params=None, headers=None):
        self.calls.append(url)
        if url not in self.routes:
            raise OSError("no route " + url)
        return self.routes[url]

    def post(self, url, body, headers=None):
        return self.routes[url]


def test_canonical_url_strips_tracking():
    assert news.canonical_url("http://www.Example.com/a/?utm_source=x&id=1#frag") == "https://example.com/a?id=1"
    assert news.canonical_url("https://m.example.com/a/index.html") == "https://example.com/a"


def test_categorize_and_cves():
    assert news.categorize("Malicious npm package steals tokens") == "supply-chain"
    assert news.categorize("LockBit claims a hospital") == "ransomware"
    assert news.categorize("Quarterly results") == "other"
    assert news.categorize("anything", hint="breach") == "breach"
    assert news.extract_cves("see cve-2026-1111 and CVE-2026-1111") == ["CVE-2026-1111"]


def test_title_similarity_and_dedupe():
    a = news.make_item("Acme Gateway flaw lets attackers run code", "https://a.example/1", "rss:a", NOW)
    b = news.make_item("Acme Gateway flaw lets attackers run code!", "https://b.example/2", "hn", NOW)
    c = news.make_item("Unrelated bakery news", "https://c.example/3", "rss:c", NOW)
    d = news.make_item("Different title", "https://www.a.example/1?utm_source=z", "rss:d", NOW)
    out = news.dedupe([a, b, c, d])
    assert len(out) == 2
    merged = next(i for i in out if "Acme" in i["title"])
    assert merged["source"] == "rss:a"  # aggregator loses to the primary source
    assert set(merged["sources"]) == {"rss:a", "hn", "rss:d"}


def test_dedupe_by_shared_cve():
    a = news.make_item("Vendor X patches CVE-2026-5000 in product", "https://a.example/1", "rss:a", NOW)
    b = news.make_item("CVE-2026-5000 exploited against Vendor X product", "https://b.example/2", "rss:b", NOW)
    assert len(news.dedupe([a, b])) == 1


def test_feed_parse_and_security_filter():
    got = news.rss_source("t", "http://f", "security")(FakeNet({"http://f": (FIX / "feed.xml").read_bytes()}), SINCE)
    assert [i["title"] for i in got] == ["Malicious npm package steals tokens"]
    assert got[0]["category"] == "supply-chain" and got[0]["cves"] == ["CVE-2026-1111"]
    assert "<p>" not in got[0]["summary"]


def test_feed_rejects_entities():
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><rss><channel><item><title>&a;</title></item></channel></rss>'
    try:
        news.parse_feed(bomb)
    except ValueError:
        return
    raise AssertionError("entity feed accepted")


def test_kev():
    got = news.kev_source(FakeNet({news.KEV_URLS[1]: (FIX / "kev.json").read_bytes()}), SINCE)
    assert len(got) == 1 and got[0]["kev"] and got[0]["cves"] == ["CVE-2026-2222"]


def test_score_orders_supply_chain_above_other():
    sc = news.make_item("Malicious npm package hits GitHub Actions", "https://a.example/1", "rss:a", NOW, now=NOW)
    ot = news.make_item("Quarterly results", "https://a.example/2", "rss:a", NOW, now=NOW)
    assert news.score(sc, NOW) > news.score(ot, NOW)
    assert 0 <= news.score(sc, NOW) <= 100


def test_contextdev_only_with_key():
    assert not any(n == "contextdev" for n, _ in news.registry({}))
    assert any(n == "contextdev" for n, _ in news.registry({"CONTEXT_DEV_API_KEY": "k"}))
    rows = {"results": [{"title": "Breach at Foo", "url": "https://foo.example/b", "snippet": "s"}, {"title": "x"}]}
    assert len(news.parse_contextdev(rows, SINCE)) == 1


def test_registry_has_all_free_sources():
    names = [n for n, _ in news.registry({})]
    assert sum(n.startswith("rss:") for n in names) == 14
    assert {"hn", "hibp", "ransomware.live", "kev"} <= set(names)


def test_run_outputs_and_idempotent(tmp_path):
    net = FakeNet({"http://f": (FIX / "feed.xml").read_bytes(), news.KEV_URLS[1]: (FIX / "kev.json").read_bytes()})
    srcs = [("rss:t", news.rss_source("t", "http://f", "all")), ("kev", news.kev_source), ("bad", news.hn)]
    out = str(tmp_path / "news")
    r = news.run(SINCE, out, net=net, sources=srcs, now=NOW)
    assert r["errors"].keys() == {"bad"} and r["new"] == r["total"] == 3
    data = json.loads((tmp_path / "news" / "news.json").read_text())
    assert data["count"] == 3
    keys = {"id", "title", "url", "source", "published", "category", "score", "cves", "summary"}
    assert all(set(i) == keys and len(i["summary"]) <= 300 for i in data["items"])
    pubs = [i["published"] for i in data["items"]]
    assert pubs == sorted(pubs, reverse=True)
    assert "<feed" in (tmp_path / "news" / "news.xml").read_text()
    assert "# Security news" in (tmp_path / "news" / "today.md").read_text()
    state = json.loads((tmp_path / "news" / "state.json").read_text())
    assert len(state["seen"]) == 3 and state["sources"]["bad"]["fails"] == 1
    before = (tmp_path / "news" / "news.json").read_text()
    r2 = news.run(SINCE, out, net=net, sources=srcs, now=NOW + timedelta(minutes=15))
    assert r2["new"] == 0
    assert (tmp_path / "news" / "news.json").read_text() == before  # unchanged items: no rewrite, no commit


def test_limit_and_since_parse():
    assert news.parse_since("90m") == timedelta(minutes=90) and news.parse_since("7d") == timedelta(days=7)
    items = [news.make_item(f"t{i}", f"https://e.example/{i}", "s", NOW - timedelta(minutes=i)) for i in range(520)]
    for i in items:
        i["score"] = 1
    _, top = news.to_json(items, NOW)
    assert len(top) == news.LIMIT and top[0]["title"] == "t0"
