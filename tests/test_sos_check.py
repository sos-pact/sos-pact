import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sos  # noqa: E402

FX = ROOT / "tests" / "fixtures"
INDEX = ROOT / "index.json"


def run(path, capsys, *extra):
    code = sos.main(["check", str(path), "--index", str(INDEX), "--json", *extra])
    return code, json.loads(capsys.readouterr().out)


def ids(res, key):
    return {x["id"] for x in res[key]}


def make_index(tmp_path, packages, rid="SOS-2099-0001"):
    idx = {"version": 0, "repo": "x/x", "count": 1, "reports": [{
        "id": rid, "title": "t", "kind": "vulnerability", "dates": {"public": "2099-01-01"},
        "affected": {"stacks": [], "packages": packages, "services": []},
        "how_to_check": ["look"], "fix": ["fix it"], "tags": [], "url": "https://example.test/r"}]}
    p = tmp_path / "index.json"
    p.write_text(json.dumps(idx))
    return p


def test_index_is_current():
    import build_index
    assert build_index.main(["--check"]) == 0


def test_next_affected(capsys):
    code, res = run(FX / "next-affected", capsys)
    assert code == 1
    assert "SOS-2025-0002" in ids(res, "affected")
    ev = next(x for x in res["affected"] if x["id"] == "SOS-2025-0002")["evidence"][0]
    assert (ev["file"], ev["package"], ev["version"]) == ("package-lock.json", "next", "14.2.10")


def test_next_safe(capsys):
    code, res = run(FX / "next-safe", capsys)
    assert code == 0 and not res["affected"]
    r = next(x for x in res["not_affected"] if x["id"] == "SOS-2025-0002")
    assert "next 14.2.30 is outside" in r["reason"] and ">=14.0.0 <14.2.25" in r["reason"]


def test_workflow_tj_actions_affected(capsys):
    code, res = run(FX / "actions-affected", capsys)
    assert code == 1 and "SOS-2025-0001" in ids(res, "affected")


def test_action_without_workflow_not_affected(capsys):
    code, res = run(FX / "next-safe", capsys)
    r = next(x for x in res["not_affected"] if x["id"] == "SOS-2025-0001")
    assert "not in any workflow" in r["reason"]


def test_report_without_packages_is_check_by_hand(capsys):
    _, res = run(FX / "next-safe", capsys)
    x = next(x for x in res["check_by_hand"] if x["id"] == "SOS-2025-0004")
    assert x["how_to_check"]


def test_text_output_and_verbose(capsys):
    assert sos.main(["check", str(FX / "next-affected"), "--index", str(INDEX)]) == 1
    out = capsys.readouterr().out
    assert "## AFFECTED" in out and "SOS-2025-0002" in out and "Fix:" in out
    assert "reports (use --verbose" in out
    sos.main(["check", str(FX / "next-safe"), "--index", str(INDEX), "--verbose"])
    assert "is outside" in capsys.readouterr().out


def test_poetry_and_cargo_parse():
    inv = {(i.eco, i.name, i.version) for i in sos.inventory(FX / "poetry-app")}
    assert inv == {("pypi", "Ultra_Lytics", "8.3.41"), ("pypi", "requests", "2.31.0")}
    inv = {(i.eco, i.name, i.version) for i in sos.inventory(FX / "cargo-app")}
    assert inv == {("crates", "serde", "1.0.200"), ("crates", "tokio", "1.37.0")}


def test_other_lockfiles_parse():
    assert {(i.name, i.version) for i in sos.inventory(FX / "go-app")} == {("github.com/pkg/errors", "v0.9.1")}
    assert {(i.name, i.version) for i in sos.inventory(FX / "gem-app")} == {("rack", "2.2.8"), ("nokogiri", "1.16.2")}
    assert {(i.name, i.version) for i in sos.inventory(FX / "yarn-app") if i.eco == "npm"} == {("@scope/pkg", "1.1.2"), ("left-pad", "1.3.0")}
    inv = sos.inventory(FX / "pnpm-app")
    assert {(i.name, i.version) for i in inv if i.eco == "npm"} == {("@scope/pkg", "1.1.2"), ("next", "14.2.10")}
    assert [(i.name, i.version) for i in inv if i.eco == "docker"] == [("node", "20.11-alpine")]


def test_poetry_matches_normalised_name(tmp_path, capsys):
    idx = make_index(tmp_path, [{"ecosystem": "PyPI", "name": "ultra-lytics", "ranges": ["8.3.41, 8.3.42"]}])
    code = sos.main(["check", str(FX / "poetry-app"), "--index", str(idx), "--json"])
    assert code == 1 and json.loads(capsys.readouterr().out)["affected"][0]["id"] == "SOS-2099-0001"


def test_unknown_range_form_is_check_by_hand(tmp_path, capsys):
    idx = make_index(tmp_path, [{"ecosystem": "npm", "name": "next", "ranges": ["^14.1 || weird"]}])
    code = sos.main(["check", str(FX / "next-safe"), "--index", str(idx), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert code == 0 and not res["not_affected"] and res["check_by_hand"][0]["id"] == "SOS-2099-0001"


def test_vague_name_and_unsupported_ecosystem_are_check(tmp_path, capsys):
    idx = make_index(tmp_path, [{"ecosystem": "npm", "name": "many packages (see list)", "ranges": []}])
    sos.main(["check", str(FX / "next-safe"), "--index", str(idx), "--json"])
    assert json.loads(capsys.readouterr().out)["check_by_hand"]
    idx = make_index(tmp_path, [{"ecosystem": "Maven", "name": "a:b", "ranges": ["<1.0"]}])
    sos.main(["check", str(FX / "next-safe"), "--index", str(idx), "--json"])
    assert json.loads(capsys.readouterr().out)["check_by_hand"]


def test_missing_ranges_is_check(tmp_path, capsys):
    idx = make_index(tmp_path, [{"ecosystem": "npm", "name": "next"}])
    sos.main(["check", str(FX / "next-safe"), "--index", str(idx), "--json"])
    assert json.loads(capsys.readouterr().out)["check_by_hand"]


def test_floating_action_tag_cases(tmp_path, capsys):
    idx = make_index(tmp_path, [{"ecosystem": "GitHub Actions", "name": "tj-actions/changed-files", "ranges": [">=35.2.0 <35.5.0"]}])
    sos.main(["check", str(FX / "actions-affected"), "--index", str(idx), "--json"])
    res = json.loads(capsys.readouterr().out)
    assert res["check_by_hand"] and not res["affected"]  # v35 may or may not resolve into the range


def test_range_forms():
    f = sos.in_range
    assert f("2.14.1", [">=2.0-beta9 <2.3.1, >=2.4 <2.12.2, >=2.13.0 <2.15.0"]) is True
    assert f("2.3.5", [">=2.0-beta9 <2.3.1, >=2.4 <2.12.2"]) is False
    assert f("19.1.1", [">=19.0.0 <19.0.1 || >=19.1.0 <19.1.2"]) is True
    assert f("1.0.16", ["1.0.16"]) is True and f("1.0.17", ["1.0.16"]) is False
    assert f("5.6.1", ["=5.6.1"]) is True
    assert f("45.0.8", ["<=45.0.7"]) is False
    assert f("15.0.0-canary.3", [">=15.0.0 <15.2.3"]) is None
    assert f("1.2.3", ["~1.2"]) is None and f("1.2.3rc1", ["<2"]) is None


def test_osv_mocked(monkeypatch, capsys):
    sent = []

    def fake(queries):
        sent.extend(queries)
        return {"results": [{"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}]} if q["package"]["name"] == "react" else {} for q in queries]}

    monkeypatch.setattr(sos, "osv_post", fake)
    code, res = run(FX / "next-safe", capsys, "--osv")
    assert code == 1
    assert res["osv"] == [{"ecosystem": "npm", "package": "react", "version": "18.3.1", "osv_ids": ["GHSA-xxxx-yyyy-zzzz"]}]
    assert all(set(q) == {"package", "version"} and set(q["package"]) == {"name", "ecosystem"} for q in sent)
    sos.main(["check", str(FX / "next-safe"), "--index", str(INDEX), "--osv"])
    assert "GHSA-xxxx-yyyy-zzzz" in capsys.readouterr().out
