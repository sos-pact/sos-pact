import json
import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import triage  # noqa: E402

yaml = pytest.importorskip("yaml")
EXAMPLE = Path(__file__).resolve().parent.parent / "schema" / "example.report.yaml"
TODAY = date(2026, 12, 3)
FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"


def base(**kw):
    d = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    d.update(kw)
    return d


def payload(d):
    return {"summary": d["title"],
            "description": "### Title\n\nx\n\n### Full report (YAML)\n\n```yaml\n"
                           + yaml.safe_dump(d, sort_keys=False) + "```\n"}


@pytest.fixture
def root(tmp_path):
    (tmp_path / "reports" / "2026").mkdir(parents=True)
    (tmp_path / "index.json").write_text(json.dumps({"reports": []}))
    return tmp_path


def run(root, d_or_payload):
    p = d_or_payload if "description" in d_or_payload else payload(d_or_payload)
    return triage.triage(p, root, TODAY)


def draft_of(root, res):
    return yaml.safe_load((root / "triage" / "drafts" / f"{res['draft']}.yaml").read_text())


def test_own_fixed(root):
    res = run(root, base())
    assert res["class"] == "own-fixed" and res["draft"] == "SOS-2026-0001"
    d = draft_of(root, res)
    assert d["status"] == "draft" and d["reviewed_by"] == "pending"
    assert triage.sos_report.schema_errors(d) == []
    assert not (root / "reports" / "2026" / "SOS-2026-0001.yaml").exists()


def test_third_party_has_email_and_90_days(root):
    res = run(root, base(disclosure="coordinated-after-fix", title="Auth bypass in examplelib login"))
    assert res["class"] == "third-party"
    notes = (root / res["notes"]).read_text()
    assert "2027-03-03" in notes and "Vendor email draft" in notes
    assert str(draft_of(root, res)["dates"]["public"]) == "2027-03-03"


def test_not_security(root):
    res = run(root, base(title="Our team prefers tabs over spaces now",
                         summary="We changed the formatting style in the team handbook this week.",
                         what_happened="We held a meeting and agreed on a new formatting style for code."))
    assert res["class"] == "not-security" and res["draft"] is None
    assert (root / res["notes"]).exists()


@pytest.mark.parametrize("p", [
    {"summary": "hi", "description": "no yaml here"},
    {"summary": "x", "description": "```yaml\n- just\n- a list\n```"},
    None,
])
def test_spam(root, p):
    if p is None:
        p = payload(base(summary="Best casino bonus, click here for free money and more text here"))
    res = run(root, p)
    assert res["class"] == "spam" and res["draft"] is None
    assert list((root / "triage" / "drafts").glob("SOS-*.yaml")) == []


def test_dedupe_against_reports_and_index(root):
    (root / "index.json").write_text(json.dumps({"reports": [
        {"id": "SOS-2026-0007", "title": "Example - a CI token was readable from pull request builds",
         "affected": {"packages": []}}]}))
    res = run(root, base())
    assert [h["id"] for h in res["duplicates"]] == ["SOS-2026-0007"]
    assert res["draft"] == "SOS-2026-0008"  # next free id follows the highest known
    assert "SOS-2026-0007" in (root / res["notes"]).read_text()


def test_dedupe_same_package_lower_bar(root):
    pk = [{"ecosystem": "npm", "name": "examplelib", "ranges": ["<1.0.0"]}]
    r = {"id": "SOS-2026-0003", "title": "examplelib login check can be skipped",
         "kind": "vulnerability", "affected": {"packages": pk}}
    (root / "reports" / "2026" / "SOS-2026-0003.yaml").write_text(yaml.safe_dump(r))
    res = run(root, base(title="examplelib login bypass", affected={"stacks": [], "services": [], "packages": pk}))
    assert res["duplicates"] and res["duplicates"][0]["shared_packages"] == ["examplelib"]


def test_no_duplicate_for_unrelated(root):
    (root / "index.json").write_text(json.dumps({"reports": [
        {"id": "SOS-2026-0002", "title": "Log4Shell remote code execution", "affected": {"packages": []}}]}))
    assert run(root, base())["duplicates"] == []


def test_fake_aws_key_flagged_and_masked(root):
    d = base(what_happened=f"A workflow printed the token {FAKE_AWS} in its logs during a secret review, "
                           "and we rotated it right away after we saw it in the log.")
    res = run(root, d)
    assert any("AWS access key" in f for f in res["findings"])
    assert FAKE_AWS not in (root / "triage" / "drafts" / f"{res['draft']}.yaml").read_text()
    assert "[REDACTED]" in (root / "triage" / "drafts" / f"{res['draft']}.yaml").read_text()
    assert FAKE_AWS not in (root / res["notes"]).read_text()


def test_secret_outside_yaml_flagged(root):
    p = payload(base())
    p["description"] = f"my key {FAKE_AWS}\n" + p["description"]
    res = run(root, p)
    assert any("outside YAML" in f for f in res["findings"])


def test_cli_offline_file(root, tmp_path, capsys):
    f = tmp_path / "p.json"
    f.write_text(json.dumps(payload(base())))
    assert triage.main(["--root", str(root), "process", "--file", str(f), "--today", "2026-12-03"]) == 0
    assert "class: own-fixed" in capsys.readouterr().out


def test_model_hook_returns_none():
    assert triage.summarize_with_model({}, None) is None
