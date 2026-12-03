import json
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import sos_report  # noqa: E402

yaml = pytest.importorskip("yaml")
EXAMPLE = Path(__file__).resolve().parent.parent / "schema" / "example.report.yaml"


def write(tmp_path, data, name="r.yaml"):
    p = tmp_path / name
    p.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return str(p)


def good():
    return yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))


def test_new_writes_skeleton_that_parses(tmp_path, capsys):
    out = tmp_path / "sos-report.yaml"
    assert sos_report.main(["new", "--out", str(out)]) == 0
    d = yaml.safe_load(out.read_text())
    assert d["status"] == "draft" and d["disclosure"] == "own-incident-fixed"
    assert str(d["dates"]["public"]) == sos_report.date.today().isoformat()
    assert sos_report.main(["new", "--out", str(out)]) == 1  # no overwrite


def test_check_passes_filled_example(tmp_path):
    assert sos_report.main(["check", write(tmp_path, good())]) == 0


@pytest.mark.parametrize("secret", [
    "key AKIAIOSFODNN7EXAMPLE here",
    "-----BEGIN RSA PRIVATE KEY-----",
    "server at 10.0.3.7 was open",
    "contact bob@example.com for details",
    "host db.prod.internal was open",
])
def test_check_catches_leaks(tmp_path, secret):
    d = good()
    d["what_happened"] = "We found the problem. " + secret
    assert sos_report.main(["check", write(tmp_path, d)]) == 1


def test_exploit_word_is_only_a_warning(tmp_path, capsys):
    d = good()
    d["how_to_check"] = ["Look for the payload in logs."]
    assert sos_report.main(["check", write(tmp_path, d)]) == 0
    assert "WARNING" in capsys.readouterr().out


API = "repos/sos-pact/sos-pact/security-advisories/reports"
OK = mock.Mock(returncode=0, stdout='{"html_url": "https://github.com/sos-pact/sos-pact/security/advisories/GHSA-aaaa-bbbb-cccc", "ghsa_id": "GHSA-aaaa-bbbb-cccc"}', stderr="")


def test_submit_sends_private_report(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "stdin", mock.Mock(readline=mock.Mock(side_effect=AssertionError("prompt"))))
    with mock.patch.object(sos_report.shutil, "which", return_value="/usr/bin/gh"), \
         mock.patch.object(sos_report.subprocess, "run", side_effect=[mock.Mock(returncode=0), OK]) as run:
        assert sos_report.main(["submit", write(tmp_path, good())]) == 0
    cmd = run.call_args_list[1][0][0]
    assert cmd == ["gh", "api", "--method", "POST", API, "--input", "-"]
    assert "issue" not in cmd
    payload = json.loads(run.call_args_list[1][1]["input"])
    assert payload["severity"] == "medium" and "```yaml" in payload["description"]
    out = capsys.readouterr().out
    assert "GHSA-aaaa-bbbb-cccc" in out and "Not public until maintainers publish it" in out


@pytest.mark.parametrize("disclosure", ["coordinated-after-fix", "public-source"])
def test_submit_accepts_every_disclosure(tmp_path, monkeypatch, disclosure):
    monkeypatch.chdir(tmp_path)
    d = good()
    d["disclosure"] = disclosure
    d["sources"] = d.get("sources") or ["https://example.com/advisory"]
    with mock.patch.object(sos_report.shutil, "which", return_value="/usr/bin/gh"), \
         mock.patch.object(sos_report.subprocess, "run", side_effect=[mock.Mock(returncode=0), OK]):
        assert sos_report.main(["submit", write(tmp_path, d)]) == 0


def test_submit_blocks_secret_and_sends_nothing(tmp_path):
    d = good()
    d["what_happened"] = "We found the problem. key AKIAIOSFODNN7EXAMPLE here"
    with mock.patch.object(sos_report.shutil, "which", return_value="/usr/bin/gh"), \
         mock.patch.object(sos_report.subprocess, "run") as run:
        assert sos_report.main(["submit", write(tmp_path, d)]) == 2
    run.assert_not_called()


def test_submit_dry_run_never_calls_subprocess(tmp_path, capsys):
    with mock.patch.object(sos_report.subprocess, "run") as run:
        rc = sos_report.main(["submit", write(tmp_path, good()), "--dry-run"])
    assert rc == 0 and "DRY RUN" in capsys.readouterr().out
    run.assert_not_called()


def test_submit_without_gh_writes_private_fallback(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    with mock.patch.object(sos_report.shutil, "which", return_value=None), \
         mock.patch.object(sos_report.subprocess, "run") as run:
        assert sos_report.main(["submit", write(tmp_path, good())]) == 1
    run.assert_not_called()
    assert json.loads((tmp_path / "sos-report.private.json").read_text())["summary"]
    assert "security@helicopter.dev" in capsys.readouterr().out


def test_submit_masks_long_hex(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    d = good()
    d["what_happened"] = "We found the problem in commit " + "a1b2c3d4" * 5 + " of the repo."
    with mock.patch.object(sos_report.shutil, "which", return_value="/usr/bin/gh"), \
         mock.patch.object(sos_report.subprocess, "run", side_effect=[mock.Mock(returncode=0), OK]) as run:
        assert sos_report.main(["submit", write(tmp_path, d)]) == 0
    sent = run.call_args_list[1][1]["input"]
    assert "[REDACTED]" in sent and "a1b2c3d4a1b2c3d4" not in sent
    assert "what_happened" in capsys.readouterr().out


def test_render_has_form_headings():
    out = sos_report.render(good())
    for h in ("### Title", "### How to check", "### Fix", "### Sources"):
        assert h in out
