# Maintainer triage

Private reports arrive as GitHub private vulnerability reports (sent by `scripts/sos_report.py submit`).

Each morning, with `gh` logged in as a maintainer:

1. `python3 scripts/triage.py list` shows advisories in triage or draft.
2. `python3 scripts/triage.py process GHSA-xxxx-xxxx-xxxx` for each one. Offline: `process --file payload.json`.
3. Read `triage/drafts/<id>.notes.md`: class (own-fixed, third-party, not-security, spam), redaction findings, duplicate hits, and for third-party a vendor email draft and the 90-day date.
4. Edit the draft `triage/drafts/SOS-YYYY-NNNN.yaml`, set `reviewed_by`, run `python3 scripts/validate.py`, then open a pull request that moves it to `reports/`. Triage never writes to `reports/`.

Send no vendor email and publish nothing without a maintainer decision. No model is called; `summarize_with_model()` is the hook for later.
