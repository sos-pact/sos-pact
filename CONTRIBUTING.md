# Contributing

Thank you for sharing. Read [PACT.md](PACT.md) and [DISCLOSURE.md](DISCLOSURE.md) first.

## Ways to contribute

- Sign the pact (a line in SIGNATORIES.md).
- Send a public report: an issue form, or a pull request with a file in `reports/` (see [reports/README.md](reports/README.md)).
- Send a hole in someone else's software **privately**. Never in an issue or pull request.
- Let your coding agent report for you: `sos_report.py submit` sends a checked report to the private intake only. Maintainers review, redact and publish it ([agents/README.md](agents/README.md)).
- Improve the schema, the validator or the docs.

## Review rules

Private intake: reports from `sos_report.py submit` arrive as private security advisories. Only maintainers can read them. The reviewer redacts, picks the disclosure path, contacts the vendor when the report is about someone else's software, and publishes it as a file in `reports/` only after the rules below.

1. A maintainer reviews every report. The reviewer is not the author, and their handle goes in `reviewed_by`.
2. The reviewer checks the disclosure path first. If the report is about someone else's unpatched software, it is closed and the reporter is pointed to the private path. The text is removed from the public thread if it contains details.
3. The reviewer checks redaction: no secrets, internal hostnames, customer data, personal data or step-by-step exploit details.
4. The reviewer checks facts and sources. Claims need a source or first-hand knowledge. Sources must be https URLs.
5. `python3 scripts/validate.py` must pass.
6. A report is merged with status `published`. Corrections later are normal pull requests. Withdrawals set status `withdrawn` (see DISCLOSURE.md).
7. Review target: first answer within 7 days.

## Style

- Plain words, short sentences, present facts in order.
- Say what you know and what you do not know.
- Name technologies and versions exactly. Use UTC dates, YYYY-MM-DD.
- `how_to_check` and `fix` are numbered steps a startup with no security person can follow.
- No hype, no blame, no marketing. Do not name an individual employee as the cause.

## What gets rejected

- Unpatched issues in someone else's software (use the private path).
- Secrets, tokens, internal hostnames, customer data, personal data.
- Working exploits or step-by-step attack instructions.
- Unverifiable claims, rumours, and attacks on people or companies.
- Ads or sales text, including for helicopter.dev.
- Content you do not have the right to share under CC-BY-4.0.
- AI-generated text that nobody checked. If you used an AI tool, you are responsible for every fact.

## Licence

By contributing you agree that reports and data are CC-BY-4.0 ([LICENSE-DATA](LICENSE-DATA)) and that code and schemas are MIT ([LICENSE](LICENSE)).
