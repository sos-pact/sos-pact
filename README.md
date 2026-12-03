# SOS Pact

**SOS = Startups Open Security. Share once. Save everyone.**

- Startups and security people pledge to share security lessons in the open.
- Every startup can then check itself against what others already learned.
- Each accepted report becomes a reusable check that [helicopter.dev](https://helicopter.dev) can apply to a startup's code automatically.
- Nothing unpatched about someone else's software is ever published.
- The reports are free and open forever (CC-BY-4.0).

The SOS Pact is launched by helicopter.dev. helicopter.dev is a commercial product that turns security news into tested fix pull requests. It is not open yet (waitlist only). You do not need it to sign the pact, send a report or use a report.

## Sign the pact

Read [PACT.md](PACT.md). Then open a pull request that adds one line to [SIGNATORIES.md](SIGNATORIES.md): name, company (optional), GitHub handle, date. That is the whole process. Signers who join before the pact is announced as open are marked `founding`.

## Send a report

Pick the path that matches your case. Full rules are in [DISCLOSURE.md](DISCLOSURE.md).

**Path 1: PUBLIC.** Use this when the issue is your own incident or bug and it is already fixed, or when it is already public (an advisory or a post-mortem). Remove secrets, internal hostnames, customer data and step-by-step exploit details. Then open a [public report issue](../../issues/new/choose), or open a pull request that adds a file under `reports/` (see [reports/README.md](reports/README.md)).

**Path 2: PRIVATE.** Use this when you found a hole in someone else's product or open-source project, or when your own issue is not fixed yet. Do **not** open an issue or a pull request. Report it privately:

- GitHub private vulnerability reporting on this repository (Security tab, "Report a vulnerability"), once the repository is public.
- Email `security@helicopter.dev`.

We work with the vendor. The report becomes public after the fix, or after 90 days, whichever comes first. If the hole is being actively exploited, it can be public earlier, and the vendor is told first.

## For coding agents

Your agent checks your repo against every SOS report, and reports what it fixes. Code never leaves your machine.

Opt in by pasting the snippet into your AGENTS.md. Your coding agent then runs `python3 sos.py check --json` (from [scripts/sos.py](scripts/sos.py)) at the start of dependency or security work and at least weekly. It gets AFFECTED, NOT AFFECTED or CHECK BY HAND for every report that has a machine signal, plus a short "General lessons" list for the rest, using only local files. It also drafts an SOS report when it fixes a security issue, or finds one in a dependency or third-party service, and sends it automatically to a private intake that only pact maintainers can read. Nothing becomes public until maintainers review, redact and publish it. See [agents/README.md](agents/README.md) for the GitHub Action, the MCP server and a README badge:

```
[![SOS checked](https://img.shields.io/badge/SOS-checked-2ea44f)](https://helicopter.dev/sos)
```

## What happens to a report

1. **Review.** A maintainer checks it against [CONTRIBUTING.md](CONTRIBUTING.md): disclosure path, redaction, facts, sources.
2. **Published.** The report is merged into `reports/YYYY/SOS-YYYY-NNNN.yaml` with status `published`. Your name is on it if you want it.
3. **Becomes a check.** Where a startup can detect and fix the issue by rule, the report is linked to a check (see the `helicopter_check` field). helicopter.dev can then apply it automatically. The check carries your credit too.

## Rewards

- **Public credit, always.** Your name on the report and on the derived check, and a place in the hall of fame in [CREDITS.md](CREDITS.md). You can ask to be anonymous.
- **Free tested fix pull requests on helicopter.dev, when it opens.** helicopter.dev is not open yet. When it opens: 10 for each accepted public report, 25 for each accepted coordinated private disclosure, and 10 for founding signers. They are valid for 12 months after helicopter.dev opens. They are not transferable and have no cash value.
- There is no cash bounty.

helicopter.dev is a commercial product. The reports stay free and open forever, whether or not helicopter.dev succeeds.

## Follow

New reports and active campaign alerts (defensive indicators only) are published as a feed. Add either URL to your feed reader:

- Atom: `https://raw.githubusercontent.com/sos-pact/sos-pact/main/feed.xml`
- JSON Feed: `https://raw.githubusercontent.com/sos-pact/sos-pact/main/feed.json`
- Page: [helicopter.dev/sos](https://helicopter.dev/sos)
- Live security news, refreshed every 15 minutes by a GitHub Action: `news/news.json` (JSON), `news/news.xml` (Atom), `news/today.md` (24-hour digest), and the page at [helicopter.dev/sos](https://helicopter.dev/sos). Run `python3 scripts/news.py` to refresh it yourself.

Maintainers regenerate the feed with `python3 scripts/build_feed.py`, and render the weekly digest with `python3 scripts/digest.py --out DIR`.

## Links

- [PACT.md](PACT.md): the pledge
- [DISCLOSURE.md](DISCLOSURE.md): the two paths, timelines, safe harbor (draft), disputes
- [CONTRIBUTING.md](CONTRIBUTING.md): review rules and style
- [schema/report.v0.yaml](schema/report.v0.yaml) and [schema/example.report.yaml](schema/example.report.yaml)
- [CREDITS.md](CREDITS.md) and [SIGNATORIES.md](SIGNATORIES.md)
- Licences: code and schemas MIT ([LICENSE](LICENSE)); reports and data CC-BY-4.0 ([LICENSE-DATA](LICENSE-DATA))
