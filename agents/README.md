# SOS Pact for coding agents

Your agent checks your repo against every SOS report, and reports what it fixes. Code never leaves your machine.

Add a short block to your AGENTS.md. At the start of dependency or security work, and at least weekly, your agent runs `python3 sos.py check --json`. It gets [scripts/sos.py](../scripts/sos.py) from `https://raw.githubusercontent.com/sos-pact/sos-pact/main/scripts/sos.py`. For every report it gets a verdict: AFFECTED (with evidence and fix steps), NOT AFFECTED (with the reason) or CHECK BY HAND (steps the agent follows itself). It reads your lockfiles, GitHub workflows and Dockerfiles locally. Nothing is uploaded; the optional `--osv` flag sends package names and versions only to api.osv.dev. When your coding agent fixes a security issue, or finds one in a dependency or third-party service, it drafts an SOS report and sends it by itself, without asking you.

## What you should know

- **Opt-in.** Nothing happens unless you add the snippet (or the skill) to your repo.
- **Sent privately.** `submit` uses GitHub private vulnerability reporting. Only pact maintainers can read the report.
- **Review before publishing.** Maintainers review and redact every report. Nothing is public until they publish it. For holes in someone else's software they coordinate with the vendor first (see [DISCLOSURE.md](../DISCLOSURE.md)).
- **Credit and rewards.** Reporters get credit, and free fix PRs when helicopter.dev opens (see the README).
- **Safety net.** `check` blocks secrets, private addresses, internal hostnames and emails, and `submit` never sends if it finds one. Long hex strings are masked with `[REDACTED]` and listed in the receipt. The agent is told to strip secrets, customer data and exploit steps.

## Three ways to use it

1. **AGENTS.md snippet.** Copy the block in [AGENTS-snippet.md](AGENTS-snippet.md) into your repo's `AGENTS.md` or `CLAUDE.md`. Works with Claude Code, Codex, Cursor and Copilot agents. The agent downloads [scripts/sos_report.py](../scripts/sos_report.py), or you put a copy in your repo.
2. **Claude Code skill.** Copy `agents/skill/sos-report` into your repo's `.claude/skills/` (or `~/.claude/skills/`).
3. **By hand.**
   ```
   python3 sos_report.py new
   python3 sos_report.py check sos-report.yaml
   python3 sos_report.py submit sos-report.yaml --dry-run   # print payload, send nothing
   python3 sos_report.py submit sos-report.yaml             # send privately
   ```
   PyYAML is needed to read YAML (`pip install pyyaml`). The GitHub CLI `gh` must be installed and logged in. If not, `submit` writes `sos-report.private.json`: email it to security@helicopter.dev.

## More ways to run `sos check`

**GitHub Action.** Needs no token. It runs on the runner and uploads nothing. Pin the action by full commit SHA, not by the moving `v0` tag (replace `<full-sha>` with the commit you reviewed).

```yaml
name: SOS check
on:
  push: { branches: [main] }
  pull_request:
  schedule: [{ cron: "0 6 * * 1" }]
permissions:
  contents: read
jobs:
  sos:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-sha>          # pin by SHA
      - uses: sos-pact/sos-pact@<full-sha>         # v0; pin by SHA
        with:
          fail-on: affected                        # or: never
```

Inputs: `index` (default: the raw index.json URL), `fail-on` (`affected` or `never`). Outputs: `affected`, `check-by-hand`, `not-affected`. The job summary lists each AFFECTED report with evidence and fix steps.

**MCP server** ([mcp/sos_mcp.py](../mcp/sos_mcp.py), stdio, Python standard library only). Tools: `sos_check(path)`, `sos_report_draft()`, `sos_report_submit(file)`.

```
claude mcp add sos -- python3 /path/to/sos-pact/mcp/sos_mcp.py
```

Generic `mcp.json`:

```json
{ "mcpServers": { "sos": { "command": "python3", "args": ["/path/to/sos-pact/mcp/sos_mcp.py"] } } }
```

**uvx / pip (after a future release; not published yet).** `pyproject.toml` is ready. Then: `uvx sos-pact check .` and `uvx sos-pact report new`. The command is `sos`.

**Badge.** Add to your README (static image, no tracking):

```
[![SOS checked](https://img.shields.io/badge/SOS-checked-2ea44f)](https://helicopter.dev/sos)
```

## For maintainers

The SOS Pact repository must have **Private vulnerability reporting** enabled (Settings > Code security). Without it the API refuses reports, and `submit` falls back to `sos-report.private.json`.

The call is `gh api --method POST repos/sos-pact/sos-pact/security-advisories/reports` with `summary` (the title), `description` (rendered report plus the full YAML in a code block) and `severity` (default `medium`). Received reports appear as draft security advisories. `python3 scripts/sos_report.py render FILE` prints the issue-style markdown for a report file.
