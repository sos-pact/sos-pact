#!/usr/bin/env python3
"""SOS Pact MCP server (stdio, stdlib only). Python 3.10+.

Tools:
    sos_check(path, index?)         run `sos.py check PATH --json`, return the JSON
    sos_report_draft()              write a blank report skeleton, return its text
    sos_report_submit(file, dry_run?)  run `sos_report.py submit FILE` (sends PRIVATELY)

Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout. Wraps ../scripts; changes no logic.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
PROTOCOL = "2024-11-05"

TOOLS = [
    {"name": "sos_check",
     "description": "Check a local repository against every SOS Pact report. Returns JSON with affected, check_by_hand and not_affected lists. Runs locally; code is not uploaded.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "Path to the repository directory"},
         "index": {"type": "string", "description": "Optional index.json path or URL"}},
         "required": ["path"]}},
    {"name": "sos_report_draft",
     "description": "Create a blank SOS report skeleton (YAML) and return its path and text. Fill it in, then call sos_report_submit.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "sos_report_submit",
     "description": "Validate a filled SOS report file and send it privately to the SOS Pact maintainers. Use dry_run to print the payload and send nothing.",
     "inputSchema": {"type": "object", "properties": {
         "file": {"type": "string", "description": "Path to the report file"},
         "dry_run": {"type": "boolean", "description": "Send nothing; print the payload"}},
         "required": ["file"]}},
]


def run(cmd, cwd=None):
    p = subprocess.run([sys.executable, *cmd], capture_output=True, text=True, cwd=cwd, timeout=300)
    return p.returncode, p.stdout, p.stderr


def call_tool(name, a):
    if name == "sos_check":
        cmd = [str(SCRIPTS / "sos.py"), "check", a["path"], "--json"]
        if a.get("index"):
            cmd += ["--index", a["index"]]
        code, out, err = run(cmd)
        # exit 1 means "something is AFFECTED": a result, not a failure
        return out or err, code >= 2
    if name == "sos_report_draft":
        d = tempfile.mkdtemp(prefix="sos-report-")
        dest = Path(d) / "sos-report.yaml"
        code, out, err = run([str(SCRIPTS / "sos_report.py"), "new", "--out", str(dest)])
        text = dest.read_text(encoding="utf-8") if dest.exists() else ""
        return f"file: {dest}\n{out}{err}\n{text}", code != 0
    if name == "sos_report_submit":
        cmd = [str(SCRIPTS / "sos_report.py"), "submit", a["file"]]
        if a.get("dry_run"):
            cmd.append("--dry-run")
        code, out, err = run(cmd)
        return out + err, code != 0
    raise KeyError(name)


def handle(msg):
    method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if mid is None:  # notification
        return None
    def ok(r): return {"jsonrpc": "2.0", "id": mid, "result": r}
    def bad(c, m): return {"jsonrpc": "2.0", "id": mid, "error": {"code": c, "message": m}}
    if method == "initialize":
        return ok({"protocolVersion": params.get("protocolVersion", PROTOCOL),
                   "capabilities": {"tools": {}},
                   "serverInfo": {"name": "sos", "version": "0.1.0"}})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        try:
            text, is_err = call_tool(params.get("name"), params.get("arguments") or {})
        except KeyError:
            return bad(-32602, f"unknown tool: {params.get('name')}")
        except Exception as e:  # tool failure, reported to the model
            text, is_err = f"error: {e}", True
        return ok({"content": [{"type": "text", "text": text}], "isError": is_err})
    return bad(-32601, f"method not found: {method}")


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = handle(json.loads(line))
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
