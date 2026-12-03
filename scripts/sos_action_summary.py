#!/usr/bin/env python3
"""Turn `sos.py check --json` output into a markdown job summary or step outputs.

    sos_action_summary.py RESULT.json            markdown for $GITHUB_STEP_SUMMARY
    sos_action_summary.py RESULT.json --outputs  key=value lines for $GITHUB_OUTPUT
"""
import json
import sys


def main(argv):
    res = json.load(open(argv[0], encoding="utf-8"))
    s = res.get("summary", {})
    a, h, n = s.get("affected", 0), s.get("check_by_hand", 0), s.get("not_affected", 0)
    if "--outputs" in argv:
        print(f"affected={a}\ncheck-by-hand={h}\nnot-affected={n}")
        return 0
    esc = lambda t: str(t).replace("|", "\\|").replace("\n", " ")
    L = ["## SOS check", "", f"**{a} affected**, {h} check by hand, {n} not affected.", ""]
    if res.get("affected"):
        L += ["### AFFECTED", ""]
        for r in res["affected"]:
            L.append(f"- [{r['id']}]({r['url']}): {esc(r['title'])}")
            for e in r.get("evidence", []):
                if isinstance(e, dict):
                    e = f"{e.get('package', '')} {e.get('version', '')} in {e.get('file', '')}".strip()
                L.append(f"  - evidence: {esc(e)}")
            for f in r.get("fix", []):
                L.append(f"  - fix: {esc(f)}")
        L.append("")
    if res.get("osv"):
        L += ["### OSV findings", "", f"{len(res['osv'])} package(s) with known advisories.", ""]
    if res.get("check_by_hand"):
        L += ["### Check by hand", ""]
        for r in res["check_by_hand"]:
            L.append(f"- [{r['id']}]({r['url']}): {esc(r['title'])}")
        L.append("")
    L.append("Checked locally on the runner. Nothing was uploaded.")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
