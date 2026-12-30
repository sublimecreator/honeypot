"""Show the honeypot's log. Usage: logs.py latest|top|export  (reads logs/*.jsonl)"""
import glob
import json
import sys
from collections import Counter

rows = [json.loads(line) for name in sorted(glob.glob("logs/*.jsonl")) for line in open(name)]
rows.sort(key=lambda r: r["seen"], reverse=True)


def clean(value, width):
    # Bots choose these values, so don't let odd characters reach your terminal.
    return "".join(c if c.isprintable() else "?" for c in str(value))[:width].ljust(width)


mode = sys.argv[1]
if mode == "export":
    json.dump(rows, open("honeypot-logs.json", "w"), indent=1)
    print(len(rows), "requests saved. To download: download honeypot-logs.json")
elif not rows:
    print("No requests yet.")
elif mode == "latest":
    for r in rows[:25]:
        print(r["seen"][:19], clean(r["ip"], 15), r["status"], clean(r["method"], 7), clean(r["path"], 50), clean(r["agent"], 50))
elif mode == "top":
    for (path, agent), n in Counter((r["path"], r["agent"]) for r in rows if r["status"] >= 400).most_common(25):
        print(str(n).rjust(5), clean(path, 60), clean(agent, 60))
