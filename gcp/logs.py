"""Show the honeypot's log. Usage: logs.py latest|top|export

Reads `gcloud logging read ... --format=json` on stdin and prints a summary,
or writes honeypot-logs.json. Each Cloud Logging entry carries our fields under
jsonPayload.
"""
import json
import sys
from collections import Counter

raw = json.load(sys.stdin) if not sys.stdin.isatty() else []
rows = [e.get("jsonPayload", {}) for e in raw]
rows = [r for r in rows if r.get("seen")]
rows.sort(key=lambda r: r["seen"], reverse=True)


def clean(value, width):
    # Bots choose these values, so don't let odd characters reach your terminal.
    return "".join(c if c.isprintable() else "?" for c in str(value))[:width].ljust(width)


mode = sys.argv[1] if len(sys.argv) > 1 else "latest"
if mode == "export":
    json.dump(rows, open("honeypot-logs.json", "w"), indent=1)
    print(len(rows), "requests saved to honeypot-logs.json")
elif not rows:
    print("No requests yet. New requests can take a few minutes to appear.")
elif mode == "latest":
    for r in rows[:25]:
        print(r["seen"][:19], clean(r.get("ip"), 15), r.get("status"),
              clean(r.get("method"), 7), clean(r.get("path"), 50), clean(r.get("agent"), 50))
elif mode == "top":
    bad = [r for r in rows if (r.get("status") or 0) >= 400]
    for (path, agent), n in Counter((r.get("path"), r.get("agent")) for r in bad).most_common(25):
        print(str(n).rjust(5), clean(path, 60), clean(agent, 60))
