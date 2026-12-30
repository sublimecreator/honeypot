"""A honeypot website: one page, and a 404 for everything else.

Every request becomes one structured entry in Google Cloud Logging, so the log
survives even if this VM is deleted. The VM authenticates with its own service
account via the metadata server; nothing is stored on disk.
"""
import json
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Welcome</title></head>
<body><h1>Welcome</h1><p>This site is under construction.</p></body></html>"""

LOG_NAME = "honeypot"
META = "http://metadata.google.internal/computeMetadata/v1"
lines = queue.Queue(maxsize=10000)


class Honeypot(BaseHTTPRequestHandler):
    server_version = "web"
    sys_version = ""
    timeout = 15  # drop clients that connect and say nothing

    def answer(self):
        found = self.path == "/" and self.command in ("GET", "HEAD")
        body = PAGE if found else b"Not found\n"
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/html" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def __getattr__(self, name):
        # http.server calls do_GET, do_POST and so on. Answer every method the same way.
        if name.startswith("do_"):
            return self.answer
        raise AttributeError(name)

    def log_request(self, code="-", size="-"):
        # Also called for malformed requests, which have no method, path or headers.
        headers = getattr(self, "headers", None) or {}
        line = {
            "seen": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ip": self.client_address[0],
            "method": getattr(self, "command", None),
            "path": getattr(self, "path", None) or getattr(self, "requestline", None),
            "status": int(code),
            "host": headers.get("Host"),
            "agent": headers.get("User-Agent"),
        }
        try:
            lines.put_nowait(line)
        except queue.Full:
            pass  # a flood: keep serving, lose the extra lines

    def log_message(self, *args):
        pass


def meta(path):
    req = urllib.request.Request(f"{META}/{path}", headers={"Metadata-Flavor": "Google"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode()


_token = {"value": None, "exp": 0}


def token():
    if time.time() > _token["exp"] - 60:
        data = json.loads(meta("instance/service-accounts/default/token"))
        _token["value"] = data["access_token"]
        _token["exp"] = time.time() + int(data.get("expires_in", 3600))
    return _token["value"]


def write_entries(project, batch):
    payload = json.dumps({
        "logName": f"projects/{project}/logs/{LOG_NAME}",
        "resource": {"type": "global"},
        "entries": [{"jsonPayload": row, "severity": "NOTICE"} for row in batch],
    }).encode()
    req = urllib.request.Request(
        "https://logging.googleapis.com/v2/entries:write", data=payload, method="POST",
        headers={"Authorization": f"Bearer {token()}", "Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=15).close()


def save_forever():
    project = meta("project/project-id")
    while True:
        batch = [lines.get()]
        while len(batch) < 200:
            try:
                batch.append(lines.get_nowait())
            except queue.Empty:
                break
        for wait in (1, 5, 30):
            try:
                write_entries(project, batch)
                break
            except OSError as error:
                # Print the type only, never the token or body.
                print("could not write log:", type(error).__name__, getattr(error, "code", ""), flush=True)
                time.sleep(wait)


if __name__ == "__main__":
    threading.Thread(target=save_forever, daemon=True).start()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 80
    ThreadingHTTPServer(("0.0.0.0", port), Honeypot).serve_forever()
