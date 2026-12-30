"""A honeypot website: one page, and a 404 for everything else.

Every request becomes one line of JSON. The lines go to a file in Azure Storage,
one file per day, so the log survives even if this machine doesn't.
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
        line = json.dumps({
            "seen": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ip": self.client_address[0],
            "method": getattr(self, "command", None),
            "path": getattr(self, "path", None) or getattr(self, "requestline", None),
            "status": int(code),
            "host": headers.get("Host"),
            "agent": headers.get("User-Agent"),
        })
        try:
            lines.put_nowait(line)
        except queue.Full:
            pass  # a flood: keep serving, lose the extra lines

    def log_message(self, *args):
        pass


def put(url, data=b"", **headers):
    names = {k.replace("_", "-"): v for k, v in headers.items()}
    request = urllib.request.Request(url, data=data, method="PUT", headers=names)
    urllib.request.urlopen(request, timeout=10).close()


def save(line, log_url):
    """Add one line to today's file. LOG_URL ends in a SAS token that can only add."""
    container, token = log_url.split("?", 1)
    blob = f"{container}/{line['seen'][:10]}.jsonl?{token}"
    data = (json.dumps(line) + "\n").encode()
    try:
        put(blob + "&comp=appendblock", data)
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        put(blob, x_ms_blob_type="AppendBlob", If_None_Match="*")  # first request today
        put(blob + "&comp=appendblock", data)


def save_forever(log_url):
    while True:
        line = json.loads(lines.get())
        for wait in (1, 5, 30):
            try:
                save(line, log_url)
                break
            except OSError as error:  # includes HTTP errors and timeouts
                # Print the type only: the full error could include the token.
                print("could not save a line:", type(error).__name__, getattr(error, "code", ""), flush=True)
                time.sleep(wait)


if __name__ == "__main__":
    threading.Thread(target=save_forever, args=(os.environ["LOG_URL"],), daemon=True).start()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 80
    ThreadingHTTPServer(("0.0.0.0", port), Honeypot).serve_forever()
