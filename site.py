"""A honeypot website: one page, and a 404 for everything else.

Every request becomes one line of JSON on standard output. Azure collects those
lines, so the log is the whole point of this program.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = b"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Welcome</title></head>
<body><h1>Welcome</h1><p>This site is under construction.</p></body></html>"""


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
        print(json.dumps({
            "status": int(code),
            "method": getattr(self, "command", None),
            "path": getattr(self, "path", None),
            "host": headers.get("Host"),
            "agent": headers.get("User-Agent"),
            # Azure's proxy sits in front of us and adds the visitor's address to the
            # end of X-Forwarded-For. Anything before that came from the visitor and
            # may be fake.
            "ip": (headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[-1].strip(),
            "forwarded": headers.get("X-Forwarded-For"),
        }), flush=True)

    def log_message(self, *args):
        pass  # keep everything except our JSON out of the log


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    ThreadingHTTPServer(("0.0.0.0", port), Honeypot).serve_forever()
