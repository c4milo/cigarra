#!/usr/bin/env python3
"""The web server of the names of a check. It has one rule: it sends each request for a proof to the public bucket.

    web_server.py

Cloudflare has such a rule for a zone, a "redirect rule". The server of `broken.test` lacks it.
"""
import http.server

PORT = 5002
BUCKET = "https://proofs.storage.test:9000"
PROOFS = "/.well-known/acme-challenge/"


class Server(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, form, *values):
        print("web:", self.headers["host"], form % values, flush=True)

    def do_GET(self):
        name = self.headers["host"].split(":")[0]
        body = b"<html>A website</html>"
        if self.path.startswith(PROOFS) and name != "broken.test":
            self.send_response(302)
            self.send_header("location", BUCKET + self.path)
            body = b""
        else:
            self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Server).serve_forever()
