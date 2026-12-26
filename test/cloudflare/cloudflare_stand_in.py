#!/usr/bin/env python3
"""Stands in for Cloudflare: its API for DNS records over HTTPS, and the name servers of the zones.

    cloudflare_stand_in.py <certificate> <key>

It is written from Cloudflare's documentation, so it shows what the documentation says and not what Cloudflare does.
It makes the ways that a proof can go wrong: the first new record of each zone gets no answer, the next request
gets the page of a broken proxy, and one name server shows a change a second after the other one.
"""
import http.server
import itertools
import json
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
import urllib.parse

API_PORT = 9443
RESOLVER = ("127.0.0.1", 8053)
NAME_SERVER_PORT = 8054
TOKEN = "test-token"
ZONES = {"0123456789abcdef0123456789abcdef": "direct.test", "fedcba9876543210fedcba9876543210": "proofs.test"}
NAME_SERVERS = {"ns1.cloudflare.test": "127.0.0.1", "ns2.cloudflare.test": "127.0.0.2"}
# The second name server shows a change so many seconds after the first one.
DELAYS = {"127.0.0.1": 0.0, "127.0.0.2": 1.0}
ALIASES = {
    "_acme-challenge.us.example.test": "us.proofs.test",
    "_acme-challenge.circle.example.test": "circle.example.test",
    "circle.example.test": "_acme-challenge.circle.example.test",
}
# Each other name below this one is an alias of a website, as `*.wild.direct.test` would say.
WILDCARD, WEBSITE = ".wild.direct.test", "website.example.test"
A, NS, CNAME, TXT = 1, 2, 5, 16
NO_ERROR, NAME_ERROR = 0, 3

lock = threading.Lock()
records = {zone_id: {} for zone_id in ZONES}  # The identifier of each record gives its name, content and time.
troubles = {zone_id: ["no answer", "proxy page"] for zone_id in ZONES}
numbers = itertools.count(1)


class Api(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, form, *values):
        print("api:", form % values, flush=True)

    def answer(self, status, result=None, code=None):
        errors = [] if code is None else [{"code": code, "message": "No."}]
        body = json.dumps({"success": code is None, "errors": errors, "messages": [], "result": result}).encode()
        self.send(status, "application/json", body)

    def send(self, status, content_type, body):
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def zone_and_rest(self):
        """The records of the zone, and what follows them in the path. None after an answer that refuses."""
        url = urllib.parse.urlsplit(self.path)
        parts = url.path.removeprefix("/client/v4/zones/").split("/")
        if self.headers["authorization"] != f"Bearer {TOKEN}":
            return self.answer(403, code=10000)
        if parts[0] not in ZONES or parts[1:2] != ["dns_records"]:
            return self.answer(404, code=7003)
        return parts[0], parts[2:], dict(urllib.parse.parse_qsl(url.query))

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        found = self.zone_and_rest()
        if found is None:
            return
        zone_id, _, _ = found
        trouble = troubles[zone_id].pop(0) if troubles[zone_id] else None
        if trouble == "proxy page":
            return self.send(502, "text/html", b"<html>Bad gateway</html>")
        if not is_right(body):
            return self.answer(400, code=9005)
        with lock:
            name, content = body["name"], body["content"]
            if not name.endswith(ZONES[zone_id]):
                name += "." + ZONES[zone_id]
            if any(record[:2] == (name, content) for record in records[zone_id].values()):
                return self.answer(400, code=81058)
            record_id = f"{next(numbers):032x}"
            records[zone_id][record_id] = (name, content, time.monotonic())
        if trouble == "no answer":
            self.close_connection = True
            return
        self.answer(200, {"id": record_id, "type": "TXT", "name": name, "content": content, "ttl": body["ttl"]})

    def do_GET(self):
        found = self.zone_and_rest()
        if found is None:
            return
        zone_id, _, query = found
        with lock:
            result = [
                {"id": record_id, "type": "TXT", "name": name, "content": content}
                for record_id, (name, content, _) in records[zone_id].items()
                if query.get("name.exact", name) == name and query.get("type", "TXT") == "TXT"
            ]
        self.answer(200, result)

    def do_DELETE(self):
        found = self.zone_and_rest()
        if found is None:
            return
        zone_id, rest, _ = found
        with lock:
            removed = records[zone_id].pop(rest[0], None)
        if removed is None:
            return self.answer(404, code=81044)
        self.answer(200, {"id": rest[0]})


def is_right(body):
    quoted = body["content"].startswith('"') and body["content"].endswith('"')
    return body["type"] == "TXT" and quoted and 60 <= body["ttl"] <= 86400


def shown_names(delay):
    with lock:
        return {
            owner
            for zone_records in records.values()
            for (owner, _, added) in zone_records.values()
            if time.monotonic() - added >= delay
        }


def find(name, kind, delay):
    """The status and the records for a question, as (type, data), without the alias of the name."""
    zone = next((zone for zone in ZONES.values() if name == zone or name.endswith("." + zone)), None)
    if name in NAME_SERVERS:
        return NO_ERROR, [(A, socket.inet_aton(NAME_SERVERS[name]))] if kind == A else []
    if zone is None:
        return NAME_ERROR, []
    if name == zone:
        return NO_ERROR, [(NS, encode_name(server)) for server in NAME_SERVERS] if kind == NS else []
    with lock:
        shown = [
            content.strip('"').encode()
            for zone_records in records.values()
            for (owner, content, added) in zone_records.values()
            if owner == name and time.monotonic() - added >= delay
        ]
    if not shown:
        return NAME_ERROR, []
    return NO_ERROR, [(TXT, bytes([len(text)]) + text) for text in shown] if kind == TXT else []


def encode_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def read_question(query):
    labels, at = [], 12
    while query[at]:
        labels.append(query[at + 1 : at + 1 + query[at]].decode())
        at += 1 + query[at]
    return ".".join(labels).lower(), struct.unpack("!H", query[at + 1 : at + 3])[0], at + 5


def respond(query, delay):
    """The answer to a question. It keeps the letters of the question as they are, which a resolver checks."""
    name, kind, end = read_question(query)
    answers, owner = [], b"\xc0\x0c"
    target = ALIASES.get(name)
    if target is None and name.endswith(WILDCARD) and name not in shown_names(delay):
        target = WEBSITE
    if target is not None:
        answers.append((owner, CNAME, encode_name(target)))
        name, owner = target, encode_name(target)
    status = NO_ERROR
    if kind != CNAME or target is None:
        status, found = find(name, kind, delay)
        answers += [(owner, record_kind, data) for record_kind, data in found]
    flags = 0x8080 | (struct.unpack("!H", query[2:4])[0] & 0x0100) | status
    header = query[:2] + struct.pack("!HHHHH", flags, 1, len(answers), 0, 0)
    body = b"".join(owner + struct.pack("!HHIH", kind, 1, 60, len(data)) + data for owner, kind, data in answers)
    return header + query[12:end] + body


class DatagramDns(socketserver.BaseRequestHandler):
    def handle(self):
        query, connection = self.request
        connection.sendto(self.server.respond(query), self.client_address)


class StreamDns(socketserver.StreamRequestHandler):
    """Pebble asks over TCP, where the length of each message comes first (RFC 1035 section 4.2.2)."""

    def handle(self):
        length = self.rfile.read(2)
        while len(length) == 2:
            message = self.server.respond(self.rfile.read(struct.unpack("!H", length)[0]))
            self.wfile.write(struct.pack("!H", len(message)) + message)
            length = self.rfile.read(2)


def start_dns(address, delay):
    def answer(query):
        print("dns:", address, *read_question(query)[:2], flush=True)
        return respond(query, delay)

    for kind, handler in ((socketserver.ThreadingUDPServer, DatagramDns), (socketserver.ThreadingTCPServer, StreamDns)):
        kind.allow_reuse_address = True
        server = kind(address, handler)
        server.daemon_threads = True
        server.respond = answer
        threading.Thread(target=server.serve_forever, daemon=True).start()


def main():
    # A resolver has no answer of its own, and gives the newest one that a name server has.
    start_dns(RESOLVER, max(DELAYS.values()))
    for address, delay in DELAYS.items():
        start_dns((address, NAME_SERVER_PORT), delay)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[1], sys.argv[2])
    server = http.server.ThreadingHTTPServer(("127.0.0.1", API_PORT), Api)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


main()
