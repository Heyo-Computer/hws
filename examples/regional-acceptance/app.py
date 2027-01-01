#!/usr/bin/env python3
"""Disposable rollout probe. No credentials, storage, or background work."""
import argparse
import collections
import json
import pathlib
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Probe(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, revision, region=None, unhealthy=False):
        super().__init__(address, Handler)
        self.revision = revision
        self.region = region
        self.instance = str(uuid.uuid4())
        self.unhealthy = unhealthy
        self.lock = threading.Lock()
        self.events = collections.deque(maxlen=4096)
        self.active = 0
        self.sequence = 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def respond(self, status, value):
        body = json.dumps(value, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Heyo-Revision", self.server.revision)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path)
        server = self.server
        identity = {"revision": server.revision, "instance": server.instance,
                    "region": server.region}
        if path.path == "/health":
            self.respond(503 if server.unhealthy else 200, identity)
            return
        if path.path == "/events":
            with server.lock:
                report = {**identity, "active": server.active,
                          "sequence": server.sequence, "events": list(server.events)}
            self.respond(200, report)
            return
        if path.path != "/":
            self.respond(404, {"error": "unknown path"})
            return
        query = parse_qs(path.query, keep_blank_values=True)
        try:
            values = query.get("hold_ms", ["0"])
            if len(values) != 1 or not values[0].isascii() or not values[0].isdigit():
                raise ValueError()
            hold = int(values[0])
            if hold > 30000:
                raise ValueError()
        except ValueError:
            self.respond(400, {"error": "hold_ms must be an integer from 0 to 30000"})
            return
        request_id = self.headers.get("X-Acceptance-Request", "")[:128]
        with server.lock:
            server.sequence += 1
            sequence = server.sequence
            server.active += 1
            server.events.append({"sequence": sequence, "requestId": request_id,
                                  "event": "admitted", "timeNs": str(time.time_ns())})
        try:
            time.sleep(hold / 1000)
            self.respond(200, {**identity, "sequence": sequence, "requestId": request_id})
        finally:
            with server.lock:
                server.active -= 1
                server.events.append({"sequence": sequence, "requestId": request_id,
                                      "event": "finished", "timeNs": str(time.time_ns())})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--region", help="Explicit placement identity; absent means unknown, never inferred from hostname")
    parser.add_argument("--unhealthy", action="store_true")
    parser.add_argument("--archive-sha256", help="Immutable archive identity used by ordinary deployment discovery")
    args = parser.parse_args()
    if args.archive_sha256 is not None and (len(args.archive_sha256) != 64
            or any(c not in "0123456789abcdef" for c in args.archive_sha256)):
        parser.error("--archive-sha256 must be a lowercase SHA-256 digest")
    revision = args.archive_sha256 or pathlib.Path(__file__).with_name("revision.txt").read_text().strip()
    Probe(("0.0.0.0", args.port), revision, args.region, args.unhealthy).serve_forever()
