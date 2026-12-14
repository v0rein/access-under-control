"""Internal-only read service; no host port or administrative fallback."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys

import psycopg

from lab.client import BaoClient, BaoError, connect_db


QUERIES = {
    "service-a": "SELECT COALESCE(sum(cents), 0) FROM service_a.balances",
    "service-b": "SELECT COALESCE(sum(cents), 0) FROM service_b.balances",
}


class ServiceUnavailable(Exception):
    pass


class Service:
    def __init__(self, identity: str, client=None):
        if identity not in QUERIES:
            raise ValueError("Unknown service identity")
        self.identity = identity
        self.client = client if client is not None else BaoClient()
        self.connection = None
        self.credentials = None

    def _credentials(self):
        if not self.client.token:
            self.client.login(self.identity)
        try:
            return self.client.credentials(self.identity)
        except BaoError as error:
            if error.status != 403:
                raise
            self.client.login(self.identity)
            return self.client.credentials(self.identity)

    def balance(self) -> int:
        for attempt in range(2):
            try:
                if self.connection is None:
                    self.credentials = self._credentials()
                    self.connection = connect_db(
                        self.credentials, identity_dir=self.client.identity_dir
                    )
                row = self.connection.execute(QUERIES[self.identity]).fetchone()
                return int(row[0])
            except psycopg.Error:
                self.close()
                if attempt:
                    raise ServiceUnavailable("Database unavailable") from None
        raise ServiceUnavailable("Database unavailable")

    def close(self):
        if self.connection is not None:
            self.connection.close()
        self.connection = None
        self.credentials = None


def handler_for(service):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def do_GET(self):
            if self.path == "/healthz":
                self._json(200, {"status": "process-alive"})
            elif self.path == "/balance":
                try:
                    cents = service.balance()
                except (BaoError, ServiceUnavailable, ValueError):
                    self._json(503, {"error": "service unavailable"})
                else:
                    self._json(200, {"service": service.identity, "cents": cents})
            else:
                self._json(404, {"error": "not found"})

        def _json(self, status, body):
            data = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            self._json(405, {"error": "method not allowed"})

        do_PUT = do_POST
        do_PATCH = do_POST
        do_DELETE = do_POST
        do_HEAD = do_POST
        do_OPTIONS = do_POST

        def log_message(self, format, *args):
            # Request paths may contain attacker-controlled secret material.
            pass

    return Handler


def main():
    service = Service(sys.argv[1])
    try:
        with HTTPServer(("0.0.0.0", 8080), handler_for(service)) as server:
            server.serve_forever()
    finally:
        service.close()


if __name__ == "__main__":
    main()
