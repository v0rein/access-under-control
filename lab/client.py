"""Verified TLS clients. Credentials stay in process memory."""

import json
from http.client import HTTPException
from pathlib import Path
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

import psycopg


class BaoError(Exception):
    def __init__(self, status: int):
        self.status = status
        super().__init__(f"OpenBao request failed (status {status})")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise BaoError(code)


def tls_context(identity_dir="/identity"):
    identity_dir = Path(identity_dir)
    context = ssl.create_default_context(cafile=str(identity_dir / "ca.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        str(identity_dir / "client.crt"), str(identity_dir / "client.key")
    )
    return context


class BaoClient:
    def __init__(self, identity_dir="/identity", address="https://bao:8200"):
        parsed = urlsplit(address)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("OpenBao address must be an HTTPS origin")
        self.address = address.rstrip("/")
        self.identity_dir = Path(identity_dir)
        context = tls_context(self.identity_dir)
        self.opener = build_opener(HTTPSHandler(context=context), _NoRedirect())
        self.token = ""

    def request(self, method, path, payload=None, *, timeout=5):
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0 < timeout <= 60
        ):
            raise ValueError("OpenBao timeout must be greater than 0 and at most 60 seconds")
        path = path.removeprefix("/v1/").lstrip("/")
        if not path or any(part in (".", "..") for part in path.split("/")):
            raise ValueError("Invalid OpenBao API path")
        if any(char in path for char in (":", "?", "#", "\\", "\r", "\n")):
            raise ValueError("Invalid OpenBao API path")
        headers = {"Accept": "application/json"}
        if self.token:
            headers["X-Vault-Token"] = self.token
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = Request(
            f"{self.address}/v1/{path}", data=data, headers=headers, method=method
        )
        try:
            with self.opener.open(request, timeout=timeout) as response:
                body = response.read(1_048_577)
                if len(body) > 1_048_576:
                    raise BaoError(0)
                result = json.loads(body) if body else {}
                if not isinstance(result, dict):
                    raise BaoError(0)
                return result
        except HTTPError as error:
            error.close()
            raise BaoError(error.code) from None
        except (URLError, OSError, ValueError, HTTPException):
            raise BaoError(0) from None

    def login(self, name: str) -> dict:
        self.token = ""
        result = self.request("POST", "auth/cert/login", {"name": _role(name)})
        auth = result.get("auth")
        token = auth.get("client_token") if isinstance(auth, dict) else None
        if not isinstance(token, str) or not token:
            raise BaoError(0)
        self.token = token
        return result

    def credentials(self, role: str) -> dict:
        result = self.request("GET", f"database/creds/{_role(role)}")
        data = result.get("data")
        if not isinstance(data, dict) or any(
            not isinstance(data.get(field), str) or not data[field]
            for field in ("username", "password")
        ):
            raise BaoError(0)
        return result


def _role(name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
        raise ValueError("Invalid OpenBao role")
    return name


def connect_db(credentials: dict, identity_dir="/identity"):
    data = credentials.get("data", credentials)
    if not isinstance(data, dict) or any(
        not isinstance(data.get(field), str) or not data[field]
        for field in ("username", "password")
    ):
        raise ValueError("Invalid database credentials")
    return psycopg.connect(
        host="db",
        dbname="ledger",
        user=data["username"],
        password=data["password"],
        sslmode="verify-full",
        sslrootcert=str(Path(identity_dir) / "ca.crt"),
        connect_timeout=5,
        options="-c statement_timeout=5000 -c lock_timeout=2000",
        autocommit=True,
    )
