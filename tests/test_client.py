import io
import hashlib
import json
from pathlib import Path
import ssl
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

import psycopg

from lab.client import BaoClient, BaoError, _NoRedirect, connect_db, tls_context
from lab.service import (
    QUERIES, Service, ServiceUnavailable, handler_for, operator_fingerprint,
    server_context, TLSHTTPServer,
)


CREDS = {"lease_id": "lease", "data": {"username": "reader", "password": "secret"}}
OPERATOR_CERT = b"operator-leaf-certificate"
OPERATOR_PIN = hashlib.sha256(OPERATOR_CERT).digest()


class ClientTests(unittest.TestCase):
    def client(self):
        with patch("lab.client.ssl.create_default_context") as context:
            client = BaoClient("/identity")
        return client, context

    def response(self, client, body):
        client.opener = MagicMock()
        response = client.opener.open.return_value.__enter__.return_value
        response.read.return_value = json.dumps(body).encode()

    def test_verifies_ca_and_loads_client_identity(self):
        client, factory = self.client()
        factory.assert_called_once_with(cafile=str(Path("/identity/ca.crt")))
        context = factory.return_value
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        context.load_cert_chain.assert_called_once_with(
            str(Path("/identity/client.crt")), str(Path("/identity/client.key"))
        )
        self.assertEqual(client.token, "")

    def test_reusable_tls_context_preserves_ca_verification(self):
        with patch("lab.client.ssl.create_default_context") as factory:
            self.assertIs(tls_context("/operator"), factory.return_value)
        factory.assert_called_once_with(cafile=str(Path("/operator/ca.crt")))
        factory.return_value.load_cert_chain.assert_called_once_with(
            str(Path("/operator/client.crt")), str(Path("/operator/client.key"))
        )

    def test_rejects_insecure_or_non_origin_address(self):
        for address in ("http://bao:8200", "https://x:y@bao", "https://bao/path"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                BaoClient(address=address)

    def test_tls_failure_is_safe_and_does_not_retry(self):
        client, _ = self.client()
        client.opener = MagicMock()
        client.opener.open.side_effect = URLError(ssl.SSLError("secret-password"))
        with self.assertRaises(BaoError) as raised:
            client.request("GET", "sys/health")
        self.assertEqual(raised.exception.status, 0)
        self.assertNotIn("secret-password", str(raised.exception))
        self.assertEqual(client.opener.open.call_count, 1)

    def test_http_denial_retains_only_status(self):
        client, _ = self.client()
        client.opener = MagicMock()
        client.opener.open.side_effect = HTTPError(
            "https://bao", 403, "secret", {}, io.BytesIO(b"secret-password")
        )
        with self.assertRaises(BaoError) as raised:
            client.request("GET", "database/creds/service-b")
        self.assertEqual(raised.exception.status, 403)
        self.assertNotIn("secret", str(raised.exception))

    def test_redirect_never_forwards_token(self):
        request = Request("https://bao", headers={"X-Vault-Token": "secret"})
        with self.assertRaises(BaoError) as raised:
            _NoRedirect().redirect_request(request, None, 307, "", {}, "https://evil")
        self.assertEqual(raised.exception.status, 307)

    def test_request_path_and_timeout(self):
        client, _ = self.client()
        self.response(client, {})
        client.token = "secret-token"
        client.request("POST", "/v1/sys/leases/revoke", {"lease_id": "lease"})
        request = client.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://bao:8200/v1/sys/leases/revoke")
        self.assertEqual(request.get_header("X-vault-token"), "secret-token")
        self.assertEqual(client.opener.open.call_args.kwargs, {"timeout": 5})
        for path in ("../sys", "https://evil", "sys?token=x", "sys\\bad"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                client.request("GET", path)

    def test_login_clears_old_token_before_authenticating(self):
        client, _ = self.client()
        client.token = "old"
        self.response(client, {"auth": {"client_token": "new"}})
        client.login("service-a")
        self.assertEqual(client.token, "new")
        request = client.opener.open.call_args.args[0]
        self.assertIsNone(request.get_header("X-vault-token"))

    def test_timeout_override_is_forwarded_and_bounded(self):
        client, _ = self.client()
        self.response(client, {})
        client.request("POST", "sys/init", {}, timeout=60)
        self.assertEqual(client.opener.open.call_args.kwargs, {"timeout": 60})
        for timeout in (0, -1, 61, float("inf"), float("nan"), None, "60", True):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                client.request("POST", "sys/init", {}, timeout=timeout)
        self.assertEqual(client.opener.open.call_count, 1)

    def test_malformed_response_rejected(self):
        client, _ = self.client()
        for body in ([], {"data": {"username": "reader"}}):
            self.response(client, body)
            with self.subTest(body=body), self.assertRaises(BaoError):
                client.credentials("service-a")

    def test_malformed_login_cannot_retain_old_token(self):
        client, _ = self.client()
        for auth in (None, "secret", {"client_token": ""}):
            client.token = "old"
            self.response(client, {"auth": auth})
            with self.subTest(auth=auth), self.assertRaises(BaoError):
                client.login("service-a")
            self.assertEqual(client.token, "")

    def test_db_connection_enforces_server_verification(self):
        with patch("lab.client.psycopg.connect") as connect:
            connect_db(CREDS)
        kwargs = connect.call_args.kwargs
        self.assertEqual(kwargs["sslmode"], "verify-full")
        self.assertEqual(kwargs["sslrootcert"], str(Path("/identity/ca.crt")))
        self.assertEqual(kwargs["host"], "db")
        self.assertEqual(kwargs["connect_timeout"], 5)
        self.assertTrue(kwargs["autocommit"])


class ServiceTests(unittest.TestCase):
    def service(self, identity="service-a"):
        client = MagicMock()
        client.token = "token"
        client.identity_dir = Path("/identity")
        client.credentials.return_value = CREDS
        return Service(identity, client)

    def test_identity_cannot_be_sql(self):
        with self.assertRaises(ValueError):
            self.service("service-a; SELECT * FROM service_b.balances")

    def test_each_identity_uses_only_its_fixed_query(self):
        for identity in QUERIES:
            with self.subTest(identity=identity), patch("lab.service.connect_db") as db:
                service = self.service(identity)
                db.return_value.execute.return_value.fetchone.return_value = (120,)
                self.assertEqual(service.balance(), 120)
                service.client.credentials.assert_called_once_with(identity)
                db.return_value.execute.assert_called_once_with(QUERIES[identity])

    def test_reuses_connection_until_revoked_then_replaces_credentials(self):
        service = self.service()
        first = MagicMock()
        first.execute.return_value.fetchone.return_value = (1,)
        second = MagicMock()
        second.execute.return_value.fetchone.return_value = (2,)
        with patch("lab.service.connect_db", side_effect=[first, second]):
            self.assertEqual(service.balance(), 1)
            self.assertEqual(service.balance(), 1)
            first.execute.side_effect = psycopg.OperationalError("revoked secret")
            self.assertEqual(service.balance(), 2)
        first.close.assert_called_once()
        self.assertEqual(service.client.credentials.call_count, 2)

    def test_db_retry_is_bounded_and_error_safe(self):
        service = self.service()
        with patch("lab.service.connect_db") as db:
            db.side_effect = psycopg.OperationalError("password=secret")
            with self.assertRaises(ServiceUnavailable) as raised:
                service.balance()
        self.assertEqual(db.call_count, 2)
        self.assertNotIn("secret", str(raised.exception))
        self.assertIsNone(service.credentials)

    def test_expired_token_has_one_relogin(self):
        service = self.service()
        service.client.credentials.side_effect = [BaoError(403), CREDS]
        with patch("lab.service.connect_db") as db:
            db.return_value.execute.return_value.fetchone.return_value = (3,)
            self.assertEqual(service.balance(), 3)
        service.client.login.assert_called_once_with("service-a")
        self.assertEqual(service.client.credentials.call_count, 2)

    def test_containment_cannot_trigger_unbounded_login(self):
        service = self.service()
        service.client.credentials.side_effect = BaoError(403)
        with self.assertRaises(BaoError):
            service.balance()
        service.client.login.assert_called_once_with("service-a")
        self.assertEqual(service.client.credentials.call_count, 2)

    def test_transport_failure_does_not_retry_auth(self):
        service = self.service()
        service.client.credentials.side_effect = BaoError(0)
        with self.assertRaises(BaoError):
            service.balance()
        service.client.login.assert_not_called()

    def test_http_error_is_generic(self):
        service = self.service()
        service.balance = MagicMock(side_effect=ServiceUnavailable("password=secret"))
        handler = object.__new__(handler_for(service, OPERATOR_PIN))
        handler.path = "/balance"
        handler._json = MagicMock()
        handler.do_GET()
        handler._json.assert_called_once_with(503, {"error": "service unavailable"})

    def test_health_is_process_liveness_only(self):
        service = self.service()
        handler = object.__new__(handler_for(service, OPERATOR_PIN))
        handler.path = "/healthz"
        handler._json = MagicMock()
        handler.do_GET()
        handler._json.assert_called_once_with(200, {"status": "process-alive"})
        service.client.credentials.assert_not_called()

    def test_server_requires_verified_client_certificate(self):
        with patch("lab.service.ssl.SSLContext") as factory:
            self.assertIs(server_context("/identity"), factory.return_value)
        factory.assert_called_once_with(ssl.PROTOCOL_TLS_SERVER)
        context = factory.return_value
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        context.load_cert_chain.assert_called_once_with(
            str(Path("/identity/server.crt")), str(Path("/identity/server.key"))
        )
        context.load_verify_locations.assert_called_once_with(
            cafile=str(Path("/identity/ca.crt"))
        )

    def test_handshake_timeout_set_before_wrapping_accepted_socket(self):
        connection = MagicMock()
        server = object.__new__(TLSHTTPServer)
        server.context = MagicMock()
        events = []
        connection.settimeout.side_effect = lambda value: events.append(("timeout", value))
        server.context.wrap_socket.side_effect = lambda *args, **kwargs: events.append(("wrap", kwargs)) or "TLS"
        with patch("lab.service.HTTPServer.get_request", return_value=(connection, "peer")):
            self.assertEqual(server.get_request(), ("TLS", "peer"))
        self.assertEqual(events, [("timeout", 5), ("wrap", {"server_side": True})])
        connection.close.assert_not_called()

    def test_failed_handshake_closes_accepted_socket(self):
        connection = MagicMock()
        server = object.__new__(TLSHTTPServer)
        server.context = MagicMock()
        server.context.wrap_socket.side_effect = ssl.SSLError("bad peer")
        with patch("lab.service.HTTPServer.get_request", return_value=(connection, "peer")):
            with self.assertRaises(ssl.SSLError):
                server.get_request()
        connection.close.assert_called_once()

    def test_operator_pin_uses_exact_certificate_not_common_name(self):
        with patch("lab.service.Path.read_text", return_value="PEM"), patch(
            "lab.service.ssl.PEM_cert_to_DER_cert", return_value=OPERATOR_CERT
        ):
            self.assertEqual(operator_fingerprint("/identity"), OPERATOR_PIN)

    def test_authorization_precedes_every_method_dispatch(self):
        service = self.service()
        for method in ("GET", "POST", "TRACE"):
            for path in ("/balance", "/healthz", "/missing"):
                with self.subTest(method=method, path=path):
                    handler = object.__new__(handler_for(service, OPERATOR_PIN))
                    handler.command = method
                    handler.path = path
                    handler.connection = MagicMock()
                    handler.connection.getpeercert.return_value = b"service-a-leaf"
                    handler._json = MagicMock()
                    with patch("lab.service.BaseHTTPRequestHandler.parse_request", return_value=True):
                        self.assertFalse(handler.parse_request())
                    handler.connection.getpeercert.assert_called_once_with(binary_form=True)
                    handler._json.assert_called_once_with(403, {"error": "forbidden"})
                    self.assertTrue(handler.close_connection)
        service.client.credentials.assert_not_called()

    def test_operator_certificate_is_allowed(self):
        handler = object.__new__(handler_for(self.service(), OPERATOR_PIN))
        handler.connection = MagicMock()
        handler.connection.getpeercert.return_value = OPERATOR_CERT
        handler._json = MagicMock()
        with patch("lab.service.BaseHTTPRequestHandler.parse_request", return_value=True):
            self.assertTrue(handler.parse_request())
        handler._json.assert_not_called()

    def test_missing_client_certificate_is_denied(self):
        handler = object.__new__(handler_for(self.service(), OPERATOR_PIN))
        handler.connection = MagicMock()
        handler.connection.getpeercert.return_value = None
        handler._json = MagicMock()
        with patch("lab.service.BaseHTTPRequestHandler.parse_request", return_value=True):
            self.assertFalse(handler.parse_request())
        handler._json.assert_called_once_with(403, {"error": "forbidden"})


if __name__ == "__main__":
    unittest.main()
