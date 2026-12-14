import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from lab.bootstrap import cert_role, generate_pki, safe_failure, validate_manager


ROOT = Path(__file__).resolve().parents[1]


class BootstrapTests(unittest.TestCase):
    def manager_connection(self, denial_state="42501", allowed_index=None, signal=False):
        class DatabaseFailure(Exception):
            sqlstate = denial_state
        connection = MagicMock()
        connection.autocommit = True
        count = 0
        def execute(query):
            nonlocal count
            index = count
            count += 1
            if index < 4 and index != allowed_index:
                raise DatabaseFailure("password=never-print-this")
            result = MagicMock()
            result.fetchone.return_value = (signal,)
            return result
        connection.execute.side_effect = execute
        return connection

    def test_live_manager_checks_require_permission_denials(self):
        connection = self.manager_connection()
        with patch("builtins.print") as output:
            validate_manager(connection)
        self.assertEqual(connection.execute.call_count, 5)
        output.assert_called_once()
        self.assertNotIn("password", str(output.call_args))

    def test_live_manager_checks_fail_closed_for_wrong_error_or_allowed_access(self):
        for connection in (
            self.manager_connection(denial_state="08006"),
            self.manager_connection(allowed_index=0),
            self.manager_connection(allowed_index=2),
            self.manager_connection(signal=True),
        ):
            with self.subTest(connection=connection), self.assertRaises(RuntimeError) as failure:
                validate_manager(connection)
            self.assertNotIn("password", str(failure.exception))

    def test_live_manager_checks_require_autocommit(self):
        connection = self.manager_connection()
        connection.autocommit = False
        with self.assertRaises(RuntimeError):
            validate_manager(connection)
        connection.execute.assert_not_called()

    def test_diagnostic_omits_exception_message(self):
        try:
            raise RuntimeError("password=never-print-this")
        except RuntimeError as error:
            diagnostic = safe_failure(error)
        self.assertIn("type=RuntimeError", diagnostic)
        self.assertIn("line=", diagnostic)
        self.assertNotIn("password", diagnostic)
        self.assertNotIn("never-print-this", diagnostic)

    def test_pki_identity_scope_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as temp, patch("lab.bootstrap.os.chown", create=True):
            root = Path(temp)
            args = [root / name for name in ("state", "pki", "bao-data", "audit", "pgdata")]
            evidence = root / "evidence"
            generate_pki(*args, evidence=evidence)
            self.assertTrue(evidence.is_dir())
            if os.name != "nt":
                self.assertEqual(evidence.stat().st_mode & 0o777, 0o700)
            for name in ("service-a", "service-b", "operator", "bao", "db"):
                server = name in ("bao", "db")
                prefix = "server" if server else "client"
                cert = x509.load_pem_x509_certificate((args[1] / name / f"{prefix}.crt").read_bytes())
                self.assertFalse(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
                self.assertEqual(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName), [name])
                usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                self.assertEqual(list(usage), [ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH])
                ca = x509.load_pem_x509_certificate((args[1] / name / "ca.crt").read_bytes())
                cert.verify_directly_issued_by(ca)
            operator_public = (args[1] / "operator" / "client.crt").read_bytes()
            for name in ("service-a", "service-b"):
                identity = args[1] / name
                cert = x509.load_pem_x509_certificate((identity / "server.crt").read_bytes())
                self.assertEqual(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value), [ExtendedKeyUsageOID.SERVER_AUTH])
                self.assertEqual(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName), [name])
                cert.verify_directly_issued_by(ca)
                self.assertNotEqual((identity / "client.key").read_bytes(), (identity / "server.key").read_bytes())
                self.assertEqual((identity / "operator.crt").read_bytes(), operator_public)
                self.assertEqual({item.name for item in identity.glob("*.key")}, {"client.key", "server.key"})
                self.assertNotIn(b"PRIVATE KEY", (identity / "operator.crt").read_bytes())
                if os.name != "nt":
                    self.assertEqual((identity / "server.key").stat().st_mode & 0o777, 0o600)
            first_key = (args[1] / "service-a" / "client.key").read_bytes()
            with self.assertRaises(RuntimeError):
                generate_pki(*args)
            self.assertEqual(first_key, (args[1] / "service-a" / "client.key").read_bytes())
            role = cert_role("service-a", args[1])
            self.assertEqual(role["token_policies"], ["service-a"])
            self.assertTrue(role["token_no_default_policy"])
            leaf = x509.load_pem_x509_certificate(role["certificate"].encode())
            self.assertFalse(leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)

    def test_policies_are_scoped_to_one_credential_path(self):
        for identity, other in (("service-a", "service-b"), ("service-b", "service-a")):
            text = (ROOT / "config" / "policies" / f"{identity}.hcl").read_text()
            self.assertNotIn("*", text)
            self.assertIn(f'database/creds/{identity}', text)
            self.assertNotIn(other, text)
            self.assertNotIn("sudo", text)
            self.assertNotIn("create", text)

    def test_database_manager_and_revocation_scope(self):
        sql = (ROOT / "config" / "database" / "init.sql").read_text()
        self.assertIn("bao_manager LOGIN CREATEROLE NOSUPERUSER NOINHERIT", sql)
        self.assertIn("SECURITY DEFINER SET search_path = pg_catalog", sql)
        self.assertIn("OWNER TO session_reaper", sql)
        self.assertIn("membership.admin_option", sql)
        self.assertIn("REVOKE ALL ON FUNCTION lab_admin.terminate_login(text) FROM PUBLIC", sql)
        self.assertNotIn("GRANT pg_signal_backend TO bao_manager", sql)
        for identity in ("service-a", "service-b"):
            role = json.loads((ROOT / "config" / "database" / f"{identity}.json").read_text())
            revoke = role["revocation_statements"][0]
            self.assertLess(revoke.index("NOLOGIN"), revoke.index("terminate_login"))
            self.assertLess(revoke.index("terminate_login"), revoke.index("DROP ROLE"))
            self.assertIn("NOCREATEROLE", role["creation_statements"][0])


if __name__ == "__main__":
    unittest.main()
