import io
import json
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from unittest.mock import patch

from lab.experiment import CheckFailed, Report, audit_projection, fails_closed
from lab.evidence import metadata


class EvidenceTests(unittest.TestCase):
    def test_report_rejects_string_measurements(self):
        with self.assertRaises(ValueError):
            Report().check("test", True, password="must-not-leak")

    def test_failed_check_is_recorded_before_abort(self):
        report = Report()
        with patch("sys.stdout", io.StringIO()), self.assertRaises(CheckFailed):
            report.check("cross_service_denied", False)
        self.assertEqual(report.checks, [{"name": "cross_service_denied", "passed": False}])

    def test_network_failure_cannot_count_as_fail_closed(self):
        with patch("lab.experiment.tls_context"), patch("lab.experiment.urllib.request.urlopen", side_effect=OSError("network down")):
            self.assertFalse(fails_closed("service-a"))
        error = HTTPError("http://service-a:8080/balance", 503, "unavailable", {}, io.BytesIO(b'{"error":"service unavailable"}'))
        with patch("lab.experiment.tls_context"), patch("lab.experiment.urllib.request.urlopen", side_effect=error):
            self.assertTrue(fails_closed("service-a"))

    def test_metadata_drops_unknown_fields_and_control_characters(self):
        self.assertEqual(metadata({"password": "secret", "revision": "abc123", "runtime_image": "sha256:valid", "bao_image": "bad\nvalue"}),
                         {"revision": "abc123", "runtime_image": "sha256:valid"})

    def test_audit_exports_only_correlated_allowlisted_fields(self):
        raw = json.dumps({"type": "response", "request": {"id": "correlated", "path": "database/creds/service-a", "operation": "read", "client_token": "secret"},
                          "response": {"data": {"username": "secret-user", "password": "secret-password"}}})
        with patch.object(Path, "read_text", return_value=raw):
            result = audit_projection({"correlated"})
            unrelated = audit_projection({"different"})
        self.assertEqual(len(result), 1)
        self.assertEqual(unrelated, [])
        self.assertEqual(set(result[0]), {"type", "operation", "path", "error", "request_id_sha256"})
        self.assertNotIn("secret", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
