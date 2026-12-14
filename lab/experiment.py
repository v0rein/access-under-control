"""Real-container checks; report only allowlisted facts, never credentials or raw errors."""
import hashlib
import json
import socket
import ssl
import sys
import time
import urllib.request
from urllib.error import HTTPError
from datetime import datetime, timezone
from pathlib import Path

import psycopg

from lab.client import BaoClient, BaoError, connect_db, tls_context
from lab.evidence import metadata as sanitize_metadata


class CheckFailed(Exception):
    pass


class Report:
    def __init__(self):
        self.started = datetime.now(timezone.utc).isoformat()
        self.checks = []

    def check(self, name, condition, **measurements):
        if not all(isinstance(v, (int, float, bool)) for v in measurements.values()):
            raise ValueError("Only numeric measurements may enter evidence")
        self.checks.append({"name": name, "passed": bool(condition), **measurements})
        print(f"{'PASS' if condition else 'FAIL'} {name}", flush=True)
        if not condition:
            raise CheckFailed(name)

    def save(self, audit):
        directory = Path("/evidence")
        directory.mkdir(exist_ok=True)
        metadata_path = directory / "metadata.json"
        metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else {}
        # Host metadata is untrusted input: export only bounded immutable identifiers.
        metadata = sanitize_metadata(metadata)
        data = {"started_at": self.started, "finished_at": datetime.now(timezone.utc).isoformat(),
                "passed": bool(self.checks) and all(c["passed"] for c in self.checks),
                "checks": self.checks, "metadata": metadata, "audit": audit}
        filename = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ.json")
        target = directory / filename
        target.write_text(json.dumps(data, indent=2) + "\n")
        print(f"Evidence: {filename}", flush=True)


def wait_for(predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.5)
    return False


def balance(identity, expected):
    try:
        with urllib.request.urlopen(f"https://{identity}:8080/balance", context=tls_context(), timeout=5) as response:
            body = json.load(response)
        return body == {"service": identity, "cents": expected}
    except (OSError, ValueError):
        return False


def fails_closed(identity):
    try:
        with urllib.request.urlopen(f"https://{identity}:8080/balance", context=tls_context(), timeout=5):
            return False
    except HTTPError as error:
        with error:
            return error.code == 503 and json.load(error) == {"error": "service unavailable"}
    except (OSError, ValueError):
        return False


def issuance_count(identity):
    count = 0
    with Path("/audit/audit.jsonl").open() as stream:
        for line in stream:
            entry = json.loads(line)
            if (entry.get("type") == "response" and not entry.get("error")
                    and entry.get("request", {}).get("path") == f"database/creds/{identity}"):
                count += 1
    return count


def denied(client, method, path, payload=None, statuses=(403,)):
    try:
        client.request(method, path, payload)
    except BaoError as exc:
        return exc.status in statuses
    return False


def sql_denied(connection, query):
    try:
        connection.execute(query)
    except psycopg.Error as exc:
        return exc.sqlstate == "42501"
    return False


def login_denied(credentials):
    try:
        connection = connect_db(credentials)
    except psycopg.OperationalError as exc:
        # libpq startup failures may lack SQLSTATE; recognize only the server's auth rejection.
        return exc.sqlstate in {"28P01", "28000"} or "password authentication failed" in str(exc)
    connection.close()
    return False


def session_dead(connection):
    try:
        connection.execute("SELECT 1")
    except psycopg.Error as exc:
        return connection.closed or exc.sqlstate == "57P01"
    return False


def audit_projection(request_ids):
    records = []
    for line in Path("/audit/audit.jsonl").read_text().splitlines():
        entry = json.loads(line)
        request = entry.get("request", {})
        if request.get("id") not in request_ids:
            continue
        path = request.get("path", "")
        if path not in {"database/creds/service-a", "database/creds/service-b"}:
            continue
        records.append({"type": entry.get("type"), "operation": request.get("operation"),
                        "path": path, "error": bool(entry.get("error")),
                        "request_id_sha256": hashlib.sha256(request["id"].encode()).hexdigest()})
    return records


def run(report, request_ids):
    from lab.bootstrap import cert_role

    operator = BaoClient()
    operator.login("operator")
    a = BaoClient("/pki/service-a")
    a.login("service-a")
    b = BaoClient("/pki/service-b")
    b.login("service-b")
    report.check("both_services_read_own_data", wait_for(lambda: balance("service-a", 125000) and balance("service-b", 78000)))

    report.check("a_certificate_cannot_select_b_identity", denied(a, "POST", "auth/cert/login", {"name": "service-b"}, (400, 403)))
    report.check("a_token_cannot_issue_b_credentials", denied(a, "GET", "database/creds/service-b"))
    report.check("a_token_cannot_edit_policy", denied(a, "PUT", "sys/policies/acl/service-a", {"policy": ""}))
    report.check("a_token_cannot_create_tokens", denied(a, "POST", "auth/token/create", {"policies": ["root"]}))
    peer_denied = False
    try:
        with urllib.request.urlopen("https://service-b:8080/balance", context=tls_context("/pki/service-a"), timeout=5):
            pass
    except HTTPError as error:
        with error:
            peer_denied = error.code == 403 and json.load(error) == {"error": "forbidden"}
    report.check("a_identity_cannot_read_b_application_api", peer_denied)
    with socket.create_connection(("service-b", 8080), timeout=5):
        # Hold TCP open without a TLS ClientHello; the server must time out this peer.
        time.sleep(0.1)
        started = time.monotonic()
        responsive = wait_for(lambda: balance("service-b", 78000), 12)
        report.check("incomplete_tls_handshake_is_bounded", responsive, recovery_seconds=round(time.monotonic() - started, 4))

    wrong_name = ssl.create_default_context(cafile="/identity/ca.crt")
    rejected = False
    try:
        with socket.create_connection(("bao", 8200), timeout=5) as raw:
            with wrong_name.wrap_socket(raw, server_hostname="wrong.lab"):
                pass
    except ssl.SSLCertVerificationError as exc:
        rejected = exc.verify_code == 62
    report.check("tls_wrong_hostname_rejected", rejected)

    rejected = False
    try:
        with socket.create_connection(("bao", 8200), timeout=5) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname="bao"):
                pass
    except ssl.SSLCertVerificationError:
        rejected = True
    report.check("tls_untrusted_ca_rejected", rejected)

    credential = a.credentials("service-a")
    request_ids.add(credential["request_id"])
    rejected = False
    try:
        unencrypted = psycopg.connect(host="db", dbname="ledger", user=credential["data"]["username"],
                                      password=credential["data"]["password"], sslmode="disable", connect_timeout=5)
    except psycopg.OperationalError as error:
        rejected = "pg_hba.conf" in str(error) and "no encryption" in str(error)
    else:
        unencrypted.close()
    report.check("database_rejects_plaintext_connections", rejected)
    attacker = connect_db(credential)
    try:
        report.check("stolen_credential_reads_a", attacker.execute("SELECT sum(cents) FROM service_a.balances").fetchone()[0] == 125000)
        report.check("stolen_credential_cannot_read_b", sql_denied(attacker, "SELECT * FROM service_b.balances"))
        report.check("stolen_credential_cannot_write", sql_denied(attacker, "UPDATE service_a.balances SET cents=0"))
        report.check("stolen_credential_cannot_create_roles", sql_denied(attacker, "CREATE ROLE attacker_escalation"))
        report.check("stolen_credential_cannot_escalate", sql_denied(attacker, "GRANT service_b_reader TO CURRENT_USER"))

        started = time.monotonic()
        operator.request("PUT", "sys/leases/revoke", {"lease_id": credential["lease_id"]})
        elapsed = time.monotonic() - started
        report.check("revoked_credential_cannot_reconnect", login_denied(credential), revoke_api_seconds=round(elapsed, 4))
        report.check("revocation_terminates_existing_session", wait_for(lambda: session_dead(attacker), 10))
        before = issuance_count("service-a")
        operator.request("PUT", "sys/leases/revoke-prefix/database/creds/service-a", {"sync": True})
        report.check("services_recover_after_all_a_leases_revoked", wait_for(lambda: balance("service-a", 125000) and balance("service-b", 78000)))
        report.check("application_obtained_replacement_credentials", issuance_count("service-a") > before)
    finally:
        attacker.close()

    # Database lease revocation is insufficient while the underlying workload identity survives.
    replacement = a.credentials("service-a")
    request_ids.add(replacement["request_id"])
    with connect_db(replacement) as connection:
        report.check("surviving_identity_can_reissue_after_db_revoke", connection.execute("SELECT sum(cents) FROM service_a.balances").fetchone()[0] == 125000)

    operator.request("DELETE", "auth/cert/certs/service-a")
    contained = False
    try:
        # Discover all A tokens, including the running workload's token, rather than just the test token.
        accessors = operator.request("LIST", "auth/token/accessors")["data"]["keys"]
        removed = 0
        for accessor in accessors:
            details = operator.request("POST", "auth/token/lookup-accessor", {"accessor": accessor})["data"]
            if "service-a" in details.get("policies", []):
                operator.request("POST", "auth/token/revoke-accessor", {"accessor": accessor})
                removed += 1
        operator.request("PUT", "sys/leases/revoke-prefix/database/creds/service-a")
        report.check("containment_revokes_discovered_a_tokens", removed >= 2, revoked_token_count=removed)
        report.check("contained_identity_cannot_log_in", denied(a, "POST", "auth/cert/login", {"name": "service-a"}, (400, 403)))
        report.check("contained_existing_token_cannot_issue", denied(a, "GET", "database/creds/service-a"))
        report.check("contained_db_credential_cannot_reconnect", login_denied(replacement))
        report.check("contained_service_fails_closed", fails_closed("service-a"))
        report.check("service_b_unaffected_by_a_containment", balance("service-b", 78000))
        contained = True
    finally:
        # This is a repeatable lab reset, explicitly NOT rotation after real private-key theft.
        operator.request("PUT", "auth/cert/certs/service-a", cert_role("service-a"))
    report.check("trusted_workload_recovers_after_lab_reset", contained and wait_for(lambda: balance("service-a", 125000)))

    a.login("service-a")
    expiry_credential = a.credentials("service-a")
    request_ids.add(expiry_credential["request_id"])
    expiry_connection = connect_db(expiry_credential)
    try:
        ttl = expiry_credential["lease_duration"]
        report.check("lease_has_bounded_lifetime", 0 < ttl <= 60, lease_seconds=ttl)
        expiry_connection.execute("SELECT 1")
        started = time.monotonic()
        expired = wait_for(lambda: session_dead(expiry_connection), ttl + 60)
        elapsed = time.monotonic() - started
        report.check("expiry_cleanup_terminates_existing_session", expired and elapsed >= max(0, ttl - 2), observed_seconds=round(elapsed, 4))
        report.check("expired_credential_cannot_reconnect", login_denied(expiry_credential))
        report.check("both_services_work_after_expiry", wait_for(lambda: balance("service-a", 125000) and balance("service-b", 78000)))
    finally:
        expiry_connection.close()
        a.request("POST", "auth/token/revoke-self")
        b.request("POST", "auth/token/revoke-self")
        operator.request("POST", "auth/token/revoke-self")


def main():
    report = Report()
    request_ids = set()
    audit = []
    try:
        run(report, request_ids)
        audit = audit_projection(request_ids)
        correlated = {record["request_id_sha256"] for record in audit if record["type"] == "response" and not record["error"]}
        report.check("issuance_correlated_with_audit", len(correlated) == len(request_ids) and bool(request_ids), correlated_issuances=len(correlated))
    except CheckFailed:
        pass
    except Exception:
        # Never expose exception messages: libpq and API errors can contain dynamic usernames/secrets.
        report.checks.append({"name": "experiment_completed_without_unexpected_error", "passed": False})
        print("FAIL experiment_completed_without_unexpected_error", flush=True)
    finally:
        report.save(audit)
    return 0 if report.checks and all(c["passed"] for c in report.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
