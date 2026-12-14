"""One-shot local trust bootstrap. Never print secret material."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


_STAGE = "starting"


def _stage(name: str) -> None:
    global _STAGE
    _STAGE = name


def safe_failure(error: Exception) -> str:
    """Exception messages may contain SQL or credentials; emit only source metadata."""
    frame = error.__traceback__
    while frame is not None and frame.tb_next is not None:
        frame = frame.tb_next
    line = frame.tb_lineno if frame is not None else 0
    status = getattr(error, "status", None)
    status_text = f" status={status}" if isinstance(status, int) else ""
    return f"Bootstrap failed: stage={_STAGE} type={type(error).__name__} line={line}{status_text}; private state preserved"


def _write(path: Path, data: bytes, mode: int = 0o600, uid: int = 1000) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    if hasattr(os, "chown"):
        os.chown(path, uid, uid)


def _directory(path: Path, uid: int = 1000, mode: int = 0o700) -> None:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(mode)
    if hasattr(os, "chown"):
        os.chown(path, uid, uid)


def generate_pki(
    state: Path = Path("/state"), pki: Path = Path("/pki"),
    bao_data: Path = Path("/bao-data"), audit: Path = Path("/audit"),
    pgdata: Path = Path("/pgdata"), evidence: Path | None = None,
) -> None:
    _directory(state, mode=0o755)
    if any(state.iterdir()) or any(pki.glob("*/*")):
        raise RuntimeError("Bootstrap state already exists; refusing overwrite")
    _write(state / "initializing", b"local trust bootstrap\n")
    _directory(bao_data)
    _directory(audit)
    _directory(pgdata, uid=999)
    if evidence is not None:
        _directory(evidence)
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Access Under Control local CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=7))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    for name in ("bao", "db", "service-a", "service-b", "operator"):
        uid = 999 if name == "db" else 1000
        target = pki / name
        _directory(target, uid)
        _write(target / "ca.crt", ca.public_bytes(serialization.Encoding.PEM), 0o444, uid)
        purposes = ("server",) if name in ("bao", "db") else ("client", "server") if name in ("service-a", "service-b") else ("client",)
        for prefix in purposes:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            server = prefix == "server"
            cert = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                    .issuer_name(ca.subject).public_key(key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=48))
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                    .add_extension(x509.KeyUsage(True, False, server, False, False, False, False, False, False), critical=True)
                    .sign(ca_key, hashes.SHA256()))
            _write(target / f"{prefix}.crt", cert.public_bytes(serialization.Encoding.PEM), 0o444, uid)
            _write(target / f"{prefix}.key", key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), uid=uid)
    for name in ("service-a", "service-b"):
        _write(pki / name / "operator.crt", (pki / "operator" / "client.crt").read_bytes(), 0o444)
    _write(state / "db-password", secrets.token_urlsafe(36).encode(), 0o444)
    _write(state / "initialized", b"PKI ready\n")
    (state / "initializing").unlink()


def cert_role(identity: str, pki: Path = Path("/pki")) -> dict:
    if identity not in ("service-a", "service-b", "operator"):
        raise ValueError("Unknown identity")
    return {
        "certificate": (pki / identity / "client.crt").read_text(),
        "token_policies": [identity],
        "token_no_default_policy": True,
        "token_ttl": "300s",
        "token_max_ttl": "600s",
        "token_explicit_max_ttl": "600s",
    }


def validate_manager(connection) -> None:
    """Prove the live issuer's ordinary boundaries without exposing its password."""
    if connection.autocommit is not True:
        raise RuntimeError("Manager checks require autocommit")
    denied_queries = (
        "SELECT cents FROM service_a.balances",
        "SELECT cents FROM service_b.balances",
        "SET ROLE service_a_reader",
        "SELECT lab_admin.terminate_login('postgres')",
    )
    for query in denied_queries:
        try:
            connection.execute(query)
        except Exception as error:
            if getattr(error, "sqlstate", None) != "42501":
                raise RuntimeError("Manager boundary check failed unexpectedly") from None
        else:
            raise RuntimeError("Manager boundary unexpectedly allowed")
    row = connection.execute(
        "SELECT pg_has_role(current_user, 'pg_signal_backend', 'MEMBER')"
    ).fetchone()
    if row is None or row[0] is not False:
        raise RuntimeError("Manager has unrestricted session signaling")
    print("Manager boundaries verified: four permission denials and no signal role")


def configure(state: Path = Path("/state"), config: Path = Path("/config")) -> None:
    import psycopg
    from psycopg import sql
    from lab.client import BaoClient, BaoError

    _stage("state-validation")
    if not (state / "initialized").exists():
        raise RuntimeError("PKI bootstrap required")
    if (state / "configuring").exists() or (state / "configured").exists():
        raise RuntimeError("Bootstrap configuration already attempted; refusing overwrite")
    _stage("waiting-for-openbao")
    client = BaoClient()
    for attempt in range(30):
        try:
            existing = client.request("GET", "sys/init")
            break
        except BaoError:
            if attempt == 29:
                raise RuntimeError("OpenBao unavailable") from None
            time.sleep(1)
    if existing.get("initialized"):
        raise RuntimeError("OpenBao already initialized; refusing overwrite")
    _stage("initializing-openbao")
    _write(state / "configuring", b"one-shot configuration\n")
    # Initialization is never retried: its response contains irreplaceable local recovery material.
    initialized = client.request("POST", "sys/init", {"secret_shares": 1, "secret_threshold": 1}, timeout=60)
    _write(state / "bootstrap-init.json", json.dumps(initialized).encode())
    _write(state / "unseal.json", json.dumps({"keys_base64": initialized["keys_base64"]}).encode())
    _write(state / "bootstrap-token", initialized["root_token"].encode())
    _stage("unsealing-openbao")
    client.request("POST", "sys/unseal", {"key": initialized["keys_base64"][0]})
    client.token = initialized["root_token"]
    _stage("waiting-for-active-node")
    for attempt in range(30):
        try:
            health = client.request("GET", "sys/health")
            if health.get("initialized") and not health.get("sealed") and not health.get("standby"):
                break
        except BaoError:
            pass
        if attempt == 29:
            raise RuntimeError("OpenBao did not become active")
        time.sleep(0.5)
    # Audit is declared in bao.hcl and must already be active before secrets arrive.
    _stage("verifying-audit")
    audit_devices = client.request("GET", "sys/audit")
    if "lab/" not in audit_devices.get("data", {}):
        raise RuntimeError("Required audit device unavailable")
    _stage("enabling-engines")
    client.request("POST", "sys/auth/cert", {"type": "cert"})
    client.request("POST", "sys/mounts/database", {"type": "database"})
    for identity in ("service-a", "service-b", "operator"):
        _stage(f"configuring-{identity}")
        client.request("PUT", f"sys/policies/acl/{identity}", {"policy": (config / "policies" / f"{identity}.hcl").read_text()})
        client.request("POST", f"auth/cert/certs/{identity}", cert_role(identity))

    _stage("configuring-database-roles")
    admin_password = (state / "db-password").read_text()
    manager_password = secrets.token_urlsafe(36)
    with psycopg.connect(host="db", dbname="ledger", user="postgres", password=admin_password,
                          sslmode="verify-full", sslrootcert="/identity/ca.crt", connect_timeout=5,
                          options="-c statement_timeout=5000 -c lock_timeout=2000") as db:
        db.execute((config / "database" / "init.sql").read_text())
        db.execute(sql.SQL("ALTER ROLE bao_manager PASSWORD {};").format(sql.Literal(manager_password)))
    _stage("validating-manager-boundaries")
    with psycopg.connect(host="db", dbname="ledger", user="bao_manager", password=manager_password,
                          sslmode="verify-full", sslrootcert="/identity/ca.crt", connect_timeout=5,
                          options="-c statement_timeout=5000 -c lock_timeout=2000", autocommit=True) as manager:
        validate_manager(manager)
    _stage("configuring-database-engine")
    client.request("POST", "database/config/ledger", {
        "plugin_name": "postgresql-database-plugin", "allowed_roles": ["service-a", "service-b"],
        "connection_url": "postgresql://{{username}}:{{password}}@db:5432/ledger?sslmode=verify-full&sslrootcert=/identity/ca.crt",
        "username": "bao_manager", "password": manager_password,
        "username_template": "lab_{{.RoleName}}_{{random 16}}",
        "password_authentication": "scram-sha-256",
    })
    for identity in ("service-a", "service-b"):
        _stage(f"configuring-dynamic-{identity}")
        client.request("POST", f"database/roles/{identity}", json.loads((config / "database" / f"{identity}.json").read_text()))
    _stage("rotating-manager-password")
    client.request("POST", "database/rotate-root/ledger", {})
    _stage("verifying-operator")
    operator = BaoClient()
    operator.login("operator")
    operator.request("GET", "auth/token/lookup-self")
    operator.request("POST", "auth/token/revoke-self", {})
    _stage("revoking-bootstrap-root")
    client.request("POST", "auth/token/revoke-self", {})
    (state / "bootstrap-token").unlink()
    (state / "bootstrap-init.json").unlink()
    _write(state / "configured", b"Root revoked; operator verified\n")
    (state / "configuring").unlink()


def unseal(state: Path = Path("/state")) -> None:
    from lab.client import BaoClient
    if not (state / "configured").exists():
        raise RuntimeError("Successful configuration required")
    keys = json.loads((state / "unseal.json").read_text())["keys_base64"]
    BaoClient().request("POST", "sys/unseal", {"key": keys[0]})


def main() -> None:
    commands = {"pki": lambda: generate_pki(evidence=Path("/evidence")), "configure": configure, "unseal": unseal}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        raise SystemExit("Usage: python -m lab.bootstrap pki|configure|unseal")
    try:
        commands[sys.argv[1]]()
    except Exception as error:
        raise SystemExit(safe_failure(error)) from None
    print(f"Bootstrap {sys.argv[1]} complete")


if __name__ == "__main__":
    main()
