# Access Under Control

[![Security experiment](https://github.com/v0rein/access-under-control/actions/workflows/verify.yml/badge.svg)](https://github.com/v0rein/access-under-control/actions/workflows/verify.yml)

**A stolen database password is not the same incident as a stolen workload identity.** This local DevSecOps experiment proves the difference, then tests least privilege, credential revocation, identity containment, and service recovery.

Security configuration, identities' trust rules, database permissions, attack checks, infrastructure, and evidence collection live in Git. Generated private keys, passwords and tokens do not.

## The story

Two synthetic account services use separate client certificates to authenticate to OpenBao. Each can obtain only its own short-lived, read-only PostgreSQL credentials. No application has a static DB password or an operator token.

```mermaid
flowchart LR
  A[Service A identity] -->|TLS and exact certificate pin| O[OpenBao]
  B[Service B identity] -->|TLS and exact certificate pin| O
  O -->|Temporary credentials| A
  O -->|Temporary credentials| B
  A -->|Verified TLS: SELECT A only| DB[(PostgreSQL)]
  B -->|Verified TLS: SELECT B only| DB
  R[Trusted incident operator] -->|Revoke leases and identity access| O
  R -->|Verified mTLS and exact operator pin| A
  R -->|Verified mTLS and exact operator pin| B
```

The test runner deliberately receives test identities to simulate theft. The application containers receive only their own identity. There is no exploitable `/debug` endpoint added to manufacture the incident.

| Stage | What must be demonstrated |
|---|---|
| Normal operation | Both services read their own synthetic balance |
| Password theft | A's credential reads A but cannot read B, write, create roles or grant privileges; A's identity also cannot read B through its application API |
| Lease revocation | That password cannot reconnect, its active session ends, both services remain usable |
| Surviving identity | A can obtain another allowed credential: password revocation alone was insufficient |
| Identity containment | Disable A login, discover and revoke A tokens, revoke A leases; old tokens and passwords fail, B still works |
| Trusted recovery | Restore A's trusted configuration as a **lab reset**, then verify service recovery |
| Expiry | Observe automatic lease cleanup terminating an active session and rejecting reconnection |
| Evidence | Correlate credential issuance with private audit records; export only allowlisted fields |

## Run

Verified locally: **40 unit tests and 32 integration assertions passed twice**, including a restart/unseal between runs. [Actual sanitized evidence](evidence/README.md). [GitHub Actions](https://github.com/v0rein/access-under-control/actions/workflows/verify.yml) reproduces the experiment and preserves sanitized run artifacts.

Requirements: Docker Engine with Compose v2+, Linux containers, Python 3.10+ on the host (standard library only), Git. Windows with Docker Desktop works; no WSL tooling is required. The locked wheels target Linux x86-64/Python 3.12. Container memory limits total approximately 1.5 GiB during tests; allow additional Docker overhead.

```powershell
python tools/lab.py setup
python tools/lab.py test
python tools/lab.py test   # Repeat using the same volumes; no destructive reset
python tools/lab.py down   # Stops this project; keeps generated trust and data
```

After stopping/restarting OpenBao, unseal the existing lab before testing:

```powershell
python tools/lab.py resume
python tools/lab.py test
```

`setup` is one-shot and refuses existing or partial state. It never deletes volumes to make a failed bootstrap disappear. Inspect private state locally if it fails; do not paste root material or raw logs into an issue. Initialization uses a longer, bounded timeout and never retries a possibly completed initialization request.

No host ports are published. The experiment probes application HTTPS endpoints only inside an internal Docker network. Applications require mTLS and authorize the exact operator client certificate; another service's valid identity is denied. OpenBao and all DB connections use verified TLS, and PostgreSQL rejects non-TLS network connections.

Fresh certificates last **48 hours**; the local signing key is discarded after provisioning. An expired lab needs new trust material in a separate Compose project or an explicit operator-managed renewal process. `resume` cannot renew expired certificates. This is intentionally a short-lived experiment, not a deployed service.

## Security boundaries

- Exact client leaf certificates are pinned to separate OpenBao auth roles. A certificate for A cannot select B's role. Tokens have no default policy and cannot mint arbitrary tokens or change policy.
- Service DB roles inherit only their own reader role. PUBLIC database/schema access is removed. SQL permission denials require SQLSTATE `42501`; network failures cannot count as an authorization success.
- OpenBao's DB account is **not a superuser**. It is nevertheless a trusted credential issuer with role-management authority; its compromise is outside the workload-containment claim.
- Session termination uses a narrowly scoped `SECURITY DEFINER` function with a fixed search path, a separate non-login owner, validated dynamic role names and manager membership. The DB manager does not receive unrestricted `pg_signal_backend`.
- The incident operator can enumerate/revoke tokens across the lab to find every A token. This is a trusted, powerful incident role, not a workload identity.
- Root bootstrap credentials are transient, mode `0600`, and removed after the root token is revoked. The local unseal key and initial DB admin password remain in an operator-controlled volume. DB can read its password, not the mode-0600 unseal/root files. Compose secrets are not claimed to be a hardware vault.
- Runtime containers run non-root with read-only roots, dropped capabilities, no privilege escalation, PID/memory limits and no Docker socket. The offline PKI initializer alone runs root to set volume ownership.
- Images use immutable digests, Python wheels use exact versions and hashes, and CI actions use full commit SHAs. Updates require deliberate review and revalidation.

## What the evidence means

Runs first write JSON to a private Docker evidence volume. The host exports sanitized reports through container stdout to `evidence/runs/` (ignored by Git); no host directory is mounted for container writes, so different Linux host/container UIDs do not require world-writable directories. Each report records named checks, overall outcome, UTC timestamps, source revision (with `-dirty` when applicable), runtime image identifiers, selected timings and audit correlation hashes. Failure exits nonzero. The CI artifact contains these summaries, never raw OpenBao audit logs.

`revoke_api_seconds` measures the synchronous lease-revocation API call, not human incident response or a latency percentile. `observed_seconds` measures polling until session termination during automatic cleanup, not a hard real-time TTL guarantee. A successful run is one local observation.

PostgreSQL password expiration blocks new authentication; it does not itself kill existing sessions. That requires OpenBao's revocation worker and the scoped termination function. Broker outages may therefore leave established sessions alive beyond TTL. Revocation SQL is transactional: the demonstration verifies access after revocation returns, and does **not** prove atomic exclusion of an attacker continuously racing new connections during the transaction.

Restoring the same certificate is explicitly a repeatable lab reset after the simulated compromise is removed. For a real stolen private key, replace the workload and rotate its identity before restoring access. This repository does not claim to automate that production response.

The containment drill is sequential. Deleting the certificate role and sweeping a snapshot of token accessors does not prove atomic eviction against concurrent logins or credential issuance already in flight. Real incident containment also needs workload isolation and an issuance-denial gate before reconciliation; the reported checks cover the controlled sequence and discovered tokens.

## Scope

Threat model: an attacker steals a service DB credential or its application identity. The host, Docker daemon, operator, OpenBao, and DB administration remain trusted. Docker administrators can bypass these boundaries. Confidentiality and permission containment are tested; tenant-level denial-of-service isolation is not. A credential-issuance or connection flood can exhaust the shared broker/database. The single-node Raft backend has no HA, disaster recovery, external key custody, public-cloud IAM, or production-grade workload attestation. No compliance certification is implied.

The project focuses on identity and access lifecycle. It complements CI scanning/supply-chain and runtime-detection portfolios; adding Kubernetes, a dashboard, SIEM, or a scanner suite would not strengthen these particular assertions.

## Layout and references

- `compose.yaml`: isolation, identities' volume mounts and resource limits.
- `config/`: OpenBao configuration, ACLs, dynamic roles and database permissions.
- `lab/bootstrap.py`: one-shot local trust creation and constrained configuration.
- `lab/client.py`, `lab/service.py`: verified connections and bounded credential replacement.
- `lab/experiment.py`: executable attack narrative and sanitized evidence.
- `tests/`: client, bootstrap and evidence failure cases.
- `tools/lab.py`: cross-platform setup/test/resume/down; no dependency installation on the host.
- [Design](docs/specs/2026-12-14-access-under-control-design.md), [implementation plan](docs/plans/2026-12-14-implementation.md).

Implementation references: [OpenBao certificate authentication](https://openbao.org/docs/auth/cert/), [PostgreSQL dynamic credentials](https://openbao.org/docs/secrets/databases/postgresql/), [declarative audit](https://openbao.org/docs/configuration/audit/), [Raft storage](https://openbao.org/docs/configuration/storage/raft/), [PostgreSQL role membership](https://www.postgresql.org/docs/16/role-membership.html).
