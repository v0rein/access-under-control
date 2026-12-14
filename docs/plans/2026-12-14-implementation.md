# Access Under Control Implementation Plan

**Goal:** Reproduce and verify the blast radius, revocation, containment and recovery of stolen credentials.
**Architecture:** Compose-managed isolated network, TLS OpenBao, TLS PostgreSQL, two identical service processes with separate identities, operator-only runner.
**Spec:** ../specs/2026-12-14-access-under-control-design.md

## Global constraints
No secrets in Git, reports, argv, environment variables or Terraform state. No host ports. Never destroy existing project data automatically. Runtime services non-root, capabilities dropped, no-new-privileges, memory/PID limits. Local trusted bootstrap and single-node custody are explicit limitations.

## Review focus
Wrong identity at cert login; surviving tokens after auth-role deletion; existing sessions after password expiry; broad DB-manager privileges; false PASS due to network failure instead of permission denial.

### Task 1: Infrastructure and policy contract
- [ ] Write Compose, Dockerfile, dependency locks, OpenBao TLS configuration, role and policy payloads, SQL schema and least-privilege manager.
- [ ] Bootstrap local PKI and database; initialize/unseal/configure OpenBao; verify operator identity then revoke root.
- [ ] Validate Compose and prove manager cannot read service data or manage arbitrary users.

### Task 2: Workload client
- [ ] Implement `BaoClient(identity)` with verified TLS, bounded timeouts and generic safe errors, `login()` and scoped credential issuance.
- [ ] Implement `Service(identity)` with own DB connection, bounded reauthentication and replacement on revoked credentials; no admin fallback.
- [ ] Unit tests exercise certificate validation failures, denial handling, token refresh and credential replacement.

### Task 3: Evidence and integration
- [ ] Run real services; attack own/cross-schema, writes and escalation; assert exact SQLSTATE.
- [ ] Hold active sessions, revoke, prove reconnect denied, service recovery and unaffected B.
- [ ] Demonstrate identity reissuance, containment of new login and existing tokens, then explicit lab reset.
- [ ] Observe expiry and audit records; export only allowlisted fields and revision/image metadata.
- [ ] Run full integration twice without destructive reset, unit tests, and independent review.

### Task 4: Delivery
- [ ] README with threat model, trust boundaries, commands, measured evidence, limitations and architecture.
- [ ] Minimal-permission CI, pinned dependencies and secret-exclusion checks.
- [ ] Save durable outcomes to shared Obsidian vault; no remote publication without instruction.
