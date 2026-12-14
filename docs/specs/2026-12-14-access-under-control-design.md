# Access Under Control

## Intent
DevSecOps portfolio: demonstrate the lifetime and blast radius of stolen database credentials. Security and Everything-as-Code are the user's priorities. A local, reproducible experiment must distinguish a stolen database password from a compromised workload identity.

## Approach
Use Docker Compose, OpenBao, PostgreSQL and a small Python service instantiated twice. Kubernetes adds no necessary security boundary for this experiment; a public cloud is unavailable in the existing account context. No scanners-as-the-main-story, portal steps, dashboard, or production-readiness claim.

## Trust boundaries
- Operator/host and Docker daemon are trusted. Host-root or Docker access defeats container isolation; this is explicitly outside the threat model.
- Each service receives only its own client certificate/key and public CA. OpenBao pins each exact client certificate to its own policy; a client must not select the other identity at login.
- Each service also has a separate server certificate for its HTTPS API. Applications require a verified client certificate and authorize only the exact public operator leaf. A service identity must be denied access to the other service's API, closing the peer-HTTP bypass. TLS handshake timeouts apply before any handshake.
- TLS with CA and hostname verification covers OpenBao and PostgreSQL connections (DB verify-full). PostgreSQL rejects non-TLS network connections. No published DB, OpenBao, or application ports; commands run inside the project network.
- App tokens can only read their own dynamic database role and manage their own token. No default policy, arbitrary minting, policy editing, or lease administration.
- Database roles have SELECT on their service's schema only. No writes, cross-service reads, superuser, role creation, or privileged role membership.
- OpenBao's DB management identity is not a database superuser. Any privileged session-termination function is fixed-search-path, narrowly scoped to the lab's dynamic roles, with PUBLIC EXECUTE removed.
- Bootstrap is a distinct trusted, one-shot operation. Generated secrets live in Docker volumes, never source, environment variables, reports, or Terraform state. Bootstrap root token is revoked after constrained operator authentication works. Single-node Raft storage and local unseal material are lab limitations, not an HA or production key-custody design. OpenBao 2.7 does not support the old file backend.

## Story and acceptance
1. Both services authenticate as distinct identities and read their own synthetic balance data.
2. Steal one dynamically issued service-A DB credential inside the test runner (no exploitable production endpoint). Verify it reads A, cannot read B, cannot write, create roles, or grant itself B privileges. Assert exact permission error SQLSTATE, not any failure.
3. Keep an attacker DB connection open. Revoke the lease. Verify new connections fail and existing sessions die. Verify B remains usable and A obtains replacement credentials and recovers. Revocation SQL must prevent login before terminating sessions and deleting the role.
4. Demonstrate why DB lease revocation does not evict a fully compromised workload: its surviving OpenBao identity can mint another allowed credential. Containment therefore removes A's certificate authentication role AND revokes its issued token(s)/leases. Test both an already issued token and a new login; B still works.
5. Restore A's trusted authentication configuration only after the simulated workload compromise has been removed. State clearly that restoring the same certificate is a lab reset, not real-world identity rotation after private-key theft.
6. Test automatic lease expiry separately from explicit revocation. PostgreSQL password expiry blocks new login but does not itself kill established sessions; assert eventual cleanup by OpenBao within a bounded observation period, without claiming exact TTL enforcement during broker outage.
7. Policy/auth/DB-role payloads, infrastructure, workload configuration, attacks, checks, and evidence collection are versioned. Run artifacts include named PASS/FAIL assertions, timestamps, timing definitions, source revision and image identity, and sanitized audit-derived evidence. Never dump tokens, passwords, keys, full API responses or raw logs. Write reports in a private named volume, then export sanitized summaries through stdout; do not rely on host/container UID equality or world-writable host mounts.

## Failure behavior
Bounded connection/request timeouts and bounded retries. No silent fallback to static/admin credentials. Bootstrap refuses partially initialized or already populated state rather than overwriting it. Repeated experiment runs must not destroy volumes or unrelated resources. Cleanup only stops this Compose project; destructive volume removal is a separate explicit command. Shared-broker/database resource-exhaustion attacks are outside the confidentiality/permissions containment claim.

## Validation
Unit tests for policy scope, SQL privileges and revocation order, certificate properties, report sanitization and client fail-closed behavior. Real-container integration tests must prove actual positive and negative access, active-session revocation, identity containment, recovery, expiry and audit correlation. CI runs unit and integration checks with minimal permissions and pinned actions/images. A fresh independent security review checks implementation and storyline before completion.

## Remaining builder choices
Implementation is delegated by the user's instruction to proceed. Prefer native OpenBao API and Python stdlib; psycopg for PostgreSQL and cryptography for local certificate generation. Image versions are locked to immutable digests after registry verification; CI actions use full commit SHAs and Python wheels use hashes. No external accounts, messages, publication or deployment is authorized by this local build.
