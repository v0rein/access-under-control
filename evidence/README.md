# Verified local runs

Measured on Docker Desktop Linux containers, Windows host, 2026-12-14. These sanitized JSON files are actual output, not expected fixtures.

| Check | R1 | R2 |
|---|---|---|
| Integration assertions | 32/32 | 32/32 |
| Unit tests in the same invocation | 40/40 | 40/40 |
| Source state | Clean `c8468aa` | Clean `0dea363` |
| Starting condition | Fresh v2 trust bootstrap | Same volumes after down/resume/unseal |

- [R1 report](verified-r1.json)
- [R2 report](verified-r2.json)

Both runs verify DB permissions, cross-service API denial, exact identity selection, wrong hostname/CA rejection, plaintext DB rejection, bounded TLS handshake, active-session revocation, actual application credential replacement, sequential identity containment, trusted lab reset and expiry cleanup. Successful issuance is correlated with OpenBao audit records without exposing their raw contents.

The bootstrap separately verified four manager permission denials (both schemas, SET ROLE, out-of-scope session termination) and lack of unrestricted session-signaling membership. The temporary root material was removed after root-token revocation.

Independent review found and corrected unauthenticated peer API access and Linux bind-mount UID assumptions. The mTLS regression suite and real-container assertions cover those fixes. Gitleaks found no secret material; actionlint accepted the workflow. These reports document local runs before publication; current hosted results and artifacts are available in [GitHub Actions](https://github.com/v0rein/access-under-control/actions/workflows/verify.yml).

Two observations are not a latency distribution, production security certification, atomic eviction proof under adversarial concurrency, or a DoS isolation test. See the main README for the trust model and limits. No cloud resources were deployed.
