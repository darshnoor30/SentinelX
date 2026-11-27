# Security and integrity model

Each accepted event stores original bytes (base64), their SHA-256 digest, a normalized envelope digest and provenance including adapter, namespace and simulation status. Audit entries form a serialized hash chain. Verification recomputes event hashes, sequence continuity and latest commitments for incidents, runs, rule versions and artifacts.

Hashes establish consistency after ingestion, not truth at the source, collector authenticity, actor identity or trustworthy clocks. A database administrator able to replace records and the chain head can rewrite consistent history. Tail deletion is detectable only against an independently retained checkpoint. HMAC checkpoint authentication requires an independently protected key of at least 32 characters and separately retained exports; it is not a public-key signature or WORM storage. Verification covers history only through the retained anchor.

Account/session rows and legacy feedback projections are outside derived-record verification. Audit records do not make every database table immutable. Store-level rejected events retain hash/size/error metadata rather than full malformed content. Oversized HTTP bodies are rejected before store ingestion and do not produce an evidence audit record. Configure a separate controlled quarantine if rejected originals are required.

## Access controls

Named accounts use salted scrypt password hashes (N=131072, r=8, p=1); legacy hashes upgrade on successful login. Two concurrent password operations are allowed per API instance. One-hour random bearer sessions are stored hashed and can be revoked; disabling accounts denies their access. Roles gate routes. The launcher sets `SX_BOOTSTRAP_TOKENS=false`; production rejects bootstrap tokens. Rotate any exposed shared token. Use HTTPS and secret management for deployment.

Login throttling allows five failures per username per 15 minutes. Request limits are process-local: per peer in development and an aggregate per-instance budget in production. Replicas do not share them and restarts reset them. The API enforces strict event schemas, a 64-KiB body limit and a 10-second body-read deadline. SQLAlchemy parameterization, React escaping and no command execution reduce injection exposure.

Response approval requires an independent administrator and remains simulated (`executed=false`). Analyst attestations are authenticated statements, not independent proof. AI selection is constrained and cannot authorize actions; see AI_SECURITY.md.

Raw telemetry is not application-encrypted or automatically redacted. Version 0.4 supplies an isolated-per-organization deployment template and OIDC gateway configuration; these have not been validated against a live provider or Linux deployment. MFA policy, cross-organization isolation tests, durable rate controls, retention, independent anchoring, monitoring and security assessment remain launch requirements. Application database privileges permit updates/deletes, so independent checkpoints remain essential. See PRODUCTION.md. Report vulnerabilities privately to the deployment owner; do not attach credentials or real sensitive telemetry to public issues.


Processing holds the ledger lock while verifying and replaying a batch. This prevents partial acknowledgement but is a throughput/availability limitation. The production template uses one API worker; processing failures retry and remain visible, but error state is process-local. Independent approval is different-account separation, not proof of different human operators. Production administrator provisioning requires operator CLI access; application admins can provision viewers and analysts.
