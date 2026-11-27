# Implementation scope — 0.3

## Implemented

- Strict normalized events across five types; Windows Security 4624/4625 JSON and CloudTrail ConsoleLogin adapters preserve original bytes.
- Nine deterministic rules, source-linked findings, an interactive evidence graph, experimental risk factors and observed/inferred/unknown distinctions.
- Three competing hypotheses with separately authenticated, scope-checked analyst attestations.
- Immutable candidates, automatic regression, independent approval before activation, and audited rule exclusions. Activation and exclusions are API operations; threshold tuning applies to SX-AUTH-001.
- Named accounts, scrypt password hashes, expiring hashed sessions, logout/account disabling, role enforcement, local login and request throttling.
- Imported intelligence with source, confidence and expiry. IP/domain values match event fields; URL/hash indicators can be stored but are not matched against absent telemetry fields.
- Guarded incident lifecycle and independently approved simulated response previews.
- Raw and normalized hashes, chained audit records, derived-record commitments and optional HMAC-authenticated checkpoints.
- Additive revision-2 migrations, constrained optional HTTPS AI evidence selection and deterministic fallback.
- Seventeen semantic lab scenarios, 170 transformed regression cases, backend and browser checks, SBOM inventory and advisory scans.

## Remaining work

This is a reference workbench, not the full original production specification. It has no native EVTX/PCAP parser, general Zeek pipeline, learned anomaly model, commercial intelligence sync, queue-backed streaming workers, durable incremental detector state or measured production-scale performance. Durable batch processing now acknowledges persisted evidence atomically and retries on restart, but detection still replays namespace history; plan bounded storage and incremental processing before scaling.

OIDC/MFA, multitenancy, distributed throttling, hardened deployment, retention policy, remote immutable checkpoint custody, full ATT&CK synchronization, independent penetration testing and held-out real attack evaluation remain outstanding. Risk scores are not calibrated probabilities. Lab defaults do not inherit production rule exclusions. Accounts, sessions and legacy feedback are outside derived-projection integrity verification.

PostgreSQL integration is provided as a conditional test but was skipped locally. Docker builds and container scans are configured in CI but were not executed locally because the engine was unavailable. Provider behavior is mock-tested; no real AI provider was validated. The local production frontend build does not produce the standalone container artifact; Docker enables that packaging explicitly.


Version 0.3 adds queue pagination/scope/order, active configuration display, durable retry, measured local write/replay costs and a harmless process-collector experiment. The process experiment executes Get-Date locally in two forms; it is not an isolated VM attack or an independent telemetry agent. The 17/170 synthetic corpus remains separate. Different-account approval does not prove different humans: administrators can provision accounts. Stronger organizational separation requires an external identity/provisioning authority.
