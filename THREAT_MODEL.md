# Threat model — 0.2

| Threat | Implemented boundary | Remaining requirement |
|---|---|---|
| Malicious telemetry/prompt injection | Strict schema, body bound, constrained citations, no commands | Fuzzing, quarantine and data policy |
| Stolen analyst credentials | Named identities, role gates, hashed expiring/revocable sessions | OIDC/MFA, tenant isolation |
| API abuse | Local login/request limits | Shared enforcement and bounded processing |
| Database compromise | Hash chain, projection checks, authenticated anchor export | Independent immutable custody and least privilege |
| False source evidence | Raw/envelope hashes and provenance | Collector signatures and trusted clocks |
| Rule manipulation | Immutable candidates, regression, independent activation | Signed bundles and operational review |
| Dependency compromise | Locks, advisory scan, SBOM, pinned CI actions | Image digests, signed artifacts and completed image scans |
| Harmful response | Preview-only action, independent approval | Validated least-privilege execution adapters |
| Sensitive data exposure | Escaped display, bounded provider summaries | TLS, encryption, retention and field-level control |

Assets include raw telemetry, credentials/sessions, investigations, rules and checkpoints. Threat actors include malicious collectors, stolen analyst accounts, dependencies and administrators. An administrator who can replace both evidence and its unanchored chain can forge consistent history. Authenticated analyst statements may still be false. There has been no independent penetration test or production security assessment.
