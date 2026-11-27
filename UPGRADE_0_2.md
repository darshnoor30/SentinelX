# SentinelX 0.2 upgrade

This release replaces the single-rule prototype with a broader evidence-driven investigation workbench. It is a substantial functional upgrade, not a production certification or a numerical quality rating.

## What changed

- Nine rules: repeated failures, password-spray patterns, distributed guessing, suspicious PowerShell invocation, service discovery, privilege grants, long-label/high-volume DNS, large public-destination transfers and session-linked credential-to-execution sequences.
- Strict normalized authentication/process/network/DNS/identity telemetry, plus Windows Security 4624/4625 JSON and AWS CloudTrail ConsoleLogin adapters. Original source bytes remain intact.
- Interactive SVG evidence graph, clickable provenance, event-derived behavioral profile and context-appropriate response guidance.
- Separately stored analyst attestations for approved testing, user confirmation and MFA review. Account, asset and complete time window must match before an attestation changes a hypothesis.
- Named accounts, scrypt password hashing, one-hour hashed-token sessions, logout, disabling accounts, login throttling and an option to disable shared bootstrap tokens entirely.
- Source-attributed intelligence imports with first/last observation, confidence and expiration. Expired matches are visible but marked unusable.
- Incident lifecycle transitions and independent administrator approval for response previews. All response activity remains simulated.
- Immutable rule candidates, automatic regression, independently approved activation and audited enable/disable settings through the API.
- Versioned additive database migrations, derived-record integrity verification and authenticated checkpoint export.
- Optional HTTPS provider-assisted evidence selection that rejects unknown citations and free-form commands. Factual output is rendered from stored evidence, with deterministic fallback.
- Seventeen semantic validation scenarios and 170 transformed replays, with exact expected rule sets. Replays are not independent real-world attack samples.
- Strict frontend type checking, readable results tables, source/container scanning CI and commit-pinned CI actions.

## Start the updated application

Stop the old API and frontend processes first so they release ports 18080 and 3000. In PowerShell, from this folder, run:

```powershell
.\Run-SentinelX.ps1
```

The launcher uses the existing environment in this workspace, or a project `.venv`. On first use it asks you to create a named administrator. Open http://localhost:3000, expand the individual analyst sign-in section, sign in and select Connect / refresh. You do not need a shared access token in this mode. Keep the launcher window open; Enter stops its two processes.

Existing evidence remains in `backend/sentinelx.db`. The additive revision-2 migration creates account/session/context tables and preserves revision-1 evidence. Back up the database before changing a valuable deployment. Stop all writers before copying a SQLite file.

Select Detection lab and Run multisource exercise to see the new scenario coverage. Open the credential-to-execution incident, select a graph node and inspect its source record. Add a matching reviewed testing attestation in Investigation context to see the competing explanation update.

## Important boundaries

Risk is still an experimental triage index. Synthetic fixture success is not production accuracy. Collector data and analyst attestations do not establish attacker identity. The optional provider is not a general-purpose autonomous AI analyst. Windows input means structured JSON exports, not native EVTX parsing. Intelligence is imported, not automatically fetched from commercial providers.

Docker/PostgreSQL integration and container scans must pass on a configured CI runner; no local Docker engine was available. OIDC/MFA, distributed workers/rate limiting, remote immutable checkpoint storage, realistic held-out attack datasets and production load/penetration testing remain release requirements. See SCOPE.md for the current inventory.
