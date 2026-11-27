# API v1 — 0.3

Routes below are relative to `/api/v1`. Send `Authorization: Bearer <session>` except for login. `/health` is public; `/docs` documents exact request schemas. Viewer access is inherited by analyst/admin. Use named login with bootstrap tokens disabled for local interactive use.

| Route | Minimum role | Behavior |
|---|---|---|
| POST /auth/login | Public | Username/password to one-hour session |
| POST /auth/logout | Viewer | Revoke named session |
| POST /accounts | Admin | Create account; role in account_role query parameter |
| POST /accounts/{username}/disable | Admin | Disable account |
| GET /overview | Viewer | Counts and bounded incident/run summary |
| POST /events | Analyst | Persist evidence; return analysis=queued (including duplicates); background batch analysis |
| GET /events | Viewer | Cursor export |
| POST /events/adapters/{adapter} | Analyst | Supported structured source normalization |
| POST /investigate | Analyst | Force verified batch replay; returns changed_incident_ids, processed_events and checkpoint |
| GET /evidence/{id} | Viewer | Raw bytes, normalized fields, hashes, provenance |
| GET /integrity | Viewer | Evidence, chain and supported projection checks |
| GET /audit | Viewer | Cursor history |
| GET /checkpoint | Admin | Current anchor; optional HMAC authentication |
| POST /lab/runs | Analyst | Original authentication fixtures |
| POST /lab/extended | Analyst | Multisource synthetic lifecycle |
| GET /rules | Viewer | Nine-rule catalog |
| GET /rules/candidates | Viewer | Candidate history |
| POST /rules/candidates | Admin | Immutable version and regression |
| POST /rules/{version}/activate | Admin | Passing candidate, independent approver |
| POST /rules/settings | Admin | Audited exclusions |
| GET /context | Viewer | Analyst attestations |
| POST /context | Analyst | Record scoped attestation |
| GET /intelligence | Viewer | Imported indicators |
| POST /intelligence | Analyst | Import attributed indicator |
| POST /incidents/{id}/ask | Viewer | Constrained provider selection or fallback |
| POST /incidents/{id}/feedback | Analyst | Record disposition/reason |
| GET /incidents/{id}/workflow | Viewer | Lifecycle/history |
| POST /incidents/{id}/workflow | Analyst | Guarded transition |
| POST /incidents/{id}/response-preview | Analyst | Record simulated recommendation |
| POST /responses/{id}/approve | Admin | Independent approval; never executes |

Accepted event types are authentication, process, network, DNS and identity. Strict models enforce action/type coherence and field constraints. Metadata is untrusted. Identity uses namespace + source + event_id; exact retries must resend identical bytes. A conflict does not overwrite original evidence. See the interactive OpenAPI schema for full fields and constraints.


## Queue and processing

`GET /overview` supports `offset >= 0`, `limit=1..100` (default 25), `sort=newest|risk`, and `scope=all|production|lab`. It returns `page` with total/has_more, live active-rule settings, and processing status. Newest sorts on supporting event time, not ingestion time; a delayed historical event may appear on a later page. Equal priorities/times use ID as a stable tie breaker. Offset pages can shift during concurrent ingestion; they are not a frozen export.

`GET /processing` requires viewer access and returns pending_events, through_sequence, configuration_pending, last_completed_at and process-local last_error. Production events are durable before analysis starts; a 201 response does not mean detection has completed. Duplicate submissions retain the same pending work. The API worker checks every two seconds; restarting reopens the persisted queue. `POST /investigate` forces an immediate replay. `SX_PROCESSOR_ENABLED=false` disables only the automatic worker for controlled maintenance/tests.


## Version 1.0 research API

All routes require authentication. Viewer can read; analyst/admin can create datasets, upload, export raw files, replay and submit experiments. Model activation/rollback requires admin plus a different identity from the trainer.

| Route | Purpose |
|---|---|
| POST /api/v1/datasets | JSON name/scenario, returns dataset ID |
| GET /api/v1/datasets | File progress and accepted/rejected counts |
| POST /api/v1/datasets/{id}/files?name=FILE | Raw binary body, up to 10 MiB; 202 with file ID |
| GET /api/v1/datasets/{id}/records | offset/limit (max 200), rejected and action filters |
| GET /api/v1/datasets/{id}/profile | UTC start/end and action-filtered descriptive EDA |
| GET /api/v1/datasets/{id}/manifest | Original hashes, provenance and record roots |
| GET /api/v1/datasets/{id}/files/{file}/raw | Original bytes and X-Content-SHA256 |
| POST /api/v1/datasets/{id}/replay | Historical rule replay; separate incident namespace |
| POST /api/v1/experiments | JSON training/validation dataset ID lists; queued work |
| GET /api/v1/experiments | Status, parameters, errors and resulting model IDs |
| GET /api/v1/models | JSON model registry and active selection |
| POST /api/v1/models/{id}/activate | JSON reason; independently reviewed activation |
| POST /api/v1/models/rollback | JSON reason; select previous model |
| GET /api/v1/models/{id}/predictions | dataset_id, offset, limit; evidence-linked candidate scores |
| GET /api/v1/predictions | Same parameters, uses reviewed active model |
| GET /api/v1/models/{id}/regression | baseline_id/dataset_id; changes in anomaly flags |

Busy bounded computation returns 503; invalid/frozen/overlapping research state returns 409. Bad pages return 422. Large requests return 413; slow bodies 408. Uploads authenticate before buffering. Existing evidence inspection also resolves dataset records, including rejected raw fragments.


## Frozen benchmark endpoints

- `POST /api/v1/benchmarks`: analyst supplies `model_id` and an unused `dataset_id`; returns the frozen plan and unique record IDs.
- `GET /api/v1/benchmarks`: authenticated plan/status listing.
- `POST /api/v1/benchmarks/{id}/labels`: analyst submits `labels`, an array of `{evidence_id,label,reference}`. Use small batches within the 64 KiB body cap (at most 500 entries). The same author must submit all batches; existing labels cannot be altered. Incomplete coverage remains `awaiting_labels`.
- `POST /api/v1/benchmarks/{id}/approve`: a different administrator from the trainer and label author submits a substantive `reason`. Full coverage is required.
- `GET /api/v1/benchmarks/{id}/evaluation`: authenticated, frozen-model comparison after independent approval. No labels are generated or inferred by this API.

Production login and authenticated requests additionally require exactly one gateway-provided `X-Forwarded-User` header matching the account's operator-provisioned issuer/subject/organization binding. See PRODUCTION.md for the essential trusted-network boundary. Local development does not trust or require identity headers.
