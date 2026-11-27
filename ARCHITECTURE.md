# Architecture — 0.3

```mermaid
flowchart LR
  Sources[Normalized JSON and source adapters] --> API[FastAPI validation and role gates]
  API --> Store[SQLAlchemy evidence and chained audit]
  Store --> Detect[Nine rules and active settings]
  Detect --> Investigation[Graph, hypotheses and experimental risk]
  Context[Analyst attestations and imported intelligence] --> Investigation
  Investigation --> UI[Next.js analyst console]
  Investigation --> Response[Lifecycle and simulated approval]
  Fixtures[Synthetic scenarios] --> Regression[Candidate regression and approval]
  Regression --> Store
```

Accepted production ingestion persists evidence without synchronously running detection. Evidence audit sequences plus the audited processor artifact form a durable queue/checkpoint. A lifespan worker polls every two seconds. Batch verification, incident writes and cursor acknowledgement share one ledger transaction; failures roll back the whole batch. Reopening the database leaves unacknowledged events available for retry. Explicit investigation forces a replay. Unchanged incidents do not receive duplicate audit entries. Active-rule changes trigger a configuration replay even without new evidence.

Replay still reads the full history and holds the ledger write lock, so large batches can delay ingestion. This preserves late-event behavior but is not a scalable streaming solution. Verification likewise reads the full ledger; idle polls avoid it. Lab namespaces retain fixed defaults. Historical incidents are retained after rule changes rather than silently deleted; automatic supersession/retraction remains future work.

Ledger writes serialize through a locked head row on PostgreSQL and BEGIN IMMEDIATE on SQLite, with a local thread lock. Versioned migrations run transactionally and preserve existing evidence. Lab completion is not all-or-nothing: interruption can leave labeled partial evidence without a completed run. Resumable job orchestration is not implemented.

Named sessions and optional bootstrap roles gate APIs. The database/runtime administrator remains inside the integrity trust boundary unless anchors and their authentication key are independently retained. Optional provider calls send bounded summaries for evidence selection only. No response adapter executes changes to external systems.


## Version 1.0 data path

Raw authenticated upload -> immutable original file plus audited manifest -> resumable 1,000-unit normalization transactions -> indexed accepted/rejected records with exact byte references -> filtered EDA / historical replay / causal model features -> reviewed model registry -> evidence-linked scoring. The background lifespan worker processes up to four batches and one experiment per cycle. Research compute endpoints share one bounded slot. Model fitting uses only training rows and runs outside the event loop. SQLite and the ledger serialize mutations; production horizontal scale is not claimed.

Schema revision 3 adds DatasetFile and DatasetRecord with uniqueness constraints. Dataset files, record roots and model/experiment artifacts participate in integrity verification. Canonical hashing uses the application's deterministic Python JSON encoding (sx-json-v1), not a claim of RFC 8785 cross-language canonicalization. External signing keys/checkpoints must be held independently. Model JSON hashes authenticate stored parameters but do not demonstrate predictive validity.
