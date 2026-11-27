# Data and migrations

SQLAlchemy stores evidence, audit chain/head, incident/run/rule projections and legacy feedback. Revision 2 adds artifacts for contextual/governance/workflow records, named accounts and hashed login sessions. Startup and the `migrate` CLI apply additive migrations. Unknown future revisions fail before mutation. SQLite uses an immediate transaction; PostgreSQL migration uses an advisory lock.

Tests cover revision-1 upgrade preserving evidence and rejection of unknown revisions. There is no destructive downgrade. Stop writers and back up valuable databases before upgrade. PostgreSQL concurrency validation is conditional on a configured test URL.

Event export supports an audit-sequence cursor. Detection currently reads namespace events rather than maintaining a durable incremental index. Raw input, normalized data and provenance remain distinct. Simulation namespaces distinguish lab data from production ingestion.

Audit verification compares latest commitments for incident, run, rule and artifact projections; account/session rows and legacy feedback projection contents are not covered. See SECURITY.md for forgery and checkpoint limitations.

## Revision 3

DatasetFile stores original raw bytes plus dataset ID, original filename, SHA-256 and the audited parsing manifest. DatasetRecord stores ordinal, accepted timestamp/action indexes, normalized event or rejection reason, raw byte-offset provenance and canonical digest. Unique file-name/ordinal constraints prevent ambiguous retries. The ordered record digest root is committed with each parsing batch. Dataset, experiment, JSON model and active-model records use the existing audited Artifact table. Raw files and experiment-referenced datasets are immutable through the API.
