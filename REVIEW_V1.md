# Final engineering review: 1.0

This release is a locally validated investigation and dataset research workbench. It is not certified production-ready and cannot guarantee a hiring outcome. Its strongest evidence is inspectable raw provenance, preserved rejections, defensible uncertainty, tested account/approval boundaries, causal statistical features and reproducible real-data replay.

| Area | Implemented evidence | Remaining limit |
|---|---|---|
| Existing investigation UI | Nine rules, linked evidence graph, competing hypotheses, context, rule regression and simulated response retained | Behavioral evidence does not establish attacker intent |
| Ingestion | Transactional file/record provenance, hashes, resumable batches, quotas, role checks, explicit failures | Supported XML/VPC formats only; bounded single-instance capacity |
| Forensic integrity | Original bytes, chained record roots, audited artifacts, independent HMAC checkpoints, restore rehearsal | Root/DB access plus signing key can rewrite history; external capture truth is not established |
| Dataset inspection | Real schema/missingness/time/cardinality inspection; accepted and rejected accounting; filtered EDA exports | Small selected attack-oriented subset, no representative benign baseline |
| Models | Two fitted JSON baselines, train-only transforms, causal windows, overlap checks, experiments and evidence-linked scores | No defensible supervised accuracy or blind generalization claim |
| Model operations | Independent admin approval, active inference, decision comparison, drift summaries, explicit rollback | Local registry, no distributed scheduler or automatic retraining |
| Purple-team lifecycle | Synthetic fixtures plus real historical replay; source-to-rule-to-investigation-to-dry-run recommendation | No live Caldera/Atomic attack deployment or real containment validation |
| Supply chain | Locked dependencies, fresh advisory reports and SBOM | Base-image/OS scanning and signed release pipeline need a working container runner |
| Production service | Per-organization deployment templates, role isolation, TLS/SSO gateway configuration, capacity guards | Hosting/domain/SSO not selected; public launch, live identity integration and PostgreSQL recovery/load checks pending |

## Launch gates still open

**High priority:** run container/PostgreSQL migrations, concurrent writes and restore on the chosen platform; test the implemented subject/account binding against real OIDC organization boundaries; validate HTTPS gateway configuration, secure key/backup storage, off-host encrypted recovery, alerting and operational ownership; measure concurrent/soak load under representative history. A Docker configuration alone does not establish these results.

**Detection/model validity:** obtain independent benign telemetry and reviewed event ground truth; freeze an unseen test set before further tuning. Scenario-level replay coverage and large synthetic parameterized test counts must never be presented as production recall. Anomaly rates do not measure false-positive rates.

**Operational scope:** one worker/process is required by current in-memory rate budgets and bounded local research execution. Historical parsing/replay/verification can contend on the database and scan bounded history. This is unsuitable for unrestricted public multi-organization traffic without measured capacity and deployment isolation.

No external provider was chosen or published. No unknown organization telemetry was sent to an AI provider. No autonomous destructive response was added.

## Additional local closure

Fixed production adoption of an unbound database containing research artifacts; added four refusal regressions. Extended Docker build exclusions to avoid copying development build caches or private environment/key files. Completed a bounded eight-client HTTP ingestion, duplicate, capacity, rate-limit and restart rehearsal without acknowledged-event loss. This closes the missing local HTTP reliability evidence, but not representative production load acceptance. Current external blockers are recorded in reports/production-readiness-v1.json.


## Weakness-removal follow-up

**Fixed in code:** password derivation no longer holds the serialized evidence write transaction; login rechecks account disable/password changes before issuing a session. Production requests now require a local session whose account matches an explicitly bound issuer/subject/organization; no automatic email linking. Binding uniqueness and refusal controls have dedicated tests. These changes do not establish public gateway correctness until deployed and tested.

**Added missing evaluation controls:** frozen model/holdout plans, overlap rejection, immutable provenance-bearing label batches, full-record coverage, independent label review and explicitly scoped classification reports. Small training sets and unavailable labels are recorded in new model artifacts. This removes the absence of a disciplined evaluation mechanism; it does not create missing independent data or improve detection effectiveness by itself.

**Still unresolved:** actual representative labelled telemetry and larger defensible training data; live PostgreSQL/container/TLS/SSO acceptance; long-duration representative load; full-history replay and verification scalability; external security review. No truthful completion or production-readiness claim can be based on tests alone.
