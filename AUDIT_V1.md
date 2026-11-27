# SentinelX v1 upgrade: inspected baseline, 25 November 2026

The 118-file 0.4 archive was extracted into a separate workspace baseline. SHA-256: `0063812e20358345a7dd2608870c1875e053d1c81959b071df32fffa44afc2e5`. Existing working changes were retained rather than overwritten.

Baseline execution: archived backend **220 passed, 1 PostgreSQL skip**; working backend **228 passed, 1 PostgreSQL skip**. Both emitted an upstream Starlette/httpx deprecation warning. The working Next.js production build, TypeScript check and prerender passed. This establishes a baseline; it is not v1 acceptance.

| Component | Current implementation | Issues | Required changes | Priority |
|---|---|---|---|---|
| Frontend | Next.js 16.4.6 App Router, React 19, TypeScript, existing dark investigation UI | Inconsistent release labels; no dataset/EDA/model workspace | Preserve styling/navigation; add functioning research panels and provenance-linked results | P1 |
| API | FastAPI, role-checked routes, named accounts, optional bootstrap tokens | No dataset uploads or experiment jobs; process-local throttles | Bounded authenticated ingestion, status APIs, research jobs, safe model artifacts | P0 |
| Storage | SQLAlchemy, SQLite locally/PostgreSQL deployment target; additive schema revision 2 | Raw events stored individually; no dataset storage | Add raw-file and record tables, resumable batches and audited commitments | P0 |
| Detection | Nine transparent heuristics and authentication regression | Synthetic benchmark dominates; not all event sources supported | Retain rules, external replay, explicit unsupported-event accounting | P0 |
| Evidence | Raw bytes, SHA-256 envelopes, audit chain, signed checkpoint export | Local privileged rewrite remains possible; operational anchoring unverified | Extend integrity to datasets/model artifacts and export manifests | P0 |
| Investigation | Competing hypotheses, timeline/graph, scoped analyst attestations | 0.4 DNS/flow/grant stage claims overstate evidence | Preserve observed behavior and unknown intent; regression tests | P0 |
| ML/EDA | No trained statistical/ML subsystem in 0.4 | No valid supervised labels; five scenario groups are not enough for broad claims | Explainable unsupervised baselines, training-only transforms, group separation, no classification metrics | P0 |
| Response/lab | Dry-run response approval; synthetic exercises; optional process collector | No autonomous containment or Caldera integration | Keep simulation explicit; do not add uncontrolled offensive execution | P1 |
| External AI/TI | Deterministic assistant fallback; optional HTTPS selector; analyst-imported intelligence | No configured external AI/TI service; mock HTTP provider tests only | Keep fallback and disclosure; no dataset transmission | P1 |
| Deployment | Dedicated organization stacks, HTTPS/OIDC proxy template, PostgreSQL, quotas | Docker engine unavailable; no domain/SSO chosen; two sign-ins not subject-bound | Local verification first; live identity/isolation/recovery acceptance stays pending | P0 launch blocker |
| Supply chain | Exact dependency locks, CycloneDX inventory, pinned CI actions, scan jobs | OS/image provenance and image scans not executed locally | Refresh inventory/scans after changes; label unexecuted gates | P1 |

## Dataset inspection

All retained raw-file hashes were checked. Nine telemetry files contain 62,400 XML-event/VPC-flow records (9,380,468 bytes). Windows records use XML fragments, ISO UTC timestamps with fractional seconds and named EventData fields. Network logs use 14 space-delimited VPC v2 fields with epoch-second intervals. Three non-event fragments are additionally retained/accounted for by the parser; previous preprocessing therefore reports 62,403 source units. No exact duplicate event payloads were found within these files.

`reports/dataset-profile-v1.json` contains per-file event IDs, observed field presence, missing markers, timestamp examples, record counts and leakage risks. Original scenario metadata and license remain with the dataset. Some source metadata is inconsistent: the DnsAdmins metadata calls its file Security but lists a System source; actual record provider/channel governs parsing.

There are no reliable event-level benign/malicious labels, no independently labelled benign corpus, and no defensible supervised accuracy/F1/ROC/PR claims. Host/user names, infrastructure addresses, attack-tool strings and random event splits can leak scenario identity. The five scenario groups and some examples have already been inspected: none may be advertised as a blind final benchmark. Previously run external results are development evidence, not independent generalization evidence.

## Ordered implementation

1. Preserve baseline and raw dataset; finish dataset profiling (baseline/profile verified).
2. Add bounded raw uploads, resumable parsing, rejection accounting, original-byte provenance and dataset integrity (next).
3. Add real EDA/filter/export and dataset replay through existing investigations.
4. Add causal feature extraction and JSON-only statistical model artifacts; train/validation scenario separation, experiment comparison, drift and manual approval/rollback.
5. Execute API, leakage, integrity, regression, browser and actual-data integration tests; fix failures before packaging.
6. Refresh security inventory and documentation, publish a source archive without raw datasets/secrets, and report remaining launch/data blockers.

Local startup: install backend requirements and frontend npm lock, migrate/create a named administrator, then use Run-SentinelX.ps1. The previous authoring virtual environment referenced a removed Codex runtime; its local configuration was repaired before testing. Docker/real PostgreSQL tests and chosen-provider SSO remain independent acceptance requirements.

## Closure

Implementation and final evidence are recorded in REVIEW_V1.md, TESTING.md and reports/release-v1.json. The original audit remains the before-change record. The v1 work adds real-data ingestion/EDA, statistical research and reviewed model lifecycle, while explicitly leaving live infrastructure and independent ground truth gates open.
