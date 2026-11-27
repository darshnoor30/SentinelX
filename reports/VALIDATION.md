# Version 1.0 validation — 26 November 2026

Backend: **248 passed, one PostgreSQL-dependent skip**. See backend-tests-v1.xml. One upstream Starlette/httpx deprecation warning remains. 170 cases are transformations of 17 semantic detection scenarios; these are not 170 independent attacks. Research coverage includes idempotent raw uploads, restart/resume, rejection retention, tamper refusal, resource/path/archive guards, causal features, training-only transformations, disjoint partitions, dataset freezing, independent model approval, active inference, rollback and recovery with session invalidation. The final suite follows the experiment transaction/locking fix.

Optimized frontend compilation, TypeScript and prerender passed. All **15 browser flows** passed with no page errors using the built application. They include both old investigations and new dataset/model screens. Version-1 screenshots are native 2x browser captures, not generated mockups. Browser datasets are clearly synthetic fixtures. The tests use local authentication, not the public SSO gateway.

The real downloaded subset was independently checked in the database integration: **62,403 source units, 60,946 accepted, 1,457 retained rejections, five groups, two fitted models**. Original hashes, EDA and replay are in real-data-integration-v1.json. Replay found ten investigations after exact-raw duplicate exclusion. Training used 155 unique records and validation 60788; neither is an independent blind test. This integration ran before a subsequent transaction-scope hardening of experiment submission, which is covered by the final backend and browser suites. No supervised accuracy is claimed.

The local recovery rehearsal passed full dataset/ledger verification. Its evidence_count=0 refers only to the separate live-evidence table: this rehearsal database holds historical dataset records. The recovery unit test additionally confirms dataset preservation, session invalidation and non-overwrite behavior. The backup is local and unencrypted, not evidence of cloud disaster recovery.

Python and npm advisory scans returned zero known findings; see pip-audit-v1.json and npm-audit-v1.json. The CycloneDX inventory contains 133 Python environment/npm lockfile components and excludes OS/container layers. source-pattern-check-v1.json is a limited credential-pattern check, not a full source-security audit.

Run backend tests with `python -m pytest backend/tests -q`. For browser tests, install Playwright Chromium, build the frontend and run `npm test`. SX_PYTHON selects Python; SX_TEST_API_PORT/SX_TEST_UI_PORT override ports. Build using the corresponding API_URL; SX_DIST_DIR must match build and test. Reproduce real-data validation and recovery using UPGRADE_1_0.md. Older versioned reports remain historical.

**Public launch is not validated.** PostgreSQL, container images, live TLS/OIDC identity boundaries, off-host encrypted restore, production load and independent detection ground truth remain open gates in REVIEW_V1.md.

## Additional completion checks

`reports/http-rehearsal-v1.json` records a real localhost HTTP run with eight concurrent clients, 64 unique events, duplicate retry, capacity rejection and rate-limit rejection. All 64 acknowledgements survived server termination/restart; the persisted queue drained in 7.05 seconds. Request p95 was 374.8 ms in this one short run. These measurements exclude TLS, proxies, PostgreSQL, sustained load and realistic attack-heavy histories. Reproduce with `python scripts/rehearse_http.py --work NEW_WORK_DIRECTORY --output NEW_REPORT_PATH`.

Organization binding now also refuses unbound historical datasets and other research artifacts. Four regression cases cover dataset, context, model and experiment contamination. Build contexts exclude local build directories, private environment files and key files. Docker startup was attempted but the daemon remained unavailable; WSL status returned access denied. See `reports/production-readiness-v1.json` for explicit remaining launch gates.


## Identity and benchmark verification

The latest full backend run passed **248 cases with one PostgreSQL skip**. All 15 browser flows passed again against the updated API. New tests exercise subject mismatch/absence, issuer and organization isolation, immutable unique identity provisioning, disabled-account rejection, ingestion while password verification is paused, and concurrent disable winning over login. These are local policy tests, not a real OIDC provider validation.

Benchmark tests use synthetic labels solely to test coverage/overlap refusal, immutable batch submission, author/reviewer separation, API roles, two-class arithmetic and single-class metric suppression. They do not report real-world detection accuracy. `reports/deployment-static-v1.json` confirms updated Compose schema/interpolation using fixture values, without starting containers. Frontend source did not change during this pass; its previously verified production build was reused for the fresh browser suite.
