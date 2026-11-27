# SentinelX 0.3 — reliability and evidence

## Fixed

- Event acceptance no longer depends on a synchronous full-history investigation. Evidence persists first and a background batch processor acknowledges it only after a successful transactional replay.
- A failed batch leaves its cursor unchanged; reopening/restarting resumes pending evidence. Duplicate submissions no longer strand unprocessed events.
- Unchanged investigations do not create repeated audit commitments. Idle batches create no audit records.
- The queue sorts by event time or triage score, filters lab/ingested evidence and paginates beyond 100 records.
- The overview and detection library show the actual active rule configuration and disabled rules.
- Processing progress and errors are visible. A forced replay remains available through POST /api/v1/investigate.

No database revision change is required: the audited processor checkpoint uses the existing artifacts table. Back up valuable data before changing deployments. Stop older API processes before using the launcher; an already-running process will not load new Python source automatically.

## Reproduce

Use Run-SentinelX.ps1 for the interactive application. Production ingestion returns `analysis: queued`; refresh after a batch completes. The demonstration lab still runs synchronously in its own namespaces.

From the project folder, with its environment active:

```powershell
$env:PYTHONPATH = "$PWD/backend"
python -m pytest backend/tests -q
npm --prefix frontend run build
npx --prefix frontend playwright install chromium
npm --prefix frontend test
python scripts/measure_pipeline.py --work .test-work --output reports/performance-v3.json
python scripts/capture_safe_process_lab.py --work .test-work --output reports/process-lab-v3.json
```

The last command runs two harmless local PowerShell Get-Date commands, records the parent process observations and uses a disposable database. It sends no attack traffic and makes no security-policy changes.

## Evidence and limitations

See TESTING.md, reports/performance-v3.json and CASE_STUDY.md. Batch replay still scans history and holds the ledger lock; this release improves retry correctness and duplicate work, not production-scale throughput. Synthetic variants remain 17 semantic cases, not 170 independent attacks. Docker/PostgreSQL validation and held-out attack evaluation remain open. The local Docker engine was unavailable even after a startup attempt. No production readiness claim is made.
