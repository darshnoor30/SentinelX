# Upgrade to 1.0

1. Stop existing writers and preserve a verified backup of the existing database plus an independently stored signed checkpoint. Do not overwrite evidence with demo data.
2. Install the locked Python and npm dependencies using the README commands. Start the existing launcher. Schema revision 3 adds dataset file/record tables; prior evidence remains in its original tables. Reopening revision 1/2 databases applies additive migrations. Do not run older binaries against the upgraded database.
3. Sign in with individual accounts. The person who submits training cannot approve their own model. Development bearer tokens do not provide individual identity and must not be used publicly.
4. Create separate scenario groups in Datasets & EDA. Upload raw logs, wait for completion, inspect rejected records, and export a manifest. Archives, arbitrary local server paths, uploads over 10 MiB and changed bytes under an existing file name are refused. A same-name/same-byte retry is idempotent.
5. Train statistical baselines on disjoint groups; datasets become frozen when referenced by an experiment. Score validation data, compare model decisions, document review, then have an independent administrator activate only if appropriate. Rollback does not delete the newer model.

Instance research limits: 32 datasets, 32 original files, 64 MiB original bytes, 100,000 units per file, 50 experiment jobs, one research computation at a time, two buffered uploads, 1,000 records per parsing transaction. This is a bounded local workbench, not an internet-scale SIEM. Parsing checkpoints survive restart; failed raw integrity checks stop processing.

Recovery rehearsal (use new paths; keep the key outside source control):

```powershell
python scripts/rehearse_recovery.py --database PATH_TO_EXISTING_SQLITE --destination NEW_BACKUP_DIRECTORY --key-file PRIVATE_KEY_FILE
```

The script makes an online SQLite snapshot, authenticates its whole-file hash and evidence checkpoint, restores to a new file, checks integrity and invalidates restored login sessions. It creates local unencrypted files. Apply restrictive host ACLs. It neither overwrites the working database nor proves PostgreSQL/cloud disaster recovery.

Research validation can be reproduced using `scripts/validate_real_dataset.py --dataset PATH_TO_DOWNLOADED_SUBSET --database NEW_SQLITE_PATH --report NEW_REPORT_PATH`. Its dataset directory must contain the hash manifest and original files. Source archives exclude original logs, databases, credentials and private keys.
