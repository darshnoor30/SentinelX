"""Observe two harmless local PowerShell subprocesses and preserve their telemetry.

No network, privilege changes, external targets or actual exploitation. This
wrapper is a process collector experiment, not Windows Security/Sysmon telemetry.
Encoded Get-Date is deliberately benign: its alert demonstrates a false positive
if the behavioral detector were incorrectly treated as an intent classifier.
"""
import argparse
import base64
import hashlib
import json
import shutil
import subprocess
from datetime import datetime,timezone
from pathlib import Path
from time import perf_counter
from uuid import uuid4
from sentinelx.store import Store,canonical
from sentinelx.processing import process_pending
from sqlalchemy import select
from sqlalchemy.orm import Session
from sentinelx.models import Evidence, Audit


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    args.work.mkdir(exist_ok=True,parents=True)
    executable=shutil.which('powershell.exe') or shutil.which('pwsh')
    if not executable:raise SystemExit('PowerShell is required for this Windows lab')
    store=Store('sqlite:///'+str(args.work/('process-lab-'+uuid4().hex+'.db')))
    results=[]
    for label,flags in [('plain_get_date',['-Command','Get-Date -Format o']),
                        ('encoded_get_date',['-EncodedCommand',base64.b64encode('Get-Date -Format o'.encode('utf-16le')).decode()])]:
        command=[executable,'-NoProfile','-NonInteractive',*flags]
        started=datetime.now(timezone.utc).isoformat();timer=perf_counter()
        proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        try:stdout,stderr=proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill();proc.communicate();raise
        event={'event_id':uuid4().hex,'source':'local-subprocess-wrapper','timestamp':started,
               'event_type':'process','action':'process_start','user':'controlled-lab-operator','asset_id':'controlled-local-host',
               'source_ip':'127.0.0.1','process_name':Path(executable).name,'command_line':subprocess.list2cmdline(command),
               'metadata':{'pid':proc.pid,'exit_code':proc.returncode,'stdout_sha256':hashlib.sha256(stdout).hexdigest(),
                           'stderr_sha256':hashlib.sha256(stderr).hexdigest(),'collection_method':'parent process observation','purpose':'benign Get-Date'}}
        ingested=store.ingest(canonical(event),'local-lab-collector')
        outcome=process_pending(store)
        results.append({'case':label,'ground_truth_intent':'benign','expected_behavioral_alert':label=='encoded_get_date',
                        'observed_alert':bool(outcome['changed_incident_ids']),'exit_code':proc.returncode,
                        'elapsed_seconds':perf_counter()-timer,'evidence_id':ingested['id'],'telemetry':event})
    report={'cases':results,'all_expectations_passed':all(x['exit_code']==0 and x['observed_alert']==x['expected_behavioral_alert'] for x in results),
            'integrity':store.verify(),'limitations':'Actual harmless local subprocesses; no VM isolation or real attack/containment. Operator and asset are lab aliases. Collector metadata is unauthenticated. One encoded benign execution triggers the heuristic: a useful false-positive example, not maliciousness accuracy.'}
    with Session(store.engine) as session:
        report['evidence_export']=[{'id':e.id,'envelope':e.envelope,'sha256':e.digest,'raw_base64':e.raw_b64,
                                  'audit_sequence':e.audit_sequence} for e in session.scalars(select(Evidence))]
        report['audit_export']=[{'sequence':a.sequence,'payload':a.payload,'previous':a.previous,'digest':a.digest}
                                for a in session.scalars(select(Audit).order_by(Audit.sequence))]
    args.output.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))


if __name__=='__main__':main()
