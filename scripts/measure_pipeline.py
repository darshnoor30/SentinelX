"""Disposable SQLite benchmark; no production database or external traffic.
Run with the backend on PYTHONPATH. Measures ingestion and replay separately.
"""
import argparse
import json
import platform
import statistics
from uuid import uuid4
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
from sentinelx.store import Store, canonical
from sentinelx.processing import process_pending, status


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.work.mkdir(parents=True,exist_ok=True)
    results=[]
    for count in (100,500,1000):
        # Unique file retained as an intermediate for inspecting failures.
        path=args.work/('throughput-'+uuid4().hex+'.db')
        store=Store('sqlite:///'+str(path))
        latencies=[];base=datetime(2026,1,1,tzinfo=timezone.utc)
        started=perf_counter()
        for i in range(count):
            event={'event_id':str(i),'source':'benchmark','event_type':'authentication',
                   'action':'login_success','timestamp':(base+timedelta(seconds=i)).isoformat(),
                   'user':'benchmark-user','asset_id':'benchmark-host','source_ip':'192.0.2.80','metadata':{}}
            t=perf_counter();store.ingest(canonical(event),'benchmark');latencies.append(perf_counter()-t)
        ingestion=perf_counter()-started
        restarted=Store(str(store.engine.url))
        pending_before=status(restarted)['pending_events']
        t=perf_counter();batch=process_pending(restarted);replay=perf_counter()-t
        seq=restarted.verify()['checkpoint']['sequence'];t=perf_counter();process_pending(restarted);idle=perf_counter()-t
        results.append({'events':count,'ingest_seconds':ingestion,'ingest_events_per_second':count/ingestion,
            'ingest_p50_ms':statistics.median(latencies)*1000,'ingest_p95_ms':sorted(latencies)[int(.95*(count-1))]*1000,
            'full_verification_and_replay_seconds':replay,'idle_batch_seconds':idle,
            'recovered_pending_after_reopen':pending_before,'pending_after_processing':status(restarted)['pending_events'],
            'idle_audit_growth':restarted.verify()['checkpoint']['sequence']-seq,
            'unexpected_incidents':len(batch['changed_incident_ids'])})
        restarted.engine.dispose();store.engine.dispose()
    report={'python':platform.python_version(),'platform':platform.platform(),'samples':results,
            'limitations':'Single local run per size; sequential direct-store SQLite writes and benign authentication-only data. Excludes HTTP/proxy/collector transport, concurrent load and alert-heavy workloads. Not production capacity or detection accuracy.'}
    args.output.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))


if __name__=='__main__':main()
