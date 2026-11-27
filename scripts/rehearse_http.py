"""Bounded localhost HTTP/concurrency/restart rehearsal in a new disposable database.
No production URL, credentials or telemetry are accepted by this script.
"""
import argparse,json,os,secrets,socket,subprocess,sys,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timedelta,timezone
from uuid import uuid4
import httpx
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'backend'))
from sentinelx.store import Store


def run(directory,output):
    directory.mkdir(parents=True,exist_ok=True)
    database=directory/('http-rehearsal-'+uuid4().hex+'.db')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    token=secrets.token_urlsafe(40)
    env={k:v for k,v in os.environ.items() if not k.startswith('SX_') and k not in {'DATABASE_URL','DATABASE_URL_FILE'}}
    env.update(DATABASE_URL='sqlite:///'+database.resolve().as_posix(),SX_ADMIN_TOKEN=token,
               SX_ANALYST_TOKEN=secrets.token_urlsafe(40),SX_VIEWER_TOKEN=secrets.token_urlsafe(40),
               SX_PROCESSOR_ENABLED='false',SX_MAX_EVENTS='64',SX_MAX_PENDING='64')
    client=httpx.Client(base_url=f'http://127.0.0.1:{port}',headers={'Authorization':'Bearer '+token},timeout=45,trust_env=False)
    child=None
    def start():
        process=subprocess.Popen([sys.executable,'-m','uvicorn','sentinelx.api:create_app','--factory','--host','127.0.0.1','--port',str(port)],cwd=ROOT/'backend',env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        try:
            for _ in range(100):
                if process.poll() is not None:raise RuntimeError('Rehearsal API exited during startup')
                try:
                    if client.get('/health').status_code==200:return process
                except httpx.TransportError:pass
                time.sleep(.1)
            raise RuntimeError('Rehearsal startup deadline exceeded')
        except BaseException:
            process.terminate();process.wait(timeout=15);raise
    base=datetime(2026,1,1,tzinfo=timezone.utc)
    events=[{'event_id':str(i),'source':'local-http-rehearsal','event_type':'authentication','action':'login_success',
             'timestamp':(base+timedelta(seconds=i)).isoformat(),'user':'fixture-user','asset_id':'fixture-host','source_ip':'192.0.2.80','metadata':{}} for i in range(64)]
    try:
        child=start()
        def ingest(event):
            started=time.perf_counter();response=client.post('/api/v1/events',json=event)
            return response.status_code,time.perf_counter()-started
        began=time.perf_counter()
        with ThreadPoolExecutor(max_workers=8) as pool:results=list(pool.map(ingest,events))
        elapsed=time.perf_counter()-began
        assert all(code==201 for code,_ in results),[code for code,_ in results]
        duplicate=client.post('/api/v1/events',json=events[0]);assert duplicate.status_code==201 and duplicate.json()['duplicate']
        rejected=client.post('/api/v1/events',json={**events[0],'event_id':'over-limit'})
        assert rejected.status_code==503 and rejected.headers['Retry-After']=='30'
        before=client.get('/api/v1/processing').json();assert before['pending_events']==64
        # Terminate this script's own server only; restart the same persisted queue.
        child.terminate();child.wait(timeout=15);child=None
        env['SX_PROCESSOR_ENABLED']='true';restart_started=time.perf_counter();child=start()
        drained=False
        for _ in range(45):
            state=client.get('/api/v1/processing');assert state.status_code==200
            if state.json()['pending_events']==0:drained=True;break
            time.sleep(1)
        assert drained,'Durable queue did not drain after restart'
        recovery_seconds=time.perf_counter()-restart_started
        integrity=client.get('/api/v1/integrity').json();assert integrity['valid'] and integrity['evidence_count']==64
        overview=client.get('/api/v1/overview?scope=production').json();assert overview['page']['total']==0
        # Saturate only the disposable localhost process and verify bounded rejection.
        limited=None
        for _ in range(125):
            response=client.get('/health')
            if response.status_code==429:limited=response;break
        assert limited is not None and limited.headers['Retry-After']=='60'
        latencies=sorted(t*1000 for _,t in results)
        report={'verified_at':datetime.now(timezone.utc).isoformat(),'transport':'localhost HTTP / uvicorn / SQLite',
                'clients':8,'accepted_unique_events':64,'duplicate_retry_idempotent':True,'quota_rejection_verified':True,
                'rate_limit_verified':True,'ingest_seconds':elapsed,'events_per_second':64/elapsed,
                'request_p50_ms':latencies[31],'request_p95_ms':latencies[59],'restart_to_drained_seconds':recovery_seconds,
                'integrity_valid':True,'lost_acknowledged_events':0,'unexpected_incidents':0,
                'limitations':['One short synthetic benign workload, not a soak test','No TLS/OIDC/reverse-proxy/PostgreSQL measured','No production throughput or detection-accuracy claim']}
        output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(report,indent=2),encoding='utf-8');return report
    finally:
        if child and child.poll() is None:child.terminate();child.wait(timeout=15)
        client.close()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    print(json.dumps(run(args.work,args.output),indent=2))
