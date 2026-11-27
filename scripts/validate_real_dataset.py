"""Reproduce local database/EDA/model/investigation integration on the downloaded subset.

Creates a new SQLite database. Never overwrites one or changes the original logs.
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from sqlalchemy.orm import Session
from sentinelx.store import Store,digest
from sentinelx.models import Artifact
from sentinelx import datasets,experiments,analytics,statistical


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--dataset',required=True,type=Path);parser.add_argument('--database',required=True,type=Path);parser.add_argument('--report',required=True,type=Path)
    args=parser.parse_args();source=args.dataset.resolve();database=args.database.resolve()
    if database.exists():raise SystemExit('Refusing to overwrite an existing database')
    manifest=json.loads((source/'manifest.json').read_text(encoding='utf-8'))
    for f in manifest['files']:
        path=(source/f['path']).resolve()
        if not path.is_relative_to(source):raise ValueError('Source path escapes dataset')
        assert hashlib.sha256(path.read_bytes()).hexdigest()==f['sha256']
    store=Store('sqlite:///'+database.as_posix());groups={};uploaded=[];start=time.perf_counter()
    for f in manifest['files']:
        if f['role']!='telemetry':continue
        scenario=Path(f['source_path']).parent.name
        if scenario not in groups:groups[scenario]=datasets.create_dataset(store,scenario,scenario,'integration:operator')
        result=datasets.upload(store,groups[scenario],Path(f['path']).name,(source/f['path']).read_bytes(),'integration:operator');uploaded.append(result)
    batches=0
    while datasets.process_batch(store):
        batches+=1
        if batches%10==0:print('Committed parsing batches:',batches,flush=True)
    ingestion_seconds=time.perf_counter()-start;integrity=store.verify();assert integrity['valid']
    summaries=datasets.summaries(store);profiles={}
    for scenario,did in groups.items():profiles[scenario]=analytics.eda(datasets.events(store,did))
    replay={}
    for scenario,did in groups.items():
        replay[scenario]=datasets.replay(store,did,'integration:operator');print('Replayed',scenario,replay[scenario]['incidents'],flush=True)
    job=experiments.submit(store,[groups['encoded_powershell'],groups['purplesharp_valid_users_ntlm_xml']],
                           [groups['purplesharp_remote_spray_xml'],groups['nmap'],groups['dnsadmins_member_added']],'integration:trainer')
    experiments.process_job(store)
    with Session(store.engine) as s:
        experiment=s.get(Artifact,'experiment:'+job['id']).payload
        assert experiment['status']=='complete',experiment
        models=[s.get(Artifact,'model:'+mid).payload for mid in experiment['models']]
    # Separate reviewer identity, no automatic promotion in the real workspace.
    first=experiments.activate(store,models[0]['id'],'integration:reviewer','Local integration test: scoring only, known unlabelled limitations')
    second=experiments.activate(store,models[1]['id'],'integration:reviewer','Local integration test: compare research baseline')
    restored=experiments.activate(store,second['previous_model_id'],'integration:reviewer','Local integration test: explicit model rollback')
    assert restored['model_id']==first['model_id']
    assert store.verify()['valid']
    report={'source_commit':manifest['commit'],'dataset_ids':groups,'files':summaries,'profiles':profiles,'replay':replay,'experiment':experiment,
            'models':models,'ingestion_seconds':ingestion_seconds,'committed_batches':batches,'integrity':store.verify(),
            'registry_activation_and_rollback_verified':True,'scope':'Local SQLite integration using actual external logs; no public deployment or supervised benchmark claim'}
    args.report.parent.mkdir(parents=True,exist_ok=True);args.report.write_text(json.dumps(report,indent=2),encoding='utf-8')
    for model in models:
        (args.report.parent/('model-'+model['model']['algorithm']+'-v1.json')).write_text(json.dumps(model,indent=2),encoding='utf-8')
    print(json.dumps({'datasets':len(groups),'source_units':sum(f['records'] for d in summaries for f in d['files']),
                      'accepted':sum(f['accepted'] for d in summaries for f in d['files']),
                      'rejected':sum(f['rejected'] for d in summaries for f in d['files']),
                      'models':len(models),'integrity_valid':report['integrity']['valid'],'ingestion_seconds':ingestion_seconds}),flush=True)


if __name__=='__main__':main()
