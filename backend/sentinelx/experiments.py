"""Audited local jobs, fitted JSON model registry and manual promotion."""
from datetime import datetime,timezone
from uuid import uuid4
from sqlalchemy import select
from sqlalchemy.orm import Session
from .models import Artifact,DatasetFile
from .context import save_artifact
from .store import digest,now
from . import datasets,statistical


def submit(store,training,validation,actor):
    if not training or not validation or set(training)&set(validation):raise ValueError('Use separate training and validation datasets')
    if len(training)+len(validation)>16:raise ValueError('At most 16 datasets per experiment')
    with store.transaction() as (s,h):
        train_scenarios=set();validation_scenarios=set();train_hashes=set();validation_hashes=set()
        for ids,scenarios,hashes in ((training,train_scenarios,train_hashes),(validation,validation_scenarios,validation_hashes)):
            for did in ids:
                d=s.get(Artifact,'dataset:'+did)
                if not d:raise ValueError('Dataset not found')
                scenarios.add(d.payload['scenario'].strip().lower())
                files=s.scalars(select(DatasetFile).where(DatasetFile.dataset_id==did)).all()
                if not files or any(f.payload['status']!='complete' for f in files):raise ValueError('All datasets must finish parsing')
                hashes.update(f.payload['raw_sha256'] for f in files)
        if train_scenarios&validation_scenarios or train_hashes&validation_hashes:raise ValueError('Scenario or source-file overlap would leak across partitions')
        if len(s.scalars(select(Artifact).where(Artifact.kind=='experiment')).all())>=50:raise ValueError('Experiment quota reached')
        eid=uuid4().hex
        payload={'id':eid,'training':training,'validation':validation,'created_by':str(actor),'created_at':now(),'status':'queued',
                 'purpose':'Unsupervised research; no event labels','selection':'Compare fixed standard-z and robust-MAD baselines; no supervised hyperparameter search',
                 'seed':7103,'blind_test':False}
        s.add(Artifact(id='experiment:'+eid,kind='experiment',payload=payload))
        store.audit(s,h,'artifact_saved',actor,{'id':'experiment:'+eid,'kind':'experiment','sha256':digest(payload)})
        return payload


def process_job(store):
    with store.transaction() as (s,h):
        candidates=s.scalars(select(Artifact).where(Artifact.kind=='experiment').order_by(Artifact.id)).all()
        job=next((j for j in candidates if j.payload['status']=='queued' or
                  (j.payload['status']=='running' and (datetime.now(timezone.utc)-datetime.fromisoformat(j.payload['started_at'])).total_seconds()>1800)),None)
        if not job:return False
        payload={**job.payload,'status':'running','started_at':now()};job.payload=payload
        store.audit(s,h,'artifact_saved','system:experiments',{'id':job.id,'kind':'experiment','sha256':digest(payload)})
    try:
        if not store.verify()['valid']:raise ValueError('Evidence integrity check failed')
        train=[];valid=[];train_raw=set();valid_raw=set();roots={}
        # Reset temporal history for each scenario/dataset; never combine split history.
        for ids,output,hashes in ((payload['training'],train,train_raw),(payload['validation'],valid,valid_raw)):
            for did in ids:
                events=datasets.events(store,did);unique=[]
                for event in events:
                    raw_hash=event['metadata']['origin']['record_sha256']
                    if raw_hash not in hashes:unique.append(event)
                    hashes.add(raw_hash)
                output.extend(statistical.features(unique))
                with Session(store.engine) as s:
                    roots[did]=[{'id':f.id,'sha256':f.payload['raw_sha256'],'record_root':f.payload['record_root']} for f in s.scalars(select(DatasetFile).where(DatasetFile.dataset_id==did)).all()]
        if train_raw&valid_raw:raise ValueError('Exact record overlap across training/validation partitions')
        if not valid:raise ValueError('Validation contains no accepted records')
        # Exact duplicates within a partition are retained as evidence but excluded from fitting.
        models=[]
        for algorithm in ('standard_z','robust_mad'):
            model=statistical.fit(train,algorithm);training_report,_=statistical.evaluate(model,train);validation_report,_=statistical.evaluate(model,valid)
            mid=digest([payload['id'],model]);item={'id':mid,'experiment_id':payload['id'],'trained_by':payload['created_by'],
                'created_at':now(),'model':model,'model_sha256':digest(model),'dataset_roots':roots,
                'training_report':training_report,'validation_report':validation_report,'feature_version':statistical.FEATURE_VERSION,
                'data_quality':{'training_records':len(train),'training_groups':len(payload['training']),'validation_groups':len(payload['validation']),'event_labels_available':False,'small_training_sample':len(train)<1000,'warning':'Research only: small samples and unlabelled validation cannot establish detection quality'},
                'status':'candidate','promotion_scope':'Analyst research scoring only; no containment or maliciousness probability'}
            save_artifact(store,'model',item,'system:experiments','model:'+mid);models.append(mid)
        payload.update(status='complete',finished_at=now(),models=models,training_records=len(train),validation_records=len(valid),dataset_roots=roots,
                       limitations=['No event-level ground truth or independent benign baseline','Only five known scenario groups in supplied data',
                       'Validation scenario identities are operator-supplied; related infrastructure may still leak','No independent blind test, confidence interval or generalization claim',
                       'Fixed training-only 99th-percentile threshold; no accuracy-based model selection'])
    except Exception as error:
        payload.update(status='failed',finished_at=now(),error=str(error)[:300] if isinstance(error,ValueError) else 'Experiment failed; no model activated')
    save_artifact(store,'experiment',payload,'system:experiments','experiment:'+payload['id'])
    return True


def activate(store,mid,actor,reason):
    if not store.verify()['valid']:raise ValueError('Integrity verification failed before model activation')
    with store.transaction() as (s,h):
        row=s.get(Artifact,'model:'+mid)
        if not row or row.kind!='model':raise ValueError('Model not found')
        experiment=s.get(Artifact,'experiment:'+row.payload['experiment_id'])
        if not experiment or experiment.payload['status']!='complete':raise ValueError('Experiment must complete before activation')
        if row.payload['trained_by']==str(actor):raise ValueError('A different administrator must review and approve the model')
        if digest(row.payload['model'])!=row.payload['model_sha256']:raise ValueError('Model checksum failed')
        existing=s.get(Artifact,'model:active');previous=existing.payload['model_id'] if existing else None
        payload={'model_id':mid,'previous_model_id':previous,'approved_by':str(actor),'reason':reason,'activated_at':now(),'scope':'Research scoring; not autonomous response'}
        s.merge(Artifact(id='model:active',kind='active-model',payload=payload))
        store.audit(s,h,'artifact_saved',actor,{'id':'model:active','kind':'active-model','sha256':digest(payload)})
        return payload
