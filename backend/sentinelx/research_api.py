"""Authenticated research APIs. Dataset contents remain local."""
import threading
from fastapi import Depends,HTTPException,Request
from fastapi.responses import Response
from pydantic import BaseModel,Field,ConfigDict
from sqlalchemy import select,func
from sqlalchemy.orm import Session
from .models import DatasetFile,DatasetRecord,Artifact
from .context import artifacts
from .store import digest,now
from . import datasets,analytics,experiments,statistical,evaluation


class DatasetCreate(BaseModel):
    model_config=ConfigDict(extra='forbid')
    name:str=Field(min_length=3,max_length=100)
    scenario:str=Field(min_length=3,max_length=100)


class ExperimentCreate(BaseModel):
    model_config=ConfigDict(extra='forbid')
    training:list[str]=Field(min_length=1,max_length=8)
    validation:list[str]=Field(min_length=1,max_length=8)


class BenchmarkCreate(BaseModel):
    model_config=ConfigDict(extra='forbid')
    model_id:str=Field(min_length=1,max_length=128)
    dataset_id:str=Field(min_length=1,max_length=128)

class LabelEntry(BaseModel):
    model_config=ConfigDict(extra='forbid')
    evidence_id:str=Field(min_length=1,max_length=128)
    label:str=Field(pattern='^(benign|malicious)$')
    reference:str=Field(min_length=10,max_length=1000)

class LabelSubmission(BaseModel):
    model_config=ConfigDict(extra='forbid')
    labels:list[LabelEntry]=Field(min_length=1,max_length=500)

class Approval(BaseModel):
    reason:str=Field(min_length=15,max_length=2000)


def register(app,store,auth,permission):
    slots=threading.BoundedSemaphore(1)
    def compute(fn):
        if not slots.acquire(blocking=False):raise HTTPException(503,'Research computation busy; retry later')
        try:return fn()
        except (ValueError,FileExistsError) as error:raise HTTPException(409,str(error)) from None
        finally:slots.release()
    def get_model(mid):
        with Session(store.engine) as s:
            row=s.get(Artifact,'model:'+mid)
            if not row or row.kind!='model':raise HTTPException(404,'Model not found')
            if digest(row.payload['model'])!=row.payload['model_sha256']:raise HTTPException(409,'Model integrity check failed')
            return row.payload

    @app.post('/api/v1/datasets',status_code=201)
    def create(body:DatasetCreate,actor=Depends(permission('analyst'))):
        return compute(lambda:{'id':datasets.create_dataset(store,body.name,body.scenario,actor)})

    @app.get('/api/v1/datasets')
    def list_datasets(actor=Depends(auth)):return datasets.summaries(store)

    @app.post('/api/v1/datasets/{did}/files',status_code=202)
    async def upload(did:str,request:Request,name:str,actor=Depends(permission('analyst'))):
        raw=await request.body()
        return compute(lambda:datasets.upload(store,did,name,raw,actor))

    @app.get('/api/v1/datasets/{did}/profile')
    def profile(did:str,start:str|None=None,end:str|None=None,action:str|None=None,actor=Depends(auth)):
        def run():
            data=analytics.filter_events(datasets.events(store,did),start,end,action)
            summary=next(d for d in datasets.summaries(store) if d['id']==did)
            return {'dataset':summary,'filters':{'start':start,'end':end,'action':action},'generated_at':now(),**analytics.eda(data)}
        return compute(run)

    @app.get('/api/v1/datasets/{did}/records')
    def records(did:str,offset:int=0,limit:int=50,rejected:bool=False,action:str|None=None,actor=Depends(auth)):
        if offset<0 or not 1<=limit<=200:raise HTTPException(422,'Invalid page')
        with Session(store.engine) as s:
            if not s.get(Artifact,'dataset:'+did):raise HTTPException(404,'Dataset not found')
            query=select(DatasetRecord).join(DatasetFile).where(DatasetFile.dataset_id==did)
            query=query.where(DatasetRecord.action.is_(None) if rejected else DatasetRecord.action.is_not(None))
            if action:query=query.where(DatasetRecord.action==action)
            count=s.scalar(select(func.count()).select_from(query.subquery()))
            rows=s.scalars(query.order_by(DatasetRecord.file_id,DatasetRecord.ordinal).offset(offset).limit(limit)).all()
            return {'total':count,'offset':offset,'limit':limit,'records':[{'id':r.id,'sha256':r.digest,**r.payload} for r in rows]}

    @app.get('/api/v1/datasets/{did}/manifest')
    def manifest(did:str,actor=Depends(auth)):
        with Session(store.engine) as s:
            files=s.scalars(select(DatasetFile).where(DatasetFile.dataset_id==did)).all()
            if not files:raise HTTPException(404,'No dataset files')
            return {'dataset_id':did,'encoding':'sx-json-v1','files':[f.payload for f in files],
                    'trust_boundary':'Hashes establish local consistency, not trustworthy original collection; retain signed checkpoints independently'}

    @app.get('/api/v1/datasets/{did}/files/{fid}/raw')
    def raw_file(did:str,fid:str,actor=Depends(permission('analyst'))):
        with Session(store.engine) as s:
            f=s.get(DatasetFile,fid)
            if not f or f.dataset_id!=did:raise HTTPException(404,'File not found')
            if datasets.sha(f.raw)!=f.payload['raw_sha256']:raise HTTPException(409,'File integrity check failed')
            return Response(f.raw,media_type='application/octet-stream',headers={'Content-Disposition':'attachment; filename="'+f.name+'"','X-Content-SHA256':f.payload['raw_sha256']})

    @app.post('/api/v1/datasets/{did}/replay')
    def replay(did:str,actor=Depends(permission('analyst'))):return compute(lambda:datasets.replay(store,did,actor))

    @app.post('/api/v1/experiments',status_code=202)
    def train(body:ExperimentCreate,actor=Depends(permission('analyst'))):
        return compute(lambda:experiments.submit(store,body.training,body.validation,actor))

    @app.get('/api/v1/experiments')
    def jobs(actor=Depends(auth)):return artifacts(store,'experiment')

    @app.get('/api/v1/models')
    def models(actor=Depends(auth)):return {'models':artifacts(store,'model'),'active':artifacts(store,'active-model')}

    @app.post('/api/v1/models/{mid}/activate')
    def activate(mid:str,body:Approval,actor=Depends(permission('admin'))):
        return compute(lambda:experiments.activate(store,mid,actor,body.reason))

    @app.post('/api/v1/models/rollback')
    def rollback(body:Approval,actor=Depends(permission('admin'))):
        active=artifacts(store,'active-model')
        if not active or not active[0].get('previous_model_id'):raise HTTPException(409,'No previous model')
        return compute(lambda:experiments.activate(store,active[0]['previous_model_id'],actor,body.reason))

    @app.get('/api/v1/models/{mid}/predictions')
    def predictions(mid:str,dataset_id:str,offset:int=0,limit:int=50,actor=Depends(auth)):
        if offset<0 or not 1<=limit<=200:raise HTTPException(422,'Invalid page')
        def run():
            if not store.verify()['valid']:raise ValueError('Evidence integrity verification failed')
            model=get_model(mid);rows=statistical.features(datasets.events(store,dataset_id));report,pred=statistical.evaluate(model['model'],rows)
            pred.sort(key=lambda p:(-p['score'],p['evidence_id']))
            return {'model_id':mid,'dataset_id':dataset_id,'report':report,'total':len(pred),'offset':offset,'predictions':pred[offset:offset+limit],
                    'drift_action':'Review only; no automatic retraining or activation'}
        return compute(run)

    @app.get('/api/v1/predictions')
    def active_predictions(dataset_id:str,offset:int=0,limit:int=50,actor=Depends(auth)):
        active=artifacts(store,'active-model')
        if not active:raise HTTPException(409,'No reviewed active model')
        return predictions(active[0]['model_id'],dataset_id,offset,limit,actor)

    @app.get('/api/v1/models/{mid}/regression')
    def model_regression(mid:str,baseline_id:str,dataset_id:str,actor=Depends(auth)):
        def run():
            if not store.verify()['valid']:raise ValueError('Evidence integrity verification failed')
            candidate=get_model(mid);baseline=get_model(baseline_id);rows=statistical.features(datasets.events(store,dataset_id))
            old,old_predictions=statistical.evaluate(baseline['model'],rows);new,new_predictions=statistical.evaluate(candidate['model'],rows)
            old_ids={p['evidence_id'] for p in old_predictions if p['anomalous']};new_ids={p['evidence_id'] for p in new_predictions if p['anomalous']}
            return {'dataset_id':dataset_id,'baseline_id':baseline_id,'candidate_id':mid,'baseline':old,'candidate':new,
                    'newly_flagged':len(new_ids-old_ids),'no_longer_flagged':len(old_ids-new_ids),'unchanged_flagged':len(old_ids&new_ids),
                    'new_examples':sorted(new_ids-old_ids)[:20],'removed_examples':sorted(old_ids-new_ids)[:20],
                    'automatic_promotion_allowed':False,'reason':'No event labels: changes cannot be classified as false positives or missed attacks; independent analyst review required'}
        return compute(run)

    @app.post('/api/v1/benchmarks',status_code=201)
    def freeze_benchmark(body:BenchmarkCreate,actor=Depends(permission('analyst'))):
        return compute(lambda:evaluation.freeze(store,body.model_id,body.dataset_id,actor))

    @app.get('/api/v1/benchmarks')
    def benchmarks(actor=Depends(auth)):
        return artifacts(store,'benchmark')

    @app.post('/api/v1/benchmarks/{bid}/labels')
    def benchmark_labels(bid:str,body:LabelSubmission,actor=Depends(permission('analyst'))):
        return compute(lambda:evaluation.label(store,bid,[r.model_dump() for r in body.labels],actor))

    @app.post('/api/v1/benchmarks/{bid}/approve')
    def approve_labels(bid:str,body:Approval,actor=Depends(permission('admin'))):
        return compute(lambda:evaluation.approve(store,bid,actor,body.reason))

    @app.get('/api/v1/benchmarks/{bid}/evaluation')
    def evaluate_benchmark(bid:str,actor=Depends(auth)):
        return compute(lambda:evaluation.evaluate(store,bid))
