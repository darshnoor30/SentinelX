import copy,hashlib
from datetime import datetime,timedelta,timezone
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from sentinelx.store import Store
from sentinelx import datasets,experiments,statistical
from sentinelx.models import DatasetRecord,DatasetFile,Artifact
from sentinelx.api import create_app


@pytest.fixture
def store(tmp_path):return Store('sqlite:///'+str(tmp_path/'research.db'))


def flow(n=30,base=1697608042):
    return ''.join(f'2 123 eni-a 10.0.0.1 10.0.1.{i%250+1} 5000 {22+i} 6 2 {98+i} {base+i} {base+i+1} ACCEPT OK\n' for i in range(n)).encode()


def dataset(store,name='first',raw=None):
    did=datasets.create_dataset(store,name,name,'analyst')
    datasets.upload(store,did,'flow.log',raw or flow(),'analyst')
    while datasets.process_batch(store,batch_size=7):pass
    return did


def test_idempotency_resumption_and_original_bytes(store):
    did=datasets.create_dataset(store,'test','test','analyst');raw=flow()
    first=datasets.upload(store,did,'flow.log',raw,'analyst')
    assert datasets.upload(store,did,'flow.log',raw,'analyst')['duplicate']
    with pytest.raises(FileExistsError):datasets.upload(store,did,'flow.log',flow(31),'analyst')
    assert datasets.process_batch(store,batch_size=5)
    reopened=Store(str(store.engine.url))
    while datasets.process_batch(reopened,batch_size=7):pass
    assert len(datasets.events(reopened,did))==30 and reopened.verify()['valid']
    with Session(store.engine) as s:
        record=s.scalar(select(DatasetRecord));evidence=datasets.evidence(s,record.id)
        import base64
        assert base64.b64decode(evidence['raw_base64'])==raw[:record.payload['origin']['length']]


def test_rejections_preserved_and_hash_tampering_detected(store):
    did=dataset(store,raw=flow()+b'bad row\n')
    with Session(store.engine) as s:
        assert len(s.scalars(select(DatasetRecord).where(DatasetRecord.action.is_(None))).all())==1
    assert datasets.summaries(store)[0]['files'][0]['rejected']==1
    with store.transaction() as (s,h):
        row=s.scalar(select(DatasetRecord));row.payload={**row.payload,'rejection':'tampered'}
    assert not store.verify()['valid']


def test_file_quota_and_path_and_archive_guards(store,monkeypatch):
    did=datasets.create_dataset(store,'test','test','analyst')
    for name,raw in (('../escape.log',flow()),('evil.zip',b'PK123'),('empty.log',b'')):
        with pytest.raises(ValueError):datasets.upload(store,did,name,raw,'analyst')
    monkeypatch.setattr(datasets,'MAX_TOTAL_BYTES',20)
    with pytest.raises(ValueError,match='quota'):datasets.upload(store,did,'flow.log',flow(),'analyst')


def test_causal_features_do_not_use_future_events_or_identifiers(store):
    did=dataset(store);data=datasets.events(store,did);before=statistical.features(data[:10])
    after=statistical.features(data)
    assert before==after[:10]
    changed=copy.deepcopy(data)
    for row in changed:row['asset_id']='different-host';row['user']='different-user' if row['user'] else None
    assert [r['numeric'] for r in statistical.features(changed)]==[r['numeric'] for r in after]


def test_transforms_fit_only_training_and_models_are_json(store):
    a=dataset(store);b=dataset(store,'second',flow(base=1697708042))
    train=statistical.features(datasets.events(store,a));valid=statistical.features(datasets.events(store,b))
    model=statistical.fit(train,'robust_mad');original=copy.deepcopy(model)
    valid[0]['numeric'][0]=10000
    report,predictions=statistical.evaluate(model,valid)
    assert model==original and report['accuracy'] is None and report['precision'] is None
    assert predictions[0]['score']>0
    import json
    assert statistical.scores(json.loads(json.dumps(model)),train)==statistical.scores(model,train)


def test_experiment_overlap_freeze_and_independent_approval(store):
    a=dataset(store);b=dataset(store,'second',flow(base=1697708042))
    with pytest.raises(ValueError):experiments.submit(store,[a],[a],'analyst')
    overlap=dataset(store,'same-bytes')
    with pytest.raises(ValueError,match='overlap'):experiments.submit(store,[a],[overlap],'analyst')
    job=experiments.submit(store,[a],[b],'analyst')
    with pytest.raises(ValueError,match='frozen'):datasets.upload(store,a,'new.log',flow(31),'analyst')
    assert experiments.process_job(store)
    with Session(store.engine) as s:result=s.get(Artifact,'experiment:'+job['id']).payload
    assert result['status']=='complete'
    with pytest.raises(ValueError,match='different'):experiments.activate(store,result['models'][0],'analyst','reviewed for research only')
    experiments.activate(store,result['models'][0],'reviewer','reviewed for research only')
    assert store.verify()['valid']


def test_api_auth_upload_profile_predictions_and_raw_export(store):
    tokens={r:r+'x'*40 for r in ('viewer','analyst','admin')};c=TestClient(create_app(store,tokens))
    analyst={'Authorization':'Bearer '+tokens['analyst']};viewer={'Authorization':'Bearer '+tokens['viewer']}
    assert c.post('/api/v1/datasets',json={'name':'one','scenario':'one'}).status_code==401
    assert c.post('/api/v1/datasets',json={'name':'one','scenario':'one'},headers=viewer).status_code==403
    did=c.post('/api/v1/datasets',json={'name':'one','scenario':'one'},headers=analyst).json()['id']
    response=c.post(f'/api/v1/datasets/{did}/files?name=flow.log',content=flow(1000),headers=analyst)
    assert response.status_code==202
    while datasets.process_batch(store):pass
    report=c.get(f'/api/v1/datasets/{did}/profile?action=connection',headers=viewer).json()
    assert report['events']==1000 and report['labels']['available'] is False
    assert c.get(f'/api/v1/datasets/{did}/records?limit=201',headers=viewer).status_code==422
    fid=response.json()['file_id'];raw=c.get(f'/api/v1/datasets/{did}/files/{fid}/raw',headers=analyst)
    assert raw.content==flow(1000) and raw.headers['X-Content-SHA256']==hashlib.sha256(raw.content).hexdigest()
    replay=c.post(f'/api/v1/datasets/{did}/replay',json={},headers=analyst)
    assert replay.status_code==200 and replay.json()['incidents']>0
    assert c.get('/api/v1/integrity',headers=viewer).json()['valid']

def test_active_inference_regression_and_rollback(store):
    a=dataset(store);b=dataset(store,'second',flow(base=1697708042))
    job=experiments.submit(store,[a],[b],'trainer');experiments.process_job(store)
    with Session(store.engine) as s: mids=s.get(Artifact,'experiment:'+job['id']).payload['models']
    tokens={r:r+'x'*40 for r in ('viewer','analyst','admin')};c=TestClient(create_app(store,tokens))
    admin={'Authorization':'Bearer '+tokens['admin']};viewer={'Authorization':'Bearer '+tokens['viewer']}
    reason={'reason':'Independent local research review'}
    assert c.get('/api/v1/predictions',params={'dataset_id':b},headers=viewer).status_code==409
    assert c.post(f'/api/v1/models/{mids[0]}/activate',json=reason,headers=viewer).status_code==403
    for mid in mids: assert c.post(f'/api/v1/models/{mid}/activate',json=reason,headers=admin).status_code==200
    prediction=c.get('/api/v1/predictions',params={'dataset_id':b},headers=viewer).json()
    assert prediction['model_id']==mids[-1] and prediction['total']==30
    comparison=c.get(f'/api/v1/models/{mids[1]}/regression',params={'baseline_id':mids[0],'dataset_id':b},headers=viewer).json()
    assert comparison['automatic_promotion_allowed'] is False
    assert c.post('/api/v1/models/rollback',json=reason,headers=admin).status_code==200
    assert c.get('/api/v1/predictions',params={'dataset_id':b},headers=viewer).json()['model_id']==mids[0]
    assert store.verify()['valid']

def test_recovery_preserves_dataset_and_revokes_sessions(store,tmp_path):
    import importlib.util
    from pathlib import Path
    from sentinelx.models import Account,LoginSession
    module_path=Path(__file__).resolve().parents[2]/'scripts/rehearse_recovery.py'
    spec=importlib.util.spec_from_file_location('recovery',module_path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    did=dataset(store)
    with Session(store.engine) as s:
        s.add(Account(username='test-user',role='viewer',password_hash='unusable-test-hash'));s.commit()
        s.add(LoginSession(token_hash='a'*64,username='test-user',expires_at=9999999999));s.commit()
    target=tmp_path/'restore'
    report=module.rehearse(Path(store.engine.url.database),target,'test-key-'*8)
    assert report['valid'] and report['restored_sessions_invalidated']
    recovered=Store('sqlite:///'+str(target/'recovered.db'))
    assert len(datasets.events(recovered,did))==30
    with Session(recovered.engine) as s: assert s.scalar(select(LoginSession)) is None
    with Session(store.engine) as s: assert s.scalar(select(LoginSession)) is not None
    with pytest.raises(FileExistsError):module.rehearse(Path(store.engine.url.database),target,'test-key-'*8)
