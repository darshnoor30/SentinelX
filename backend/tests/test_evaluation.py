import pytest
from sqlalchemy.orm import Session
from sentinelx import evaluation,experiments,datasets
from sentinelx.models import Artifact
from .test_research import store,dataset,flow


def prepared(store):
    train=dataset(store,'training',flow(base=1697608042));valid=dataset(store,'validation',flow(base=1697708042))
    job=experiments.submit(store,[train],[valid],'trainer');experiments.process_job(store)
    with Session(store.engine) as s:mid=s.get(Artifact,'experiment:'+job['id']).payload['models'][0]
    return mid,train,valid


def test_evaluation_requires_unseen_group_complete_labels_and_independent_review(store):
    mid,train,valid=prepared(store)
    for did in (train,valid):
        with pytest.raises(ValueError,match='exclude'):evaluation.freeze(store,mid,did,'planner')
    held=dataset(store,'held-out',flow(base=1697808042));plan=evaluation.freeze(store,mid,held,'planner')
    with pytest.raises(ValueError,match='frozen'):datasets.upload(store,held,'extra.log',flow(base=1697908042),'operator')
    with pytest.raises(ValueError,match='approval'):evaluation.evaluate(store,plan['id'])
    labels=[{'evidence_id':eid,'label':'malicious' if i<10 else 'benign','reference':'Synthetic unit-test truth only'} for i,eid in enumerate(plan['record_ids'])]
    draft=evaluation.label(store,plan['id'],labels[:-1],'annotator');assert draft['status']=='awaiting_labels'
    with pytest.raises(ValueError,match='approval'):evaluation.evaluate(store,plan['id'])
    evaluation.label(store,plan['id'],labels,'annotator')
    for identity in ('annotator','trainer'):
        with pytest.raises(ValueError,match='different'):evaluation.approve(store,plan['id'],identity,'Reviewed synthetic test labels')
    evaluation.approve(store,plan['id'],'reviewer','Reviewed synthetic test labels')
    result=evaluation.evaluate(store,plan['id'])
    assert result['records']==30 and sum(result['confusion_matrix'].values())==30
    assert result['metrics']['recall'] is not None and result['blind_test'] is False
    assert store.verify()['valid']


def test_single_class_has_no_misleading_classification_score(store):
    mid,_,_=prepared(store);held=dataset(store,'held-out',flow(base=1697808042));plan=evaluation.freeze(store,mid,held,'planner')
    evaluation.label(store,plan['id'],[{'evidence_id':eid,'label':'benign','reference':'Synthetic unit-test truth only'} for eid in plan['record_ids']],'annotator')
    evaluation.approve(store,plan['id'],'reviewer','Reviewed synthetic test labels')
    assert evaluation.evaluate(store,plan['id'])['metrics'] is None


def test_wilson_interval_limits():
    assert evaluation.wilson(0,0) is None
    lo,hi=evaluation.wilson(0,10);assert lo==0 and 0<hi<.3
    lo,hi=evaluation.wilson(10,10);assert .7<lo<1 and hi==pytest.approx(1)

def test_benchmark_api_enforces_roles(store):
    from fastapi.testclient import TestClient
    from sentinelx.api import create_app
    mid,_,_=prepared(store);held=dataset(store,'held-out',flow(base=1697808042))
    tokens={r:r+'x'*40 for r in ('viewer','analyst','admin')};client=TestClient(create_app(store,tokens))
    viewer={'Authorization':'Bearer '+tokens['viewer']};analyst={'Authorization':'Bearer '+tokens['analyst']};admin={'Authorization':'Bearer '+tokens['admin']}
    body={'model_id':mid,'dataset_id':held}
    assert client.post('/api/v1/benchmarks',json=body,headers=viewer).status_code==403
    result=client.post('/api/v1/benchmarks',json=body,headers=analyst);assert result.status_code==201
    plan=result.json();bid=plan['id'];labels=[{'evidence_id':eid,'label':'malicious' if i<10 else 'benign','reference':'Synthetic unit-test truth only'} for i,eid in enumerate(plan['record_ids'])]
    assert client.post(f'/api/v1/benchmarks/{bid}/labels',json={'labels':labels},headers=analyst).status_code==200
    reason={'reason':'Independent synthetic fixture review'}
    assert client.post(f'/api/v1/benchmarks/{bid}/approve',json=reason,headers=analyst).status_code==403
    assert client.post(f'/api/v1/benchmarks/{bid}/approve',json=reason,headers=admin).status_code==200
    result=client.get(f'/api/v1/benchmarks/{bid}/evaluation',headers=viewer)
    assert result.status_code==200 and result.json()['metrics'] is not None
