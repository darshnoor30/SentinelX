import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from sentinelx.store import Store, canonical
from sentinelx.models import Audit, Incident, Artifact
from sentinelx.validation import corpus
from sentinelx.processing import process_pending, status, CURSOR
from sentinelx.api import create_app
from sentinelx.context import save_artifact


@pytest.fixture
def store(tmp_path):
    return Store('sqlite:///' + str(tmp_path/'recovery.db'))


def ingest_case(store):
    for event in corpus()[0]['events']:
        store.ingest(canonical(event), 'test')


def test_crash_rolls_back_incidents_and_cursor_then_recovers_on_restart(store, monkeypatch):
    ingest_case(store)
    original = store.audit
    def fail(session, head, kind, actor, data):
        if kind == 'artifact_saved' and data['id'] == CURSOR:
            raise RuntimeError('injected interruption before acknowledgement')
        return original(session, head, kind, actor, data)
    monkeypatch.setattr(store, 'audit', fail)
    with pytest.raises(RuntimeError):
        process_pending(store)
    with Session(store.engine) as s:
        assert s.scalar(select(func.count()).select_from(Incident)) == 0
    reopened = Store(str(store.engine.url))
    assert status(reopened)['pending_events'] == 6
    assert process_pending(reopened)['processed_events'] == 6
    assert status(reopened)['pending_events'] == 0
    assert reopened.verify()['valid']


def test_duplicate_retry_keeps_work_pending_and_idle_batches_do_not_grow_audit(store):
    ingest_case(store)
    tokens = {r:r+'x'*40 for r in ('viewer','analyst','admin')}
    client = TestClient(create_app(store,tokens))
    response = client.post('/api/v1/events', content=canonical(corpus()[0]['events'][0]),
        headers={'Authorization':'Bearer '+tokens['analyst']})
    assert response.status_code == 201
    assert response.json()['duplicate']
    assert response.json()['processing']['pending_events'] == 6
    assert process_pending(store)['changed_incident_ids']
    sequence = store.verify()['checkpoint']['sequence']
    assert process_pending(store)['processed_events'] == 0
    assert store.verify()['checkpoint']['sequence'] == sequence
    assert process_pending(store, force=True)['changed_incident_ids'] == []
    with Session(store.engine) as s:
        assert sum(a.payload['kind']=='investigation' for a in s.scalars(select(Audit))) == 1


def test_corrupt_evidence_is_not_acknowledged(store):
    from sentinelx.models import Evidence
    ingest_case(store)
    with store.transaction() as (s,h):
        s.scalar(select(Evidence)).raw_b64 = 'AAAA'
    with pytest.raises(ValueError,match='integrity'):
        process_pending(store)
    assert status(store)['pending_events'] == 6


def test_two_processors_acknowledge_once_and_rule_changes_schedule_replay(store):
    from concurrent.futures import ThreadPoolExecutor
    from sentinelx.lab import BASELINE
    ingest_case(store)
    second = Store(str(store.engine.url))
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes=list(pool.map(process_pending,[store,second]))
    assert sum(x['processed_events'] for x in outcomes)==6
    assert sum(len(x['changed_incident_ids']) for x in outcomes)==1
    assert not status(store)['configuration_pending']
    save_artifact(store,'active-rule',{'config':{**BASELINE.model_dump(),'version':'1.8.0'}},'test','active:SX-AUTH-001')
    assert status(store)['configuration_pending']
    assert process_pending(store)['changed_incident_ids']
    assert not status(store)['configuration_pending']
    assert store.verify()['valid']
    second.engine.dispose()


def test_late_success_updates_existing_assessment_without_duplicate_incident(store):
    ingest_case(store)
    first = process_pending(store)['changed_incident_ids']
    event = {**corpus()[0]['events'][0], 'event_id':'late-success',
             'timestamp':'2026-02-01T00:00:12+00:00', 'action':'login_success'}
    store.ingest(canonical(event),'test')
    assert process_pending(store)['changed_incident_ids'] == first
    with Session(store.engine) as s:
        assert s.get(Incident,first[0]).assessment['risk']['score'] == 60


def test_queue_pagination_priority_scope_and_active_configuration(store):
    from sentinelx.detection import investigate
    from sentinelx.rules import detect_all
    from sentinelx.lab import BASELINE
    events=[{**e,'evidence_id':str(i)} for i,e in enumerate(corpus()[0]['events'])]
    base=investigate(detect_all(events,BASELINE)[0],events)
    import copy
    with store.transaction() as (s,h):
        for i in range(105):
            a=copy.deepcopy(base);a['id']=f'{104-i:04d}'
            a['finding']['detected_event_at']=f'2026-02-01T00:{i//60:02d}:{i%60:02d}+00:00'
            a['risk']['score']=90 if i==0 else 40
            s.add(Incident(id=a['id'],namespace='production',assessment=a))
    save_artifact(store,'active-rule',{'config':{**BASELINE.model_dump(),'version':'1.9.0','threshold':6}},'test','active:SX-AUTH-001')
    save_artifact(store,'rule-settings',{'disabled':['SX-END-001']},'test','rule-settings')
    tokens={r:r+'x'*40 for r in ('viewer','analyst','admin')}
    c=TestClient(create_app(store,tokens));headers={'Authorization':'Bearer '+tokens['viewer']}
    newest=c.get('/api/v1/overview?limit=100',headers=headers).json()
    assert newest['incidents'][0]['id']=='0000'
    assert newest['page']['has_more'] and newest['page']['total']==105
    tail=c.get('/api/v1/overview?offset=100&limit=100',headers=headers).json()
    assert len(tail['incidents'])==5
    assert c.get('/api/v1/overview?sort=risk',headers=headers).json()['incidents'][0]['risk']['score']==90
    assert c.get('/api/v1/overview?scope=lab',headers=headers).json()['page']['total']==0
    assert newest['rule']['version']=='1.9.0'
    assert not next(x for x in newest['rule_catalog'] if x['id']=='SX-END-001')['enabled']
    assert c.get('/api/v1/overview?limit=0',headers=headers).status_code==422
