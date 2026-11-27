import threading
from concurrent.futures import ThreadPoolExecutor
import pytest
from sqlalchemy.orm import Session
from fastapi.testclient import TestClient
from sentinelx.store import Store,canonical
from sentinelx.models import Account
from sentinelx.authentication import Credentials,create_account,login
from sentinelx.identity import bind_subject,matches
from sentinelx.runtime import bind_tenant,Runtime
from sentinelx.lab import scenarios

@pytest.fixture
def store(tmp_path):return Store('sqlite:///'+str(tmp_path/'identity.db'))


def test_subject_binding_is_unique_immutable_and_issuer_scoped(store):
    bind_tenant(store,'org-alpha')
    for username in ('alice','bob'):create_account(store,Credentials(username=username,password='Test-only-long-password'),'analyst','test')
    bind_subject(store,'alice','https://id.example','opaque-1','org-alpha')
    assert matches(store,'alice','https://id.example','opaque-1','org-alpha')
    for username,issuer,subject,tenant in [('bob','https://id.example','opaque-1','org-alpha'),('alice','https://other.example','opaque-1','org-alpha'),('alice','https://id.example','opaque-2','org-alpha'),('alice','https://id.example','opaque-1','org-beta')]:
        assert not matches(store,username,issuer,subject,tenant)
    with pytest.raises(ValueError,match='already bound'):bind_subject(store,'bob','https://id.example','opaque-1','org-alpha')
    with pytest.raises(ValueError,match='immutable'):bind_subject(store,'alice','https://id.example','opaque-2','org-alpha')
    assert store.verify()['valid']


def test_production_requires_both_session_and_matching_subject(store,monkeypatch):
    import sentinelx.api as api
    bind_tenant(store,'org-alpha')
    credentials=Credentials(username='alice',password='Test-only-long-password')
    create_account(store,credentials,'admin','test')
    bind_subject(store,'alice','https://id.example','opaque-1','org-alpha')
    monkeypatch.setenv('SX_OIDC_ISSUER','https://id.example')
    monkeypatch.setattr(api,'configuration',lambda *args:Runtime(True,'org-alpha',('testserver',),100,100))
    client=TestClient(api.create_app(store,{}))
    for headers in ({},{'X-Forwarded-User':'other-subject'}):
        assert client.post('/api/v1/auth/login',json=credentials.model_dump(),headers=headers).status_code==403
    headers={'X-Forwarded-User':'opaque-1'}
    signed=client.post('/api/v1/auth/login',json=credentials.model_dump(),headers=headers)
    assert signed.status_code==200
    auth={'Authorization':'Bearer '+signed.json()['token']}
    assert client.get('/api/v1/overview',headers=auth).status_code==403
    assert client.get('/api/v1/overview',headers={**auth,**headers}).status_code==200
    assert client.get('/api/v1/overview',headers={**auth,'X-Forwarded-User':'other-subject'}).status_code==403
    assert client.get('/api/v1/overview',headers=headers).status_code==401
    assert client.post('/api/v1/datasets/unknown/files?name=x.log',content=b'x',headers=auth).status_code==403
    with store.transaction() as (s,h):s.get(Account,'alice').disabled=True
    assert client.get('/api/v1/overview',headers={**auth,**headers}).status_code==401


def test_password_work_does_not_block_ingest_and_concurrent_disable_wins(store,monkeypatch):
    import sentinelx.authentication as authentication
    credentials=Credentials(username='alice',password='Test-only-long-password')
    create_account(store,credentials,'analyst','test')
    entered=threading.Event();release=threading.Event()
    def delayed(*args):entered.set();assert release.wait(10);return True
    monkeypatch.setattr(authentication,'password_matches',delayed)
    with ThreadPoolExecutor(max_workers=2) as pool:
        result=pool.submit(login,store,credentials)
        try:
            assert entered.wait(5)
            write=pool.submit(store.ingest,canonical(scenarios()[0]['events'][0]),'test')
            assert write.result(timeout=5)['id']
            with store.transaction() as (s,h):s.get(Account,'alice').disabled=True
        finally:release.set()
        assert result.result(timeout=5) is None
    assert store.verify()['valid']
