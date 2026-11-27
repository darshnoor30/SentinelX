import base64
import hashlib
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from sentinelx.runtime import configuration,bind_tenant,secret
from sentinelx.store import Store,canonical,CapacityExceeded
from sentinelx.api import create_app
from sentinelx.authentication import Credentials,create_account,login,password_matches,password_hash
from sentinelx.models import Account
from sentinelx.validation import corpus
from sentinelx.processing import process_pending


@pytest.fixture
def store(tmp_path):return Store('sqlite:///'+str(tmp_path/'production.db'))


def production_env(monkeypatch):
    for k,v in {'SX_ENV':'production','SX_TENANT_ID':'org-alpha','SX_ALLOWED_HOSTS':'alpha.example.test,api',
                'SX_PUBLIC_URL':'https://alpha.example.test','SX_BOOTSTRAP_TOKENS':'false',
                'SX_AUTH_GATEWAY':'oidc-proxy','SX_OIDC_ISSUER':'https://identity.example.test','SX_CHECKPOINT_KEY':'k'*40}.items():monkeypatch.setenv(k,v)


def test_production_rejects_unsafe_configuration(monkeypatch):
    production_env(monkeypatch)
    assert configuration('postgresql+psycopg://db/sx',{}).production
    for name,value in [('SX_TENANT_ID','local'),('SX_ALLOWED_HOSTS','*'),('SX_PUBLIC_URL','http://alpha.example.test'),
                       ('SX_BOOTSTRAP_TOKENS','true'),('SX_AUTH_GATEWAY','none'),('SX_CHECKPOINT_KEY','short'),('SX_PROCESSOR_ENABLED','false')]:
        with monkeypatch.context() as m:
            m.setenv(name,value)
            with pytest.raises(RuntimeError):configuration('postgresql+psycopg://db/sx',{})
    with pytest.raises(RuntimeError):configuration('sqlite:///test.db',{})
    with pytest.raises(RuntimeError):configuration('postgresql+psycopg://db/sx',{'admin':'x'*40})


def test_database_binding_and_separate_sessions(tmp_path,store):
    bind_tenant(store,'org-alpha');bind_tenant(store,'org-alpha')
    with pytest.raises(RuntimeError,match='different organization'):bind_tenant(store,'org-beta')
    other=Store('sqlite:///'+str(tmp_path/'beta.db'));bind_tenant(other,'org-beta')
    credentials=Credentials(username='operator',password='A-secure-local-test-password')
    create_account(store,credentials,'admin','test')
    token=login(store,credentials)['token']
    from sentinelx.authentication import resolve
    assert resolve(store,token) is not None
    assert resolve(other,token) is None
    assert store.verify()['valid'] and other.verify()['valid']


def test_capacity_is_atomic_and_duplicates_still_work(store):
    store.max_events=2;store.max_pending=1
    event=corpus()[0]['events'][0];raw=canonical(event)
    store.ingest(raw,'test')
    assert store.ingest(raw,'test')['duplicate']
    with pytest.raises(CapacityExceeded,match='backlog'):store.ingest(canonical({**event,'event_id':'second'}),'test')
    process_pending(store)
    store.ingest(canonical({**event,'event_id':'second'}),'test')
    with pytest.raises(CapacityExceeded,match='Evidence capacity'):store.ingest(canonical({**event,'event_id':'third'}),'test')
    assert store.verify()['evidence_count']==2


def test_host_validation_request_ids_and_readiness(store,monkeypatch):
    monkeypatch.setenv('SX_MAX_EVENTS','1');monkeypatch.setenv('SX_MAX_PENDING','1')
    tokens={r:r+'x'*40 for r in ('viewer','analyst','admin')}
    c=TestClient(create_app(store,tokens))
    assert c.get('/health',headers={'Host':'attacker.example'}).status_code==400
    response=c.get('/health');assert response.status_code==200 and len(response.headers['X-Request-ID'])==32
    assert c.get('/ready').status_code==200
    store.ingest(canonical(corpus()[0]['events'][0]),'test')
    assert c.get('/ready').status_code==503
    headers={'Authorization':'Bearer '+tokens['analyst']}
    event=corpus()[0]['events'][0]
    assert c.post('/api/v1/events',content=canonical(event),headers=headers).status_code==201
    rejected=c.post('/api/v1/events',json={**event,'event_id':'over-cap'},headers=headers)
    assert rejected.status_code==503 and rejected.headers['Retry-After']=='30'


def test_production_route_guards_and_sanitized_errors(store,monkeypatch):
    # Exercise production route policy in isolation; this is not a PostgreSQL deployment test.
    from sentinelx.runtime import Runtime
    import sentinelx.api as api
    monkeypatch.setattr(api,'configuration',lambda *args:Runtime(True,'org-alpha',('testserver',),100,10))
    tokens={r:r+'x'*40 for r in ('viewer','analyst','admin')}
    app=create_app(store,tokens)
    @app.get('/test-failure')
    def failure():raise RuntimeError('sensitive-database-detail')
    c=TestClient(app)
    headers={'Authorization':'Bearer '+tokens['admin']}
    assert c.get('/openapi.json').status_code==404
    for path in ('/api/v1/lab/runs','/api/v1/lab/extended'):
        assert c.post(path,headers=headers).status_code==403
    assert c.post('/api/v1/accounts?account_role=admin',headers=headers,json={'username':'another-admin','password':'Test-password-long-enough'}).status_code==403
    failure=c.get('/test-failure')
    assert failure.status_code==500 and 'sensitive' not in failure.text
    assert failure.json()['request_id']==failure.headers['X-Request-ID']


def test_legacy_password_upgrades_without_changing_password(store):
    credentials=Credentials(username='legacy',password='Legacy-password-for-test')
    salt=b'1'*16
    old=base64.b64encode(salt).decode()+':'+base64.b64encode(hashlib.scrypt(credentials.password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)).decode()
    with store.transaction() as (s,h):s.add(Account(username='legacy',role='admin',password_hash=old))
    assert login(store,credentials)
    with Session(store.engine) as s:
        upgraded=s.get(Account,'legacy').password_hash
        assert upgraded.startswith('scrypt$131072$8$1$') and password_matches(credentials.password,upgraded)
    assert not password_matches('wrong',upgraded)
    assert not password_matches('wrong','corrupt')


def test_secret_file_and_conflicting_sources(monkeypatch,tmp_path):
    p=tmp_path/'secret';p.write_text('secret-value\n')
    monkeypatch.setenv('SX_TEST_SECRET_FILE',str(p));assert secret('SX_TEST_SECRET')=='secret-value'
    monkeypatch.setenv('SX_TEST_SECRET','other')
    with pytest.raises(RuntimeError):secret('SX_TEST_SECRET')

@pytest.mark.parametrize('kind',['dataset','context','model','experiment'])
def test_unbound_research_database_cannot_be_adopted(store,kind):
    from sentinelx.context import save_artifact
    save_artifact(store,kind,{'name':'prior organization material'},'test')
    with pytest.raises(RuntimeError,match='research artifacts'):bind_tenant(store,'org-beta')
    assert store.verify()['valid']
