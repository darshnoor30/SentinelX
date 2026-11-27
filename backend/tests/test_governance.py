import pytest
from fastapi.testclient import TestClient
from sentinelx.store import Store,canonical
from sentinelx.api import create_app
from sentinelx.authentication import Credentials,create_account
from sentinelx.governance import active_rule,enabled_rules


def test_rule_activation_requires_passing_regression_and_independent_approver(tmp_path):
    store=Store('sqlite:///'+str(tmp_path/'governance.db'))
    tokens={r:r+'x'*40 for r in ('viewer','analyst','admin')}
    client=TestClient(create_app(store,tokens))
    headers={'Authorization':'Bearer '+tokens['admin']}
    for version,threshold in [('1.1.0',5),('1.2.0',7)]:
        assert client.post('/api/v1/rules/candidates',json={'version':version,'threshold':threshold,'window_seconds':60},headers=headers).status_code==200
    reason={'reason':'Independent review of recorded regression evidence'}
    assert client.post('/api/v1/rules/1.1.0/activate',json=reason,headers=headers).status_code==409
    create_account(store,Credentials(username='reviewer',password='independent-review-password'),'admin','local')
    token=client.post('/api/v1/auth/login',json={'username':'reviewer','password':'independent-review-password'}).json()['token']
    reviewer={'Authorization':'Bearer '+token}
    assert client.post('/api/v1/rules/1.2.0/activate',json=reason,headers=reviewer).status_code==409
    assert client.post('/api/v1/rules/1.1.0/activate',json=reason,headers=reviewer).status_code==200
    assert active_rule(store).version=='1.1.0'
    assert client.post('/api/v1/rules/settings',json={'disabled':['SX-END-001'],'reason':'Temporarily disabled during controlled maintenance'},headers=reviewer).status_code==200
    assert 'SX-END-001' not in enabled_rules(store)
    assert store.verify()['valid']


def test_bootstrap_can_be_disabled_and_login_throttled(tmp_path,monkeypatch):
    store=Store('sqlite:///'+str(tmp_path/'accounts.db'))
    monkeypatch.setenv('SX_BOOTSTRAP_TOKENS','false')
    with pytest.raises(RuntimeError):create_app(store)
    create_account(store,Credentials(username='operator',password='long-secure-test-password'),'admin','local')
    client=TestClient(create_app(store))
    for _ in range(5):
        assert client.post('/api/v1/auth/login',json={'username':'operator','password':'wrong-test-password'}).status_code==401
    assert client.post('/api/v1/auth/login',json={'username':'operator','password':'long-secure-test-password'}).status_code==429
