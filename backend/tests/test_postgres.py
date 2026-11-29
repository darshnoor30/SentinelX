"""Runs in CI against a dedicated PostgreSQL service; never touches a user schema."""
import os
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sentinelx.store import Store, canonical
from sentinelx.lab import scenarios


@pytest.mark.skipif(not os.environ.get('SX_POSTGRES_TEST_URL'),reason='Dedicated PostgreSQL test service is not configured')
def test_postgres_concurrency_and_migration():
    base=make_url(os.environ['SX_POSTGRES_TEST_URL'])
    schema='sx_test_'+uuid4().hex
    engine=create_engine(base)
    with engine.begin() as connection:
        connection.execute(text('CREATE SCHEMA '+schema))
    store=None
    try:
        url=base.update_query_dict({'options':'-csearch_path='+schema})
        store=Store(url.render_as_string(hide_password=False))
        from sentinelx.runtime import bind_tenant
        bind_tenant(store, 'org-alpha')
        bind_tenant(store, 'org-alpha')
        with pytest.raises(RuntimeError, match='different organization'):
            bind_tenant(store, 'org-beta')
        source=scenarios()[0]['events'][0]
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda i:store.ingest(canonical({**source,'event_id':str(i)}),'postgres-test'),range(32)))
        assert store.verify()['valid']
        assert store.verify()['evidence_count']==32
        from sentinelx.processing import process_pending, status
        assert process_pending(store)['processed_events']==32
        assert status(store)['pending_events']==0
        assert process_pending(store)['changed_incident_ids']==[]
        assert store.verify()['valid']
    finally:
        if store:store.engine.dispose()
        with engine.begin() as connection:
            connection.execute(text('DROP SCHEMA '+schema+' CASCADE'))
        engine.dispose()
