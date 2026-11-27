import pytest
from sqlalchemy import create_engine, select, insert
from sqlalchemy.orm import Session
from sentinelx.models import SchemaVersion, Head, Base, Evidence
from sentinelx.store import Store, canonical
from sentinelx.lab import scenarios


def test_migration_preserves_existing_evidence(tmp_path):
    url='sqlite:///'+str(tmp_path/'upgrade.db')
    engine=create_engine(url)
    Base.metadata.create_all(engine,tables=[t for t in Base.metadata.sorted_tables if t.name not in {'artifacts','accounts','login_sessions'}])
    with engine.begin() as c:
        c.execute(insert(SchemaVersion).values(id=1,version=1))
        c.execute(insert(Head).values(id=1,sequence=0,digest='0'*64))
    upgraded=Store(url)
    eid=upgraded.ingest(canonical(scenarios()[0]['events'][0]),'tester')['id']
    reopened=Store(url)
    with Session(reopened.engine) as session:
        assert session.get(SchemaVersion,1).version==3
        assert session.get(Evidence,eid)
    assert reopened.verify()['valid']


def test_future_schema_refused(tmp_path):
    url='sqlite:///'+str(tmp_path/'future.db')
    engine=create_engine(url)
    SchemaVersion.__table__.create(engine)
    with engine.begin() as c:
        c.execute(insert(SchemaVersion).values(id=1,version=999))
    with pytest.raises(RuntimeError):
        Store(url)
