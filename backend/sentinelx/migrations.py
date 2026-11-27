"""Versioned additive schema migrations for supported databases.

No destructive downgrades: restore a verified backup instead. Revisions execute
under a database write/advisory lock before application requests are accepted.
"""
from sqlalchemy import select, insert, update
from .models import Base, SchemaVersion, Head, Artifact, Account, LoginSession, DatasetFile, DatasetRecord

CURRENT_REVISION = 3


def migrate(engine):
    with engine.begin() as connection:
        if engine.dialect.name == "postgresql":
            connection.exec_driver_sql("SELECT pg_advisory_xact_lock(71509241)")
        elif engine.dialect.name == "sqlite":
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        SchemaVersion.__table__.create(connection, checkfirst=True)
        version = connection.scalar(select(SchemaVersion.version).where(SchemaVersion.id == 1))
        if version is not None and version not in {1, 2, 3}:
            raise RuntimeError("Unsupported database revision; no changes applied")
        if version is None:
            original = [t for t in Base.metadata.sorted_tables if t.name not in {"artifacts", "accounts", "login_sessions", "dataset_files", "dataset_records"}]
            Base.metadata.create_all(connection, tables=original)
            connection.execute(insert(SchemaVersion).values(id=1, version=1))
            connection.execute(insert(Head).values(id=1, sequence=0, digest="0" * 64))
            version = 1
        if version == 1:
            for table in (Artifact.__table__, Account.__table__, LoginSession.__table__):
                table.create(connection, checkfirst=True)
            connection.execute(update(SchemaVersion).where(SchemaVersion.id == 1).values(version=2))
            version=2
        if version==2:
            for table in (DatasetFile.__table__,DatasetRecord.__table__):table.create(connection,checkfirst=True)
            connection.execute(update(SchemaVersion).where(SchemaVersion.id==1).values(version=3))
