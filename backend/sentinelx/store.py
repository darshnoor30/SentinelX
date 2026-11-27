import base64
import hashlib
import json
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import create_engine, select, event
from sqlalchemy.orm import Session
from .models import Base, SchemaVersion, Head, Audit, Evidence, EventInput, Artifact, Incident, Run, RuleVersion


def canonical(value):
    """Versioned Python JSON encoding, not RFC 8785/JCS."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


class CapacityExceeded(Exception):
    pass


class Store:
    def __init__(self, url):
        self.engine = create_engine(url, **({"connect_args": {"check_same_thread": False}} if url.startswith("sqlite") else {}))
        self.lock = threading.RLock()
        self.max_events = None
        self.max_pending = None
        if url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def sqlite_fk(connection, _):
                connection.execute("PRAGMA foreign_keys=ON")
        from .migrations import migrate
        migrate(self.engine)

    @contextmanager
    def transaction(self):
        with self.lock, Session(self.engine) as session, session.begin():
            if self.engine.dialect.name == "sqlite":
                session.connection().exec_driver_sql("BEGIN IMMEDIATE")
            head = session.scalar(select(Head).where(Head.id == 1).with_for_update())
            yield session, head

    def audit(self, session, head, kind, actor, data):
        payload = {"encoding": "sx-json-v1", "time": now(), "kind": kind, "actor": actor, "data": data}
        seq = head.sequence + 1
        hashed = digest({"sequence": seq, "previous": head.digest, "payload": payload})
        session.add(Audit(sequence=seq, payload=payload, previous=head.digest, digest=hashed))
        head.sequence, head.digest = seq, hashed
        session.flush()
        return seq

    def ingest(self, raw, actor, namespace="production", simulated=False, adapter=None):
        raw_hash = hashlib.sha256(raw).hexdigest()
        try:
            if len(raw) > 65536:
                raise ValueError("event exceeds 64 KiB")
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate JSON key")
                    result[key] = value
                return result
            parsed = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
            if adapter:
                from .adapters import ADAPTERS
                parsed = ADAPTERS[adapter](parsed)
            normalized = EventInput.model_validate(parsed).model_dump(mode="json")
            canonical(normalized)
        except (ValueError, UnicodeError, RecursionError, KeyError, TypeError) as exc:
            with self.transaction() as (session, head):
                self.audit(session, head, "ingest_rejected", actor, {"raw_sha256": raw_hash, "size": len(raw), "reason": type(exc).__name__})
            raise ValueError("Invalid event: check schema, size, timezone and JSON encoding") from None
        key = digest([namespace, normalized["source"], normalized["event_id"]])
        conflict = False
        with self.transaction() as (session, head):
            existing = session.scalar(select(Evidence).where(Evidence.source_key == key))
            if existing:
                if existing.envelope["raw_sha256"] == raw_hash:
                    self.audit(session, head, "ingest_duplicate", actor, {"evidence_id": existing.id})
                    return {"id": existing.id, "duplicate": True}
                self.audit(session, head, "ingest_conflict", actor, {"evidence_id": existing.id, "raw_sha256": raw_hash})
                conflict = True
            else:
                if self.max_events is not None:
                    from sqlalchemy import func
                    total=session.scalar(select(func.count()).select_from(Evidence))
                    if total >= self.max_events:
                        raise CapacityExceeded('Evidence capacity reached; operator intervention required')
                    cursor=session.get(Artifact,'processor:production')
                    through=cursor.payload['through_sequence'] if cursor else 0
                    pending=session.scalar(select(func.count()).select_from(Evidence).where(Evidence.namespace=='production',Evidence.audit_sequence>through))
                    if namespace=='production' and pending >= self.max_pending:
                        raise CapacityExceeded('Analysis backlog capacity reached; retry later')
                eid = uuid4().hex
                envelope = {"encoding": "sx-json-v1", "id": eid, "namespace": namespace, "event": normalized,
                            "raw_sha256": raw_hash, "received_at": now(), "collector": actor, "simulated": simulated, "adapter": adapter or "normalized-v1"}
                hashed = digest(envelope)
                sequence = self.audit(session, head, "evidence_ingested", actor, {"id": eid, "sha256": hashed})
                session.add(Evidence(id=eid, source_key=key, namespace=namespace, timestamp=normalized["timestamp"],
                                     user=normalized["user"] or "", asset=normalized["asset_id"], raw_b64=base64.b64encode(raw).decode(),
                                     envelope=envelope, digest=hashed, audit_sequence=sequence))
        if conflict:
            raise FileExistsError("Event identifier already exists with different raw bytes")
        return {"id": eid, "duplicate": False}

    def events(self, namespace):
        with Session(self.engine) as session:
            rows = session.scalars(select(Evidence).where(Evidence.namespace == namespace).order_by(Evidence.timestamp, Evidence.id)).all()
            return [{**row.envelope["event"], "evidence_id": row.id, "simulated": row.envelope["simulated"]} for row in rows]

    def verify(self, checkpoint=None):
        # Serialized snapshot prevents ingestion from causing spurious mismatches.
        with self.transaction() as (session, head):
            return self.verify_snapshot(session, head, checkpoint)

    def verify_snapshot(self, session, head, checkpoint=None):
        errors, previous, seq = [], "0" * 64, 0
        audits = session.scalars(select(Audit).order_by(Audit.sequence)).all()
        indexed = {a.sequence: a for a in audits}
        for record in audits:
            seq += 1
            expected = digest({"sequence": record.sequence, "previous": previous, "payload": record.payload})
            if record.sequence != seq or record.previous != previous or record.digest != expected:
                errors.append(f"audit:{record.sequence}")
            previous = record.digest
        if head.sequence != seq or head.digest != previous:
            errors.append("ledger_head")
        rows = session.scalars(select(Evidence)).all()
        ids = {r.id for r in rows}
        for row in rows:
            envelope = row.envelope
            ev = envelope["event"]
            try:
                raw_ok = hashlib.sha256(base64.b64decode(row.raw_b64, validate=True)).hexdigest() == envelope["raw_sha256"]
            except ValueError:
                raw_ok = False
            audit = indexed.get(row.audit_sequence)
            if (not raw_ok or digest(envelope) != row.digest or not audit or
                audit.payload["kind"] != "evidence_ingested" or audit.payload["data"] != {"id": row.id, "sha256": row.digest} or
                row.namespace != envelope["namespace"] or row.id != envelope["id"] or
                row.timestamp != ev["timestamp"] or row.user != (ev["user"] or "") or row.asset != ev["asset_id"] or
                row.source_key != digest([row.namespace, ev["source"], ev["event_id"]])):
                errors.append(f"evidence:{row.id}")
        for audit in audits:
            if audit.payload["kind"] == "evidence_ingested" and audit.payload["data"]["id"] not in ids:
                errors.append(f"missing_evidence:{audit.sequence}")
        # Verify all persisted investigative projections against the latest audit commitment.
        commitments = {}
        for audit in audits:
            kind, data = audit.payload["kind"], audit.payload["data"]
            if kind in {"incident_created", "investigation"}:
                commitments[("incident", data["id"])] = data["assessment_sha256"]
            elif kind == "lab_completed":
                commitments[("run", data["run_id"])] = data["report_sha256"]
            elif kind == "rule_regression":
                commitments[("rule", data["rule"]["version"])] = digest({"config": data["rule"], "report_hash": data["report_sha256"]})
            elif kind == "artifact_saved":
                commitments[("artifact", data["id"])] = digest({"kind": data["kind"], "payload_hash": data["sha256"]})
        projections = {}
        for row in session.scalars(select(Incident)):
            projections[("incident", row.id)] = digest(row.assessment)
        for row in session.scalars(select(Run)):
            projections[("run", row.id)] = digest(row.report)
        for row in session.scalars(select(RuleVersion)):
            projections[("rule", row.version)] = digest({"config": row.config, "report_hash": digest(row.report)})
        for row in session.scalars(select(Artifact)):
            projections[("artifact", row.id)] = digest({"kind": row.kind, "payload_hash": digest(row.payload)})
        for key in commitments.keys() | projections.keys():
            if commitments.get(key) != projections.get(key):
                errors.append(":".join(key))
        if checkpoint:
            anchor = indexed.get(checkpoint["sequence"])
            if not anchor or anchor.digest != checkpoint["digest"]:
                errors.append("external_checkpoint")
        from .datasets import verify_snapshot as verify_datasets
        errors.extend(verify_datasets(session,audits))
        return {"valid": not errors, "errors": errors, "evidence_count": len(rows),
                "checkpoint": {"sequence": head.sequence, "digest": head.digest}}
