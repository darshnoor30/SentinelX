"""Durable batch processing: evidence is the queue; an audited cursor acknowledges it.

The ledger transaction serializes processors across supported database connections.
A failed transaction advances neither the cursor nor incident projections. Full
history replay remains deliberate for late-arriving telemetry; this is not a
streaming engine and the bounded replay cost is measured separately.
"""
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from .models import Artifact, Evidence, Incident, Rule
from .store import digest, now
from .lab import BASELINE
from .rules import catalog, detect_all
from .detection import investigate

CURSOR = 'processor:production'
ASSESSMENT_VERSION = '0.5-evidence-boundaries'


def fingerprint(rule, enabled):
    return digest([rule.model_dump(),sorted(enabled),catalog(),ASSESSMENT_VERSION])


def settings(session):
    active = session.get(Artifact, 'active:SX-AUTH-001')
    excluded = session.get(Artifact, 'rule-settings')
    rule = Rule.model_validate(active.payload['config']) if active else BASELINE
    disabled = set(excluded.payload['disabled']) if excluded else set()
    return rule, {r['id'] for r in catalog()} - disabled


def status_in_session(session):
    row = session.get(Artifact, CURSOR)
    cursor = row.payload.get('through_sequence', 0) if row else 0
    rule, enabled = settings(session)
    configuration_hash = fingerprint(rule,enabled)
    pending = session.scalar(select(func.count()).select_from(Evidence).where(
        Evidence.namespace == 'production', Evidence.audit_sequence > cursor))
    return {'pending_events': pending, 'through_sequence': cursor,
            'configuration_pending': not row or row.payload['configuration_sha256'] != configuration_hash,
            'last_completed_at': row.payload.get('completed_at') if row else None,
            'mode': 'durable batch replay'}


def status(store):
    with Session(store.engine) as session:
        return status_in_session(session)


def process_pending(store, actor='system:processor', force=False):
    with store.transaction() as (session, head):
        pending = status_in_session(session)
        if not force and not pending['pending_events'] and not pending['configuration_pending']:
            return {'changed_incident_ids': [], 'processed_events': 0, **pending}
        if not store.verify_snapshot(session, head)['valid']:
            raise ValueError('Evidence integrity verification failed')
        rule, enabled = settings(session)
        rows = session.scalars(select(Evidence).where(Evidence.namespace == 'production')
            .order_by(Evidence.timestamp, Evidence.id)).all()
        events = [{**r.envelope['event'], 'evidence_id': r.id, 'simulated': r.envelope['simulated']} for r in rows]
        changed = []
        for finding in detect_all(events, rule):
            if finding['rule']['id'] not in enabled:
                continue
            assessment = investigate(finding, events)
            previous = session.get(Incident, assessment['id'])
            if previous and digest(previous.assessment) == digest(assessment):
                continue
            session.merge(Incident(id=assessment['id'], namespace='production', assessment=assessment))
            store.audit(session, head, 'investigation', actor,
                        {'id': assessment['id'], 'assessment_sha256': digest(assessment)})
            changed.append(assessment['id'])
        payload = {'through_sequence': max((r.audit_sequence for r in rows), default=0),
                   'configuration_sha256': fingerprint(rule,enabled),
                   'completed_at': now()}
        session.merge(Artifact(id=CURSOR, kind='processor', payload=payload))
        store.audit(session, head, 'artifact_saved', actor,
                    {'id': CURSOR, 'kind': 'processor', 'sha256': digest(payload)})
        return {'changed_incident_ids': changed, 'processed_events': pending['pending_events'],
                'pending_events': 0, **payload}
