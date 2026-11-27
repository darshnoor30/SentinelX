from sqlalchemy.orm import Session
from .models import Artifact, Rule, RuleVersion, Audit
from .lab import BASELINE
from .store import digest, now
from .rules import catalog


def active_rule(store):
    with Session(store.engine) as session:
        row=session.get(Artifact,'active:SX-AUTH-001')
        return Rule.model_validate(row.payload['config']) if row else BASELINE


def enabled_rules(store):
    with Session(store.engine) as session:
        row=session.get(Artifact,'rule-settings')
        disabled=set(row.payload['disabled']) if row else set()
        return {r['id'] for r in catalog()}-disabled


def activate(store, version, actor, reason):
    from sqlalchemy import select
    with store.transaction() as (session,head):
        candidate=session.get(RuleVersion,version)
        if not candidate:
            raise ValueError('Candidate version not found')
        if not candidate.report['promotion_allowed']:
            raise ValueError('Candidate failed regression; promotion is blocked')
        submitted=next((a.payload['actor'] for a in session.scalars(select(Audit).order_by(Audit.sequence.desc()))
                        if a.payload['kind']=='rule_regression' and a.payload['data']['rule']['version']==version),None)
        if not submitted or submitted==str(actor):
            raise ValueError('A different administrator must approve rule activation')
        payload={'config':candidate.config,'approved_by':str(actor),'reason':reason,'activated_at':now()}
        session.merge(Artifact(id='active:SX-AUTH-001',kind='active-rule',payload=payload))
        store.audit(session,head,'artifact_saved',actor,{'id':'active:SX-AUTH-001','kind':'active-rule','sha256':digest(payload)})
        return payload
