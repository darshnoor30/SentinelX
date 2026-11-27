"""Analyst-sourced context is separate from collector-controlled metadata."""
from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, AwareDatetime, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session
from .models import Artifact
from .store import digest, now


class ContextInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["authorized_test", "user_confirmation", "mfa_result"]
    reference: str = Field(min_length=5, max_length=500)
    user: str = Field(min_length=1, max_length=128)
    asset_id: str = Field(min_length=1, max_length=128)
    start: AwareDatetime
    end: AwareDatetime
    outcome: Literal["approved", "denied", "recognized", "unrecognized", "passed", "failed"]
    reason: str = Field(min_length=10, max_length=2000)

    @model_validator(mode="after")
    def valid(self):
        allowed = {"authorized_test": {"approved", "denied"}, "user_confirmation": {"recognized", "unrecognized"}, "mfa_result": {"passed", "failed"}}
        if self.end < self.start or self.outcome not in allowed[self.kind]:
            raise ValueError("Invalid context window or outcome")
        return self


def save_artifact(store, kind, payload, actor, aid=None):
    from uuid import uuid4
    aid = aid or uuid4().hex
    with store.transaction() as (session, head):
        session.merge(Artifact(id=aid, kind=kind, payload=payload))
        store.audit(session, head, "artifact_saved", actor, {"id": aid, "kind": kind, "sha256": digest(payload)})
    return {"id": aid, **payload}


def artifacts(store, kind):
    with Session(store.engine) as session:
        return [{"id": r.id, **r.payload} for r in session.scalars(select(Artifact).where(Artifact.kind == kind))]


def applicable(contexts, timeline):
    result = []
    for item in contexts:
        start, end = datetime.fromisoformat(item["start"]), datetime.fromisoformat(item["end"])
        relevant = [e for e in timeline if e["user"] == item["user"] and e["asset_id"] == item["asset_id"]]
        # Context must cover every event it is used to explain; partial authorization is insufficient.
        if relevant and len(relevant) == len(timeline) and all(start <= datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")) <= end for e in relevant):
            result.append(item)
    return result


def enrich_assessment(assessment, contexts):
    matched = applicable(contexts, assessment["timeline"])
    assessment["context"] = matched
    for hypothesis in assessment["hypotheses"]:
        hypothesis["assessment"] = "unresolved"
    malicious, testing, error = assessment["hypotheses"]
    for item in matched:
        fact = {"fact": f"Analyst-attested {item['kind']}: {item['outcome']} ({item['reference']})", "evidence": [], "context_ids": [item["id"]]}
        if item["kind"] == "authorized_test":
            if item["outcome"] == "approved":
                testing["supports"].append(fact)
                malicious["weakens"].append(fact)
                testing["assessment"] = "supported by analyst-attested authorization"
                testing["missing"] = ["Independent confirmation that observed actions stayed within approved methods"]
            else:
                testing["weakens"].append(fact)
                testing["assessment"] = "contradicted by authorization review"
        elif item["kind"] == "user_confirmation":
            if item["outcome"] == "recognized":
                error["supports"].append(fact)
                malicious["weakens"].append(fact)
            else:
                error["weakens"].append(fact)
                malicious["supports"].append(fact)
        elif item["kind"] == "mfa_result":
            (malicious["weakens"] if item["outcome"] == "passed" else malicious["supports"]).append(fact)
    assessment["context_limitations"] = "Analyst attestations are authenticated statements, not cryptographic proof of external authorization. Contradictory statements remain visible. MFA success does not rule out compromise."
    return assessment
