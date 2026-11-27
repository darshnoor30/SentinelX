from pydantic import BaseModel, Field
from typing import Literal
from .models import Artifact
from .store import digest, now

TRANSITIONS = {"triage": {"investigation"}, "investigation": {"containment", "closed"}, "containment": {"eradication"},
               "eradication": {"recovery"}, "recovery": {"lessons_learned"}, "lessons_learned": {"closed"}, "closed": set()}


class Transition(BaseModel):
    status: Literal["investigation", "containment", "eradication", "recovery", "lessons_learned", "closed"]
    reason: str = Field(min_length=10, max_length=2000)


def transition(store, iid, change, actor):
    aid = "workflow:" + iid
    with store.transaction() as (session, head):
        existing = session.get(Artifact, aid)
        old = existing.payload if existing else {"status": "triage", "history": []}
        if change.status not in TRANSITIONS[old["status"]]:
            raise ValueError("Invalid lifecycle transition")
        payload = {"incident_id": iid, "status": change.status, "mode": "dry-run", "history": old["history"] + [
            {"from": old["status"], "to": change.status, "actor": str(actor), "reason": change.reason, "time": now()}]}
        session.merge(Artifact(id=aid, kind="workflow", payload=payload))
        store.audit(session, head, "artifact_saved", actor, {"id": aid, "kind": "workflow", "sha256": digest(payload)})
    return payload
