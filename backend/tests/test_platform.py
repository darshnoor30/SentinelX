import base64
import copy
import json
import pytest
from fastapi.testclient import TestClient
from sentinelx.api import create_app
from sentinelx.store import Store, canonical
from sentinelx.validation import corpus, benchmark, run_extended
from sentinelx.rules import detect_all
from sentinelx.lab import BASELINE
from sentinelx.context import enrich_assessment, ContextInput
from sentinelx.detection import investigate, answer
from sentinelx.models import Incident, Artifact, Evidence
from sentinelx.intelligence import Indicator, enrich


@pytest.fixture
def store(tmp_path):
    return Store("sqlite:///" + str(tmp_path / "platform.db"))


@pytest.mark.parametrize("case", corpus(), ids=lambda c: c["name"])
def test_extended_truth(case):
    events = [{**e, "evidence_id": e["event_id"]} for e in case["events"]]
    findings = detect_all(events, BASELINE)
    assert sorted({f["rule"]["id"] for f in findings}) == case["expected_rules"]
    assert all(set(f["evidence"]) <= {e["evidence_id"] for e in events} for f in findings)


def test_duplicate_replay_does_not_manufacture_threshold():
    one = {**corpus()[0]["events"][0], "evidence_id": "one"}
    assert detect_all([one] * 20, BASELINE) == []


def test_complete_extended_pipeline(store):
    result = run_extended(store, "named-analyst")
    assert result["all_passed"] and result["benchmark"]["all_passed"]
    assert store.verify()["valid"]
    with store.transaction() as (session, _):
        row = session.get(Incident, result["results"][0]["incident_ids"][0])
        row.assessment = {**row.assessment, "conclusion": "forged"}
    assert not store.verify()["valid"]


def test_independent_context_changes_hypotheses_only_in_scope():
    events = [{**e, "evidence_id": e["event_id"]} for e in corpus()[0]["events"]]
    finding = detect_all(events, BASELINE)[0]
    context = {"id": "ticket-1", "kind": "authorized_test", "reference": "CHG-12345", "user": "alex", "asset_id": "lab-host",
               "start": "2026-02-01T00:00:00+00:00", "end": "2026-02-01T01:00:00+00:00", "outcome": "approved", "reason": "Approved controlled security exercise"}
    approved = enrich_assessment(investigate(finding, events), [context])
    assert "supported" in approved["hypotheses"][1]["assessment"]
    assert approved["hypotheses"][1]["supports"][-1]["context_ids"] == ["ticket-1"]
    unrelated = enrich_assessment(investigate(finding, events), [{**context, "user": "someone-else"}])
    assert unrelated["context"] == []
    partial = enrich_assessment(investigate(finding, events), [{**context, "end": "2026-02-01T00:00:01+00:00"}])
    assert partial["context"] == []
    with pytest.raises(ValueError):
        ContextInput.model_validate({k: v for k, v in {**context, "outcome": "passed"}.items() if k != "id"})


def test_question_specific_answers():
    events = [{**e, "evidence_id": e["event_id"]} for e in corpus()[0]["events"]]
    incident = investigate(detect_all(events, BASELINE)[0], events)
    assert answer(incident, "Why this risk score?")["focus"] == "risk"
    assert answer(incident, "What happened?")["focus"] == "timeline"
    assert answer(incident, "Could it be legitimate testing?")["focus"] == "hypotheses"


def test_individual_sessions_and_two_person_response(store):
    tokens = {r: r + "z" * 40 for r in ("viewer", "analyst", "admin")}
    client = TestClient(create_app(store, tokens))
    admin = {"Authorization": "Bearer " + tokens["admin"]}
    for name in ("alice", "bob"):
        assert client.post("/api/v1/accounts?account_role=admin", headers=admin, json={"username": name, "password": "long-test-password-123!"}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"username": "alice", "password": "incorrect-password"}).status_code == 401
    result = client.post("/api/v1/auth/login", json={"username": "alice", "password": "long-test-password-123!"}).json()
    alice = {"Authorization": "Bearer " + result["token"]}
    bob_token = client.post("/api/v1/auth/login", json={"username": "bob", "password": "long-test-password-123!"}).json()["token"]
    bob = {"Authorization": "Bearer " + bob_token}
    assert client.get("/api/v1/overview", headers=alice).json()["identity"] == "alice"
    run = client.post("/api/v1/lab/runs", headers=alice).json()
    iid = run["results"][0]["incident_ids"][0]
    preview = client.post(f"/api/v1/incidents/{iid}/response-preview", headers=alice).json()
    assert client.post(f"/api/v1/responses/{preview['id']}/approve", headers=alice).status_code == 409
    approved = client.post(f"/api/v1/responses/{preview['id']}/approve", headers=bob).json()
    assert approved["executed"] is False and approved["approved_by"] == "bob"
    assert client.post(f"/api/v1/incidents/{iid}/workflow", headers=alice, json={"status": "recovery", "reason": "Attempt illegal skip"}).status_code == 409
    assert client.post(f"/api/v1/incidents/{iid}/workflow", headers=alice, json={"status": "investigation", "reason": "Inspect session evidence"}).status_code == 200
    assert client.post("/api/v1/auth/logout", headers=alice).status_code == 200
    assert client.get("/api/v1/overview", headers=alice).status_code == 401
    assert client.post("/api/v1/accounts/bob/disable", headers=admin).status_code == 200
    assert client.get("/api/v1/overview", headers=bob).status_code == 401
    assert store.verify()["valid"]


def test_windows_adapter_retains_exact_source_bytes(store):
    raw = canonical({"System": {"EventID": 4625, "EventRecordID": 900, "Computer": "dc1", "TimeCreated": {"SystemTime": "2026-02-01T00:00:00Z"}},
                     "EventData": {"TargetUserName": "alex", "IpAddress": "192.0.2.41", "LogonType": 3}})
    eid = store.ingest(raw, "collector", adapter="windows-security")["id"]
    with store.transaction() as (session, _):
        row = session.get(Evidence, eid)
        assert base64.b64decode(row.raw_b64) == raw
        assert row.envelope["adapter"] == "windows-security"
        assert row.envelope["event"]["action"] == "login_failed"
    assert store.verify()["valid"]


def test_cloudtrail_adapter_and_rejection(store):
    raw = {"eventID": "cloud-1", "eventTime": "2026-02-01T00:00:00Z", "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
           "responseElements": {"ConsoleLogin": "Success"}, "userIdentity": {"arn": "arn:aws:iam::123456789012:user/alex"},
           "sourceIPAddress": "192.0.2.41", "recipientAccountId": "123456789012"}
    store.ingest(canonical(raw), "collector", adapter="cloudtrail-console")
    assert store.events("production")[0]["action"] == "login_success"
    with pytest.raises(ValueError):
        store.ingest(canonical({**raw, "eventName": "DeleteTrail"}), "collector", adapter="cloudtrail-console")


def test_expired_intelligence_is_not_usable():
    indicator = Indicator(indicator_type="ip", value="192.0.2.41", source="Analyst-imported test feed", reputation="suspicious", confidence=50,
                          first_seen="2025-01-01T00:00:00Z", last_seen="2025-01-02T00:00:00Z", expires_at="2025-01-03T00:00:00Z")
    result = enrich({"timeline": [{"source_ip": "192.0.2.41", "evidence_id": "ev-1"}]}, [indicator.model_dump(mode="json")])
    assert result["intelligence"][0]["expired"]
    assert not result["intelligence"][0]["usable"]
