"""Deterministic detection, correlation and competing explanations. No probability claims."""
from collections import defaultdict
from datetime import datetime
from .store import digest

RULE_METADATA = {
    "name": "Repeated authentication failures", "severity": "high", "confidence": "heuristic",
    "description": "Threshold of failures from one IP to one account and asset within an event-time window",
    "technique": "T1110", "technique_source": "https://attack.mitre.org/techniques/T1110/",
    "required_telemetry": ["authentication", "timestamp", "source_ip", "user", "asset_id"],
    "false_positive_considerations": ["Authorized testing", "Stale credentials", "User error", "Shared egress IP"],
    "guidance": ["Check identity-provider MFA and session records", "Verify testing authorization independently", "Contact the account owner"],
    "response": "Preview session revocation and credential reset only after analyst verification; no execution integration",
}


def seconds(event):
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp()


def detect(events, rule):
    grouped = defaultdict(list)
    for ev in events:
        if ev['action'] != 'login_failed' or not ev.get('source_ip') or not ev.get('user'):
            continue
        grouped[(ev["source_ip"], ev["user"], ev["asset_id"])].append(ev)
    findings = []
    for entity, stream in sorted(grouped.items()):
        window, last_alert = [], None
        for ev in sorted(stream, key=lambda x: (seconds(x), x["event_id"])):
            time = seconds(ev)
            window = [x for x in window if time - seconds(x) <= rule.window_seconds]
            if ev["action"] != "login_failed":
                continue
            window.append(ev)
            if len(window) >= rule.threshold and (last_alert is None or time - last_alert > rule.window_seconds):
                ids = [x["evidence_id"] for x in window]
                findings.append({"id": digest([rule.model_dump(), ids]), "rule": rule.model_dump(), **RULE_METADATA,
                                 "entities": {"ip": entity[0], "user": entity[1], "asset": entity[2]},
                                 "evidence": ids, "first_event_at": window[0]["timestamp"], "detected_event_at": ev["timestamp"],
                                 "event_time_latency_seconds": time - seconds(window[0])})
                last_alert = time
    return findings


def investigate(finding, events):
    by_id = {e["evidence_id"]: e for e in events}
    failures = [by_id[eid] for eid in finding["evidence"]]
    last = max(seconds(e) for e in failures)
    entity = finding["entities"]
    successes = [e for e in events if finding["rule"]["id"] == "SX-AUTH-001" and e["action"] == "login_success" and
                 (e["source_ip"], e["user"], e["asset_id"]) == (entity["ip"], entity["user"], entity["asset"]) and
                 0 < seconds(e) - last <= 300]
    related = sorted(failures + successes, key=seconds)
    refs = [e["evidence_id"] for e in related]
    claims = [e["evidence_id"] for e in related if e.get("metadata", {}).get("testing_claim")]
    success_refs = [e["evidence_id"] for e in successes]
    hypotheses = [
        {"name": "Malicious login attempt" if finding["rule"]["id"].startswith("SX-AUTH") else "Malicious activity", "supports": [{"fact": finding["description"], "evidence": finding["evidence"]}],
         "weakens": [{"fact": "Telemetry claims a test; independently unverified", "evidence": claims}] if claims else [],
         "missing": ["Actor intent", "MFA/session evidence", "Account owner confirmation"]},
        {"name": "Authorized testing", "supports": [{"fact": "Untrusted testing claim in telemetry", "evidence": claims}] if claims else [],
         "weakens": [], "missing": ["Independently approved test ticket", "Authorized time window and scope"]},
        {"name": "Legitimate user error" if finding["rule"]["id"].startswith("SX-AUTH") else "Legitimate administration or application behavior", "supports": [{"fact": "Success after retries is consistent with user error, but also compromise", "evidence": success_refs}] if successes else [],
         "weakens": [{"fact": "The observed behavior meets the documented rule conditions", "evidence": finding["evidence"]}],
         "missing": ["Activity owner confirmation", "Approved configuration or change record"]},
    ]
    factors = [{"name": "Behavioral rule matched", "points": 40, "evidence": finding["evidence"]}]
    if successes:
        factors.append({"name": "Same-entity success within five minutes", "points": 20, "evidence": success_refs})
    result = {"id": finding["id"], "finding": finding, "timeline": related, "hypotheses": hypotheses,
            "conclusion": "INFERRED: " + finding["name"] + "; intent and authorization remain UNKNOWN",
            "risk": {"score": sum(x["points"] for x in factors), "scale": "0–100 experimental triage index", "factors": factors,
                     "formula": "40 for behavioral match + 20 for subsequent same-entity success; not a probability or validated risk model",
                     "missing": ["Asset criticality", "User privilege", "Verified intelligence", "MFA results"]},
            "graph": {"nodes": [], "edges": []},
            "attack_dna": {"credential_activity": {"status": "OBSERVED", "event_count": len(related), "evidence": refs},
                           "execution": {"status": "UNKNOWN"}, "persistence": {"status": "UNKNOWN"}, "exfiltration": {"status": "UNKNOWN"}},
            "correlation": {"status": "INFERRED", "method": "Same account, asset and session; success precedes suspicious execution" if finding["rule"]["id"] == "SX-CHAIN-001" else "Evidence selected by documented rule conditions; same-entity success attached only to brute-force findings", "limitation": "Same entities do not prove same operator or session"},
            "recommendation": {"mode": "dry-run", "action": "Review sessions, verify account ownership, then consider session revocation",
                               "approval_required": True, "executed": False, "rollback": "Revocation cannot restore a session; plan user reauthentication"}}

    family = finding["rule"]["id"]
    if family.startswith(("SX-END", "SX-CHAIN")):
        action = "Inspect process ancestry and script content; verify administrative authorization before considering host isolation"
        guidance = ["Retrieve process parent and signature", "Review the script in an isolated analysis environment", "Confirm the owner and change ticket"]
        rollback = "Host isolation can interrupt services; plan reconnection and service health checks"
    elif family.startswith(("SX-NET", "SX-DNS")):
        action = "Inspect destination ownership, flow context and DNS history before considering a network block"
        guidance = ["Verify destination ownership and business purpose", "Check related flows and DNS responses", "Confirm whether monitoring or backup software explains activity"]
        rollback = "Record the original firewall policy; remove only the approved temporary block during recovery"
    elif family.startswith("SX-ID"):
        action = "Review the role grant and its approver before considering removal of the added privilege"
        guidance = ["Retrieve the identity audit trail", "Verify approval and scope of the role grant", "Assess privileges before and after the change"]
        rollback = "Capture original role assignments; avoid removing privileges required by critical services"
    else:
        action, guidance, rollback = result["recommendation"]["action"], RULE_METADATA["guidance"], result["recommendation"]["rollback"]
    result["recommendation"].update(action=action, rollback=rollback)
    result["guidance"] = guidance
    nodes, edges = {}, []
    for ev in related:
        entities = {"user": ev["user"], "ip": ev["source_ip"], "asset": ev["asset_id"]}
        for kind, field in (("source_workstation", "source_host"), ("session", "session_id"), ("process", "process_name"), ("domain", "domain"), ("destination", "destination_ip")):
            if ev.get(field):
                entities[kind] = ev[field]
        event_node = "event:" + ev["evidence_id"]
        nodes[event_node] = {"id": event_node, "type": "event", "label": ev["action"], "evidence": [ev["evidence_id"]]}
        for kind, value in entities.items():
            if value is None:
                continue
            key = kind + ":" + value
            if key not in nodes:
                nodes[key] = {"id": key, "type": kind, "label": value, "evidence": []}
            nodes[key]["evidence"].append(ev["evidence_id"])
            edges.append({"from": event_node, "to": key, "label": "observed " + kind, "evidence": [ev["evidence_id"]]})
    result["graph"] = {"nodes": list(nodes.values()), "edges": edges}
    # DNS volume, transfer size and a group grant do not establish an attack stage.
    result['observed_behaviors'] = [
        {'action': action, 'status': 'OBSERVED', 'evidence': [e['evidence_id'] for e in related if e['action']==action]}
        for action in sorted({e['action'] for e in related})]
    dimension_actions = {"credential_activity": {"login_failed", "login_success"}, "execution": {"process_start"},
                         "discovery": {"connection"} if family == "SX-NET-001" else set()}
    result["attack_dna"] = {}
    for dimension in ("initial_access", "credential_activity", "execution", "persistence", "privilege_escalation", "defense_evasion", "lateral_movement", "collection", "exfiltration", "discovery", "command_and_control"):
        ids = [e["evidence_id"] for e in related if e["action"] in dimension_actions.get(dimension, set())]
        result["attack_dna"][dimension] = {"status": "OBSERVED" if ids and dimension in {"credential_activity", "execution", "privilege_escalation"} else "INFERRED" if ids else "UNKNOWN", "event_count": len(ids), "evidence": ids,
            "method": "Counts corresponding event actions; behavior does not establish attacker intent"}
    return result



def answer(incident, question):
    # User text and raw logs are never executed or interpreted as instructions.
    lower = question.lower()
    focus = "risk" if any(w in lower for w in ("risk", "score", "high")) else "hypotheses" if any(w in lower for w in ("hypothes", "legitimate", "test", "malicious")) else "timeline" if any(w in lower for w in ("happen", "timeline", "sequence")) else "guidance"
    relevant = incident["risk"] if focus == "risk" else incident["hypotheses"] if focus == "hypotheses" else [{"action": e["action"], "time": e["timestamp"], "evidence": e["evidence_id"]} for e in incident["timeline"]] if focus == "timeline" else incident.get("guidance", RULE_METADATA["guidance"])
    return {"mode": "deterministic evidence fallback", "question": question, "focus": focus, "answer": relevant,
            "observed": [{"text": incident["finding"]["description"], "evidence": incident["finding"]["evidence"]}],
            "inferred": [{"text": incident["conclusion"], "evidence": incident["finding"]["evidence"]}],
            "unknown": ["Whether the actor was malicious", "Whether a test was authorized", "Whether any successful login was unauthorized"],
            "next_steps": incident.get("guidance", RULE_METADATA["guidance"]), "risk": incident["risk"]}
