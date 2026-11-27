"""Behavioral detections with explicit telemetry and mapping boundaries."""
import re
from collections import defaultdict, Counter, deque
from .detection import detect, seconds, RULE_METADATA
from .store import digest

CATALOG = [
    ("SX-AUTH-002", "Password spraying pattern", "T1110.003", "credential_activity", "Five distinct accounts from one IP or recorded source workstation within 300 seconds, at most three failures per account; workstation names are not verified host identities"),
    ("SX-AUTH-003", "Distributed account guessing", "T1110", "credential_activity", "Five source IPs fail against one account/asset within 300 seconds"),
    ("SX-END-001", "Suspicious PowerShell invocation", "T1059.001", "execution", "PowerShell process with encoded-command or download-and-invoke behavior"),
    ("SX-NET-001", "Service discovery pattern", "T1046", "discovery", "At least ten distinct destination IP/port pairs from one source/asset in 60 seconds"),
    ("SX-ID-001", "Privilege grant requiring review", "T1098", None, "Observed privilege grant; authorization and malicious escalation are not established"),
    ("SX-DNS-001", "High-volume long-label DNS", None, None, "Twenty distinct queries with first labels at least forty characters in 60 seconds; command and control is not established"),
    ("SX-NET-002", "Large external transfer", None, None, "At least 100 MiB sent to a public address in one flow; exfiltration is not established"),
    ("SX-CHAIN-001", "Credential-to-execution sequence", None, "execution", "Failure threshold then success then suspicious execution in the same user/asset/session within ten minutes"),
]


def catalog():
    return [{"id": "SX-AUTH-001", "version": "1.0.0", **RULE_METADATA}] + [
        {"id": rid, "name": name, "version": "1.1.0" if rid in {'SX-AUTH-002','SX-DNS-001','SX-ID-001','SX-NET-002'} else "1.0.0", "technique": technique, "dimension": dimension,
         "description": logic, "severity": "high" if dimension in {"execution", "privilege_escalation"} else "medium",
         "confidence": "heuristic", "false_positive_considerations": ["Approved testing", "Administration", "Shared infrastructure"],
         "required_telemetry": logic, "guidance": RULE_METADATA["guidance"], "response": RULE_METADATA["response"],
         "technique_source": "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/" if technique else None}
        for rid, name, technique, dimension, logic in CATALOG]


def suspicious_powershell(ev):
    name = (ev.get("process_name") or "").replace("\\", "/").split("/")[-1].lower()
    command = (ev.get("command_line") or "").lower()
    return name in {"powershell.exe", "powershell", "pwsh", "pwsh.exe"} and (
        bool(re.search(r"(?:^|\s)-(?:enc|encodedcommand|e)\s+\S+", command)) or
        (any(x in command for x in ("downloadstring", "invoke-webrequest")) and bool(re.search(r"\b(iex|invoke-expression)\b", command))))


def detect_all(events, baseline):
    import ipaddress
    # Idempotency also applies to offline replay, not only database ingestion.
    events = sorted({e["evidence_id"]: e for e in events}.values(), key=lambda e: (seconds(e), e["evidence_id"]))
    findings = detect(events, baseline)
    metadata = {r["id"]: r for r in catalog()}

    def emit(rid, subset):
        item = metadata[rid]
        refs = sorted(e["evidence_id"] for e in subset)
        finding = {**item, "id": digest([rid, item["version"], refs]), "rule": {"id": rid, "version": item["version"]},
                   "evidence": refs, "entities": {"ip": subset[0]["source_ip"], "source_host":subset[0].get('source_host'), "user": subset[0]["user"], "asset": subset[0]["asset_id"]},
                   "first_event_at": subset[0]["timestamp"], "detected_event_at": subset[-1]["timestamp"],
                   "event_time_latency_seconds": seconds(subset[-1]) - seconds(subset[0])}
        if finding["id"] not in {f["id"] for f in findings}:
            findings.append(finding)

    def windowed(rid, candidates, group, duration, predicate):
        streams = defaultdict(list)
        for ev in candidates:
            streams[group(ev)].append(ev)
        for stream in streams.values():
            window, last = deque(), float("-inf")
            for ev in stream:
                t = seconds(ev)
                while window and t-seconds(window[0])>duration:
                    window.popleft()
                window.append(ev)
                if t - last > duration and predicate(window):
                    emit(rid, list(window))
                    last = t

    failures = [e for e in events if e["action"] == "login_failed"]
    windowed("SX-AUTH-002", [e for e in failures if e.get('source_ip') or e.get('source_host')],
             lambda e: (('ip',e['source_ip']) if e.get('source_ip') else ('workstation',e['source_host'].lower()),e['asset_id']), 300,
             lambda w: len({e["user"] for e in w}) >= 5 and max(Counter(e["user"] for e in w).values()) <= 3)
    windowed("SX-AUTH-003", [e for e in failures if e.get('source_ip')], lambda e: (e["user"], e["asset_id"]), 300,
             lambda w: len({e["source_ip"] for e in w}) >= 5)
    network = [e for e in events if e["action"] == "connection"]
    windowed("SX-NET-001", network, lambda e: (e["source_ip"], e["asset_id"]), 60,
             lambda w: len({(e["destination_ip"], e["destination_port"]) for e in w}) >= 10)
    windowed("SX-DNS-001", [e for e in events if e["action"] == "dns_query" and len(e["domain"].split(".")[0]) >= 40],
             lambda e: (e["source_ip"], e["asset_id"]), 60, lambda w: len({e["domain"] for e in w}) >= 20)
    for ev in events:
        if ev["action"] == "process_start" and suspicious_powershell(ev):
            emit("SX-END-001", [ev])
        if ev["action"] == "privilege_granted":
            emit("SX-ID-001", [ev])
        if ev["action"] == "connection" and ev.get('metadata',{}).get('disposition')!='REJECT' and ev["bytes_out"] >= 100 * 1024**2 and ipaddress.ip_address(ev["destination_ip"]).is_global:
            emit("SX-NET-002", [ev])
    indexed = {e["evidence_id"]: e for e in events}
    for brute in list(findings):
        if brute["rule"]["id"] != "SX-AUTH-001":
            continue
        supporting = [indexed[eid] for eid in brute["evidence"]]
        last = max(seconds(e) for e in supporting)
        principal = supporting[0]
        for success in events:
            if not (success["action"] == "login_success" and success.get("session_id") and
                    (success["user"], success["asset_id"], success["source_ip"]) == (principal["user"], principal["asset_id"], principal["source_ip"]) and 0 < seconds(success) - last <= 300):
                continue
            for execution in events:
                if (execution["action"] == "process_start" and suspicious_powershell(execution) and
                    (execution["user"], execution["asset_id"], execution.get("session_id")) == (success["user"], success["asset_id"], success["session_id"]) and
                    0 < seconds(execution) - seconds(success) <= 600):
                    emit("SX-CHAIN-001", supporting + [success, execution])
    return sorted(findings, key=lambda f: (f["detected_event_at"], f["id"]))
