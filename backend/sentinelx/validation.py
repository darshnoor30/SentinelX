"""Independent scenario truth; deterministic randomized replays, not production accuracy."""
from datetime import datetime, timedelta, timezone
import random
from time import perf_counter
from uuid import uuid4
from .lab import BASELINE
from .rules import detect_all
from .detection import investigate
from .store import canonical, digest, now
from .models import Incident, Run


def corpus(seed=7103):
    rng = random.Random(seed)
    base = datetime(2026, 2, 1, tzinfo=timezone.utc)
    cases = []
    def event(i, action="login_failed", **fields):
        types = {"login_failed": "authentication", "login_success": "authentication", "process_start": "process", "connection": "network", "dns_query": "dns", "privilege_granted": "identity"}
        return {"event_id": str(i), "timestamp": (base + timedelta(seconds=i * 2)).isoformat(), "source": "validation",
                "event_type": types[action], "action": action, "user": "alex", "asset_id": "lab-host", "source_ip": "192.0.2.41", "metadata": {}, **fields}
    def add(name, events, expected):
        cases.append({"name": name, "events": events, "expected_rules": sorted(expected)})
    add("brute_force", [event(i) for i in range(6)], ["SX-AUTH-001"])
    add("spray", [event(i, user=f"user-{i}") for i in range(6)], ["SX-AUTH-002"])
    add("distributed", [event(i, source_ip=f"192.0.2.{i+1}") for i in range(6)], ["SX-AUTH-003"])
    powershell = dict(process_name="powershell.exe", command_line="powershell -EncodedCommand QQ==", session_id="session-a")
    add("suspicious_execution", [event(0, "process_start", **powershell)], ["SX-END-001"])
    add("service_discovery", [event(i, "connection", destination_ip="198.51.100.8", destination_port=1000+i, bytes_out=100) for i in range(11)], ["SX-NET-001"])
    add("privilege_change", [event(0, "privilege_granted")], ["SX-ID-001"])
    add("long_label_dns", [event(i, "dns_query", domain=f'{i:042d}.example.test') for i in range(21)], ["SX-DNS-001"])
    add("large_external_transfer", [event(0, "connection", destination_ip="8.8.8.8", destination_port=443, bytes_out=120*1024**2)], ["SX-NET-002"])
    chain = [event(i) for i in range(5)] + [event(6, "login_success", session_id="session-a"), event(7, "process_start", **powershell)]
    add("session_linked_chain", chain, ["SX-AUTH-001", "SX-END-001", "SX-CHAIN-001"])
    add("unrelated_session_not_a_chain", chain[:-1] + [event(7, "process_start", **{**powershell, "session_id": "other"})], ["SX-AUTH-001", "SX-END-001"])
    add("typos", [event(0), event(1), event(2, "login_success")], [])
    add("benign_powershell", [event(0, "process_start", process_name="pwsh", command_line="pwsh Get-Date")], [])
    add("private_backup", [event(0, "connection", destination_ip="10.0.0.4", destination_port=443, bytes_out=200*1024**2)], [])
    add("ordinary_dns", [event(i, "dns_query", domain=f"host{i}.example.test") for i in range(30)], [])
    add("slow_failures", [event(i*40) for i in range(6)], [])
    add("shared_ip_separate_assets", [event(i, user=f"user-{i}", asset_id=f"host-{i}") for i in range(6)], [])
    add("repeat_connections", [event(i, "connection", destination_ip="198.51.100.8", destination_port=443, bytes_out=100) for i in range(20)], [])
    # Ten temporal/identity/order variants per semantic scenario. Truth remains fixed outside rule code.
    originals = list(cases)
    for repetition in range(1, 10):
        for case in originals:
            shift = timedelta(days=repetition, seconds=rng.randrange(10000))
            events = [{**e, "timestamp": (datetime.fromisoformat(e["timestamp"]) + shift).isoformat(),
                       "user": "variant-" + str(repetition) + ":" + e["user"], "asset_id": "variant-" + str(repetition) + ":" + e["asset_id"]} for e in case["events"]]
            rng.shuffle(events)
            add(case["name"] + f"-replay-{repetition}", events, case["expected_rules"])
    return cases


def benchmark(seed=7103, rule=BASELINE):
    cases, rows = corpus(seed), []
    start = perf_counter()
    tp = fp = fn = 0
    for case in cases:
        events = [{**e, "evidence_id": e["event_id"]} for e in case["events"]]
        actual = sorted({f["rule"]["id"] for f in detect_all(events, rule)})
        expected = set(case["expected_rules"])
        tp += len(set(actual) & expected)
        fp += len(set(actual) - expected)
        fn += len(expected - set(actual))
        rows.append({"scenario": case["name"], "expected": sorted(expected), "actual": actual, "passed": set(actual) == expected})
    return {"dataset_version": "multisource-2", "seed": seed, "dataset_sha256": digest(cases), "scenario_count": len(cases),
            "cases": rows, "all_passed": all(r["passed"] for r in rows), "elapsed_seconds": perf_counter()-start,
            "metrics": {"tp": tp, "fp": fp, "fn": fn, "precision": tp/(tp+fp) if tp+fp else None, "recall": tp/(tp+fn) if tp+fn else None,
                        "f1": 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None},
            "unit": "scenario/rule positive pair", "limitations": "Seventeen semantic scenarios with ten transformations each; not 170 independent attacks or production accuracy. No real attack traffic."}


def run_extended(store, actor):
    run_id, start = uuid4().hex, perf_counter()
    rows, total = [], 0
    # Ingest all 17 semantic scenarios; larger transformed corpus runs offline for reproducibility.
    for case in corpus()[:17]:
        namespace = "lab:" + run_id + ":" + case["name"]
        for ev in case["events"]:
            store.ingest(canonical(ev), actor, namespace, True)
            total += 1
        events = store.events(namespace)
        findings = detect_all(events, BASELINE)
        assessments = [investigate(f, events) for f in findings]
        with store.transaction() as (session, head):
            for assessment in assessments:
                session.add(Incident(id=assessment["id"], namespace=namespace, assessment=assessment))
                store.audit(session, head, "incident_created", actor, {"id": assessment["id"], "assessment_sha256": digest(assessment)})
        actual = sorted({f["rule"]["id"] for f in findings})
        rows.append({"scenario": case["name"], "expected": case["expected_rules"], "actual": actual, "passed": actual == case["expected_rules"],
                     "incident_ids": [a["id"] for a in assessments], "evidence": [e["evidence_id"] for e in events]})
    elapsed = perf_counter()-start
    report = {"id": run_id, "created_at": now(), "simulated": True, "dataset_version": "multisource-2", "results": rows,
              "benchmark": benchmark(), "events": total, "elapsed_seconds": elapsed, "events_per_second": total/elapsed,
              "all_passed": all(r["passed"] for r in rows), "stages": ["synthetic telemetry", "validated ingestion", "nine detection rules", "investigation", "dry-run recommendation", "scenario/rule validation"],
              "containment_effectiveness": "NOT TESTED: no real response execution"}
    with store.transaction() as (session, head):
        session.add(Run(id=run_id, report=report))
        store.audit(session, head, "lab_completed", actor, {"run_id": run_id, "report_sha256": digest(report)})
    return report
