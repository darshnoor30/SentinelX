from datetime import datetime, timedelta, timezone
from time import perf_counter
from uuid import uuid4
from .models import Rule, Run, Incident, RuleVersion
from .store import canonical, digest, now
from .detection import detect, investigate

BASELINE = Rule(version="1.0.0", threshold=5, window_seconds=60)
DATASET_VERSION = "auth-fixtures-1"


def scenarios():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    cases = []
    for name, count, spacing, success, expected, claim in [
        ("repeated_failures", 6, 5, False, True, False),
        ("compromise_candidate", 5, 8, True, True, False),
        ("user_typo", 2, 5, True, False, False),
        ("authorized_test_claim", 6, 5, False, True, True),
        ("outside_window", 6, 70, False, False, False),
        ("threshold_boundary", 5, 15, False, True, False),
        ("below_threshold", 4, 5, False, False, False),
        ("unrelated_accounts", 6, 5, False, False, False),
    ]:
        events = []
        for i in range(count + int(success)):
            events.append({"schema_version": "1", "event_id": f"{name}-{i}", "timestamp": (base + timedelta(seconds=i * spacing)).isoformat(),
                           "source": "sentinelx-lab", "event_type": "authentication", "user": f"user-{i}" if name == "unrelated_accounts" else "alex",
                           "source_ip": "192.0.2.40", "asset_id": "lab-identity", "action": "login_success" if i == count else "login_failed",
                           "metadata": {"testing_claim": True} if claim else {}})
        cases.append({"name": name, "expected": expected, "events": events})
    return cases


def evaluate(rule):
    rows, tp, fp, tn, fn = [], 0, 0, 0, 0
    for case in scenarios():
        events = [{**ev, "evidence_id": ev["event_id"]} for ev in case["events"]]
        detections = detect(events, rule)
        predicted = bool(detections)
        tp += int(predicted and case["expected"])
        fp += int(predicted and not case["expected"])
        tn += int(not predicted and not case["expected"])
        fn += int(not predicted and case["expected"])
        rows.append({"scenario": case["name"], "expected": case["expected"], "actual": predicted,
                     "passed": predicted == case["expected"], "event_time_latency_seconds": [f["event_time_latency_seconds"] for f in detections]})
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {"dataset_version": DATASET_VERSION, "dataset_sha256": digest(scenarios()), "unit": "scenario, positive means repeated-failure pattern, not malicious intent",
            "rule": rule.model_dump(), "cases": rows,
            "metrics": {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": precision, "recall": recall,
                        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None, "false_positive_rate": fp / (fp + tn) if fp + tn else None},
            "limitations": "Eight synthetic fixtures; not an estimate of production performance. Event-time latency is not wall-clock detection latency."}


def regression(candidate, baseline=BASELINE):
    before, after = evaluate(baseline), evaluate(candidate)
    changes = {key: after["metrics"][key] - before["metrics"][key] if before["metrics"][key] is not None and after["metrics"][key] is not None else None
               for key in ("precision", "recall", "f1", "false_positive_rate")}
    regressions = [row["scenario"] for old, row in zip(before["cases"], after["cases"]) if old["passed"] and not row["passed"]]
    return {"baseline": before, "candidate": after, "delta": changes, "regressions": regressions,
            "promotion_allowed": not regressions, "automatic_activation": False}


def run_lab(store, actor, rule=BASELINE):
    rid = uuid4().hex
    start = perf_counter()
    results, total = [], 0
    for case in scenarios():
        namespace = "lab:" + rid + ":" + case["name"]
        for event in case["events"]:
            store.ingest(canonical(event), actor, namespace, simulated=True)
            total += 1
        events = store.events(namespace)
        findings = detect(events, rule)
        incidents = [investigate(f, events) for f in findings]
        with store.transaction() as (session, head):
            for incident in incidents:
                session.add(Incident(id=incident["id"], namespace=namespace, assessment=incident))
                store.audit(session, head, "incident_created", actor, {"id": incident["id"], "assessment_sha256": digest(incident)})
        results.append({"scenario": case["name"], "expected": case["expected"], "detected": bool(findings),
                        "passed": bool(findings) == case["expected"], "evidence": [e["evidence_id"] for e in events],
                        "incident_ids": [i["id"] for i in incidents], "response": "dry-run recommendations only"})
    elapsed = perf_counter() - start
    report = {"id": rid, "created_at": now(), "simulated": True, "rule": rule.model_dump(), "dataset_version": DATASET_VERSION,
              "dataset_sha256": digest(scenarios()), "stages": ["synthetic simulation", "real ingestion", "detection", "investigation", "dry-run recommendation", "expected/actual validation"],
              "results": results, "benchmark": evaluate(rule), "events": total, "elapsed_seconds": elapsed,
              "events_per_second": total / elapsed, "all_passed": all(r["passed"] for r in results),
              "containment_effectiveness": "NOT TESTED: no real response executed"}
    with store.transaction() as (session, head):
        session.add(Run(id=rid, report=report))
        store.audit(session, head, "lab_completed", actor, {"run_id": rid, "report_sha256": digest(report)})
    return report
