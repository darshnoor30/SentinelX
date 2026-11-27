# Detection engineering — 0.2

| Rule | Pattern |
|---|---|
| SX-AUTH-001 | Five failures / 60 seconds, same source IP, user and asset |
| SX-AUTH-002 | Five users / 300 seconds, no more than three failures per user |
| SX-AUTH-003 | Five source IPs / 300 seconds, same user and asset |
| SX-END-001 | Suspicious PowerShell encoding or download-and-invoke pattern |
| SX-NET-001 | Ten distinct destination IP/port combinations / 60 seconds |
| SX-ID-001 | Privilege grant requiring review |
| SX-DNS-001 | Twenty distinct queries with long first labels / 60 seconds |
| SX-NET-002 | At least 100 MiB to a public destination |
| SX-CHAIN-001 | Failure, success and suspicious execution with matching nonempty session, user and asset |

The executable catalog in `backend/sentinelx/rules.py` is authoritative for exact predicates. Events are sorted by event time and duplicate evidence IDs do not multiply detections. The chain requires success within 300 seconds and execution within 600 seconds. Correlation is not actor attribution. Same-entity success enrichment attaches only to SX-AUTH-001, strictly after its threshold event within five minutes.

Mappings use T1110, T1110.003, T1059.001, T1046 and T1098 where justified. DNS, transfer and composite chain findings do not invent a technique mapping. The UI shows each finding's own description and mapping.

Risk is an experimental triage index: 40 for a behavioral match plus 20 for correlated success on the base authentication rule. It is not a calibrated probability. Attestations can support or weaken competing explanations only when scope and the full incident window match; they do not establish independent truth.

Candidate creation reruns original authentication fixtures and extended scenarios. Passing regression is necessary for activation but not sufficient operational evidence; a separate administrator must approve. Only the base authentication threshold/window is tunable through candidates. Production settings can disable catalog rules with an audited reason. Lab defaults remain fixed for reproducibility.

Seventeen semantic scenarios generate 170 transformed replay cases. Ground truth is expected pattern detection, not malicious intent. Claimed testing remains a detectable pattern. Reported precision/recall on fixtures must not be advertised as real-world attack accuracy. Event-time latency is distinct from ingestion throughput and neither establishes production performance.
