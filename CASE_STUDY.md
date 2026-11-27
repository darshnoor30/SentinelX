# Investigation case study: an alert is not proof of compromise

## Question and ground truth

Does SentinelX distinguish an observed suspicious execution pattern from malicious intent? On 19 November 2026, a controlled local collector launched two real, harmless PowerShell processes: plain Get-Date and the same command supplied through EncodedCommand. Both were intentionally benign and exited with code 0. Neither contacted an external target or changed security policy.

## Collection and evidence

The collector is the parent subprocess wrapper, not Sysmon or Windows Security. It records timestamp, process ID, executable/command line, exit code and hashes of stdout/stderr. Operator and host fields are explicit lab aliases. SentinelX retains the serialized telemetry, its hash and provenance. The resulting two-event database passed integrity verification. Full observations and evidence identifiers are in reports/process-lab-v3.json. The wrapper cannot independently prove process ancestry or detect malicious children beyond what it launches; its reports are not signed by a trusted collector.

## Results

| Execution | Known intent | Rule result | Interpretation |
|---|---|---|---|
| Plain Get-Date | Benign | No alert | No encoded/download-and-invoke predicate observed |
| Encoded Get-Date | Benign | SX-END-001 alert | Encoding is observed; malicious intent remains unknown from the rule alone |

The second result is a correct match for the documented behavioral rule but a false positive if someone misrepresents that rule as a maliciousness classifier. There are only two observations: do not publish precision, recall or false-positive rates from this demonstration as population estimates.

## Competing explanations and disposition

Malicious activity is plausible from encoding alone but unsupported by this known command and controlled execution. Authorized testing is supported by the experiment procedure, not by a verified external change ticket. Legitimate administration is consistent with Get-Date. With the command decoded and its controlled origin checked, the appropriate disposition for this experiment is benign testing; no host isolation or account revocation is warranted. Automated response remains disabled.

## Engineering follow-up

Enrich with signed-script status, executable path, trusted process ancestry and scoped administrative context before tuning. Do not globally allowlist EncodedCommand: legitimate usage explains this example but does not make all encoded executions safe. Repeat on a disposable VM with independently collected logs, mixed benign workloads and held-out attacks before estimating operational quality.

## Reliability evidence

New tests inject a failure after incident construction but before cursor acknowledgement, reopen the same database and recover pending events. Other tests exercise duplicate retries, integrity refusal, late success enrichment, queue traversal beyond 100 incidents and active-configuration display.

The local benchmark used 100, 500 and 1,000 sequential benign writes. At 1,000 events it measured 30.6 writes/second, 44.2 ms p95 write latency and 0.418 seconds for full verification/replay. These are direct-store SQLite timings, excluding HTTP and concurrent/alert-heavy workloads. Zero pending events remained after processing; idle replay added zero audit entries. These results define a modest measured baseline, not a production capacity claim.
