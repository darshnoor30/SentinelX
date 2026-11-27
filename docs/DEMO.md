# A four-minute SentinelX walkthrough

Use a fresh local demo database and the built-in synthetic exercise. Never present this as a live attack on a customer system.

## 0:00 — Establish the question

"A sequence looks suspicious. What do we actually know, and what would change our assessment?"

Run Detection lab → Run multisource exercise. Open the credential-to-execution investigation. Explain that the console separates observed behavior from inferred relationships and unknown intent.

## 0:45 — Follow a claim back to evidence

Select a graph node, then an evidence reference. Show the original source record, normalized event and integrity metadata. Explain what a cryptographic hash proves—and why it cannot prove the collector told the truth.

## 1:30 — Compare explanations

Show malicious activity, authorized testing and legitimate error. Add a scoped, explicitly analyst-attested testing context. Explain how the assessment changes without rewriting original evidence. Do not describe an analyst statement as independently verified fact.

## 2:15 — Demonstrate a regression

Open Rule regression. Save the default candidate and rerun the fixtures. Show the reported regression and independent-review requirement. The 17 semantic scenarios are synthetic expectations, not measured real-world recall.

## 3:00 — Show data discipline

Open Datasets & EDA when a research dataset has been uploaded. Show accepted/rejected counts, source offsets and the verification manifest. Alternatively, show the committed integration report: 62,403 units accounted for, including 1,457 retained rejections.

## 3:30 — Close with a tradeoff

Show Models & experiments and explain why an anomaly score is not a maliciousness probability. The current real sample is too small and lacks event labels for accuracy claims. Point to the reviewed benchmark workflow and the explicit production launch gates.

## Questions to be ready for

- Why retain rejected source records?
- What can an attacker with database and signing-key access rewrite?
- How do late events affect full-history replay and throughput?
- Why are identities excluded as direct model features?
- How do duplicate records and split overlap inflate evaluation?
- Why do separate accounts not necessarily prove separate human reviewers?
- Which checks are local, and which have never run against a public deployment?

The strongest demonstration is a working investigation plus a precise explanation of its limits.
