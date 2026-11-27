# Investigation and response

Workflow stages are triage, investigation, containment, eradication, recovery, lessons_learned and closed. Guarded transitions record actor, reason and timestamp; investigation may close directly when disposition justifies it.

Recommendations depend on the finding family: account/session review for authentication, process ancestry and authorized administration review for endpoint activity, destination and service ownership review for network events, and approval review for privilege changes. Recommendations are not proof that containment is appropriate.

A response preview records a proposed simulated action. Approval requires a different administrator from its requester. Every result remains `executed=false`; no firewall, identity provider or endpoint is modified. Real adapters require narrowly scoped credentials, idempotency, authorization, rollback handling and independent operational validation before implementation.

The purple-team exercise creates controlled synthetic telemetry, ingests and hashes it, detects patterns, creates evidence-linked investigations, records recommendations and validates exact expected outcomes. It does not execute offensive actions against external targets.
