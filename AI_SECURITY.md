# Provider-assisted investigation

Without a provider, questions receive deterministic evidence-backed risk, hypothesis, timeline or guidance output. Optional `SX_AI_ENDPOINT` must be HTTPS and uses `SX_AI_KEY`. The provider receives the question and up to 100 event summaries, excluding original raw payloads and command lines. Summaries may still contain sensitive identifiers; obtain deployment authorization before configuring an external endpoint.

Only a strict object containing `evidence_ids` and `focus` is accepted. Unknown evidence references, extra prose/commands, invalid focus, failures and timeouts fall back to deterministic behavior. Factual text is rendered from stored records; model prose is not trusted as evidence or executed. Tests use mocked providers; no live provider validation is claimed.

This is constrained evidence selection, not autonomous reasoning, calibrated attribution or an action agent. A malicious selection can still omit relevant evidence; always inspect the full timeline and alternatives. Provider output cannot approve a response.
