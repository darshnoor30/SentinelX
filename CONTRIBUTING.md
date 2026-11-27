# Contributing

Keep detection, persistence, investigation and presentation separate. Add fixture truth and adversarial tests before extending supported telemetry. Every analytical claim must carry evidence IDs and an observed/inferred/unknown boundary. Do not weaken tests to pass a rule change, label simulated telemetry as live, or enable real response without a separately reviewed connector and authorization model.

Run backend pytest, frontend production build, dependency audits and fixture regression. Commit npm and Python lockfiles and regenerated SBOM when dependencies change. Review advisories rather than applying force-upgrades blindly. Future database edits require a migration and backup/rollback plan. Preserve old detection versions and fixture hashes. CI actions are commit-pinned; review updates explicitly. Base image tags still need reviewed immutable digests before production release.
