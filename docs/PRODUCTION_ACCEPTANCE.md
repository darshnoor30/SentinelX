# Production acceptance

SentinelX targets separately provisioned organization deployments. Passing repository checks does not certify a shared multi-tenant SaaS service. Production launch remains blocked until the deployment-specific evidence below exists.

## Release gates

| Gate | Required evidence | Current boundary |
|---|---|---|
| Supply chain | Successful source, dependency and final-image scans on the release commit; retained SBOM and image digests | Automated in CI; see hosted validation for the latest observed run |
| Runtime | Built images start without root privileges on read-only filesystems; authenticated intake, processing, restart and UI/API integration pass | Automated synthetic runtime rehearsal; SQLite development mode |
| Organization separation | Two production stacks with distinct databases, secrets and identity groups; cross-organization requests, exports, jobs and recovery are rejected | PostgreSQL binding rejection and separate development stores tested; full gateway-level acceptance pending |
| Identity | Real provider login, wrong issuer/audience/group, expired session, revoked user and logout tested through the public gateway; API cannot bypass it | Provider and domain not selected |
| Capacity | Agreed event rate, retention, concurrent users and latency target; sustained and burst tests with bounded memory, backlog and explicit overload behavior | No production capacity claim; full-history processing remains a scaling constraint |
| Recovery | Restore an encrypted PostgreSQL backup into an isolated environment, verify audit chain and acknowledged-event counts, measure recovery time/data loss, rehearse rollback | Production PostgreSQL restore and recovery objectives pending |
| Operations | External uptime checks, actionable alerts for intake failures/backlog/storage, documented owner, retention/deletion policy and incident procedure | Hosting and operating owner not selected |
| Detection quality | Unseen, independently labelled telemetry; scenario-separated evaluation and false-positive review; documented limitations | Synthetic regression is available; independent effectiveness evaluation pending |
| Deployment | Pinned release images, HTTPS, secret rotation, restricted network paths, external security review and controlled pilot | No public production service deployed |

## Execution order

1. Retain successful CI evidence for the candidate release, including exact commit and image identities. Rebuild and rescan before deployment because tags and advisory databases change.
2. Select hosting, domain and identity provider. Provision two isolated staging organizations using the deployment manifests; never reuse demo tokens or evidence stores.
3. Run gateway authentication and organization-separation acceptance, including direct-network bypass attempts and account revocation. Record expected and observed responses without retaining credentials.
4. Define capacity and recovery targets, then test them against PostgreSQL and representative telemetry. Fix or explicitly restrict unsupported capacity before accepting users.
5. Perform backup/restore, rollback, alert delivery and retention/deletion rehearsals. Retain signed-off evidence and an incident contact.
6. Complete independent detection evaluation and security review. Start with a limited pilot and expand only after its operating targets are met.

## Launch decision

Each gate needs an accountable reviewer, date, release commit, environment description, result and evidence link. A missing result is pending, not passed. No CI badge substitutes for real identity, recovery, capacity or external-review evidence.
