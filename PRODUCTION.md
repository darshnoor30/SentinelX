# Public deployment preparation â€” 0.4

**Status: deployment candidate, not a validated public service.** No cloud account, real domain, identity provider or running Linux container engine was supplied. The deployment has not passed live TLS, SSO, PostgreSQL recovery or concurrent-load acceptance. Do not upload customer telemetry until the launch checks below pass.

## Organization isolation

Provision a dedicated Linux VM and deployment for each organization. Each receives its own domain, Compose project, application, PostgreSQL volume and credentials, OIDC client/group, cookie key and checkpoint key. Only ports 80 and 443 are exposed. Do not put two copies on the same VM using this unmodified port configuration. This is operator-provisioned isolation, not a shared-table multi-tenant platform or self-service SaaS control plane.

The database stores an audited organization binding and refuses startup under another organization ID. An existing unbound database containing live evidence, datasets or other research artifacts is refused: preserve it as a lab, or plan an explicit reviewed migration. The binding protects against accidental reuse; a database administrator can rewrite data and the local audit chain. Independent signed checkpoints retained outside the host are required to detect a rewritten prefix. They do not establish that incoming telemetry was truthful, protect events after the last checkpoint, or attest account/session tables. A compromised host with the signing key can forge new signatures.

Traffic follows Caddy HTTPS â†’ OAuth2 Proxy organization gate â†’ Next.js console â†’ authenticated API â†’ PostgreSQL. The API and database have no public ports. The gateway requires an organization email domain and group claim. The API still uses individual local accounts and role checks after SSO; expect two sign-ins. Each local account must now be explicitly bound to the configured issuer and opaque OIDC subject using the local operator CLI. Production login and every authenticated request reject absent, duplicate or mismatched subject headers. No email-based automatic account linking is performed. Enforce MFA at the identity provider, prohibit shared application credentials and validate offboarding in both systems. Automated collector authentication through the gateway is not implemented; do not add a public API bypass to accommodate a collector.

## Prepare images and identity

Use tested PostgreSQL 17, Caddy 2 and OAuth2 Proxy 7.15-compatible images, pinned by SHA-256 digest. Build the API and console from this source, scan the resulting images, push them to your private registry, and record their digests. Build arguments `PYTHON_IMAGE` and `NODE_IMAGE` support pinned base images; their development defaults are mutable tags. Digest syntax validation alone does not establish image provenance or safety. Record scanner versions, advisory timestamp, SBOM and remediation decisions with the release.

Configure a dedicated OIDC application with callback `https://YOUR-DOMAIN/oauth2/callback`, authorization-code flow, PKCE S256, verified email and a group claim containing the allowed organization group. Configure MFA and membership revocation at your provider. Check the actual provider claim format against the gateway configuration. Do not use wildcard email domains or groups. Set public DNS and allow inbound 80/443; restrict host administration to your management network.

## Linux provisioning

Run these commands from the project root on the organization's Linux VM. Replace all uppercase examples with actual values. Keep provider credentials outside the repository and avoid command-line secret values.

```sh
python3 scripts/provision_tenant.py secrets \
  --directory /srv/sentinelx/org-alpha/secrets \
  --oidc-secret-file /PRIVATE/PATH/oidc-client-secret
```

This creates a new directory only; it never overwrites existing secrets or prints credentials. The directory is mode 0700. Files are readable by container users, with host access restricted by the parent directory. Docker administrators and root remain trusted. Copy the checkpoint key into your independently controlled recovery vault. Protect database dumps and vault access separately. Windows-generated files do not pass the Linux permission check.

Copy `deploy/tenant.example.json` to a private `tenant.json` and fill every field with actual organization identifiers and tested image digests. The example intentionally fails validation. Use identifier-style values without spaces or shell interpolation. Then:

```sh
python3 scripts/provision_tenant.py check --manifest tenant.json
python3 scripts/provision_tenant.py env --manifest tenant.json --output deploy/organization.env
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml config --quiet
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml pull
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml up -d db
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml run --rm --no-deps api python -m sentinelx.cli migrate
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml run --rm --no-deps api python -m sentinelx.cli create-admin --username first.admin
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml up -d
```

The administrator password is entered interactively. Create a second separately controlled administrator through the same CLI for independent approval. The production API cannot create additional administrators. Bootstrap bearer tokens and simulation ingestion are disabled in production. Provision viewer/analyst accounts using an administrator. Keep the VM boundary and CLI access restricted; an operator can create identities and is therefore trusted. Never reuse previously exposed development tokens.

`provision_tenant.py` checks static identifiers, image digest syntax, secret presence, cookie-secret size and Linux directory permissions. It does not contact the registry, identity provider or server. Compose validation is also only a configuration check.

## Capacity, operations and recovery

The current production defaults stop accepting new events at 10,000 total events or 1,000 pending events, returning HTTP 503; exact duplicates remain idempotent. These are conservative guardrails, not measured production capacity. One API worker uses an aggregate 120-request/minute budget and two concurrent password-verification slots. The request budget and login throttles are process-local and reset on restart. Body size is capped at 64 KiB with a 10-second body-read deadline. Health checks also consume the aggregate budget. Size gateway protection and monitoring for your real traffic before launch.

The processor still verifies and replays retained history under a serialized write lock. There is no validated high-volume retention, incremental processing or horizontal scaling design. Accounts, audit records and other artifacts are not bounded by the event cap. Monitor disk and database growth and require a retention plan before sustained service. Do not simply raise limits to claim capacity. Existing SQLite timings in `reports/performance-v3.json` are local direct-store measurements, not public HTTP or PostgreSQL capacity tests.

Monitor container health, disk/free space, HTTP 429/5xx, `/ready` status and authenticated `/api/v1/processing` pending counts and errors. `/health` checks database availability; `/ready` additionally reports capacity/processor errors. Neither proves end-to-end SSO or processing freshness. Logs omit request bodies and credentials; request IDs correlate API failures. Detailed stack traces are intentionally not emitted on request/worker failure. Configure external alerts and restricted diagnostic procedures before launch. The sample does not provision a monitoring service.

For a consistent backup, schedule a maintenance window, stop the API, export a signed checkpoint and dump PostgreSQL while no writers run. For example, using the same Compose flags as above:

```sh
umask 077
mkdir /PRIVATE/BACKUPS/NEW-TIMESTAMP
# Use the full --env-file and -f arguments on every command below.
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml stop api
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml run --rm --no-deps -T api python -m sentinelx.cli checkpoint > /PRIVATE/BACKUPS/NEW-TIMESTAMP/checkpoint.json
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml exec -T db pg_dump -U postgres -d sentinelx -Fc > /PRIVATE/BACKUPS/NEW-TIMESTAMP/database.dump
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml start api
sha256sum /PRIVATE/BACKUPS/NEW-TIMESTAMP/database.dump > /PRIVATE/BACKUPS/NEW-TIMESTAMP/database.sha256
```

Check every exit status; on any failure restart the API and mark the backup incomplete. Encrypt the dump using your approved backup system and copy it off-host with the checkpoint. Encryption and scheduled backup storage are not configured by this sample. Retain application images, database version, organization manifest and separately vaulted keys for recovery. Database dumps contain telemetry and authentication records; treat them as sensitive.

Restore rehearsal must use a fresh isolated recovery host, the same organization binding and compatible images; do not restore over an operating customer database. Create its database/role using the initialization script, restore with `pg_restore --exit-on-error --no-owner -U postgres -d sentinelx`, and grant the application role ownership of restored application tables/sequences before running migrations. Verify evidence against the retained signed checkpoint, verify application login and test a new ingest/processing cycle. Restore includes old sessions; invalidate all `login_sessions` before exposing the restored service and require reauthentication. Measure recovery time and recovery point loss. No restore rehearsal has been executed here; have the deployment operator validate and automate this procedure before launch.

## Required launch evidence

- Running container/image scans and PostgreSQL migration/concurrency tests pass on the exact pinned release.
- Valid HTTPS certificate, renewal, secure cookies, CSRF/OIDC state/nonce and PKCE work against the chosen provider.
- Anonymous users, wrong-organization users, wrong groups and forged identity headers are rejected; application bearer authorization survives proxy forwarding correctly.
- Revoked IdP membership and disabled application accounts lose access within a measured policy window. The bound subject is checked against the actual provider through the full gateway and console path, including mismatched-session and revoked-membership tests.
- Two independent organization deployments cannot access each other's data, sessions, backups or credentials; test both network boundaries and application requests.
- Realistic concurrent ingestion, investigation, rule replay and restart tests meet an agreed service objective without evidence loss. Test quota rejection/retry and monitor growth beyond event counts.
- Encrypted backup and isolated restore rehearsal pass with independent checkpoint verification. Establish accountable monitoring, patching, incident response and retention owners.
- Customer consent, telemetry scope, data residency and retention requirements are agreed before collecting real data.

Until those checks are recorded, describe this as a security engineering deployment candidate, not a production-certified SaaS service.

## Configuration references

Gateway flags and cookie-secret file behavior: [OAuth2 Proxy configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/). Certificate provisioning: [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https). Password work factor: [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). SentinelX uses scrypt N=131072, r=8, p=1 for new passwords and upgrades legacy hashes after successful login.


## Version 1.0 research restrictions

Uploads now use a path- and method-scoped 10 MiB edge limit; other API bodies remain 64 KiB. See the official [Caddy request_body syntax](https://caddyserver.com/docs/caddyfile/directives/request_body). The updated Caddy configuration has not been exercised against a live Docker gateway locally. Rehearse the complete proxy path on the chosen host before release. Research defaults are deliberately small and instance-wide, not per-user entitlements. Review DATA_CARD.md and MODEL_CARD.md before exposing historical telemetry or anomaly decisions. Subject binding is mandatory in production. Live provider/header forwarding verification is still required.

## Explicit subject provisioning

After creating the first administrator, bind that account before starting the API. The CLI also creates the organization binding when the database is otherwise empty of evidence/research data. Use the provider's actual opaque `sub` value, never an email address or display name inferred to be a subject.

```sh
docker compose --env-file deploy/organization.env -f deploy/compose.production.yaml run --rm --no-deps api python -m sentinelx.cli bind-subject --username first.admin --issuer https://YOUR-ISSUER --subject ACTUAL-OPAQUE-SUBJECT
```

Repeat for each separately provisioned local account. The configured `SX_OIDC_ISSUER` must match the gateway issuer and recorded binding exactly. Bindings cannot be reassigned silently: disable the old account and provision a new account when a subject changes. One issuer/subject/organization cannot be bound to two usernames. Provisioning invalidates existing sessions for that account. Local passwords and roles still apply, so two sign-ins remain deliberate.

The OIDC gateway verifies the external login and forwards its subject through `X-Forwarded-User`. The public edge strips incoming identity headers; console and API must have no public ports or alternate ingress. The API does not interpret arbitrary public headers as verified JWTs: this design trusts the isolated gateway and application network. A compromised gateway/console/host can violate that boundary. Test the actual provider's subject mapping and rejection of forged/duplicate headers before launch. Configuration references: [OAuth2 Proxy header options](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/#header-options). The local API tests establish binding policy, not a completed external OIDC deployment.
