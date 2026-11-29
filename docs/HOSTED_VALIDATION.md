# Hosted validation

Status: **portfolio pre-release; deployment acceptance pending**.

## Container hardening follow-up

[Hardening run](https://github.com/darshnoor30/SentinelX/actions/runs/46246188665) passed both complete jobs on implementation commit `23108863ce64a8f3fad1405e4107c7cd1e191748`: 249 backend tests including PostgreSQL, 15 browser workflows, frontend build, dependency audits, SBOM generation, source scan, final-image scans and container rehearsals. Its predecessor [run](https://github.com/darshnoor30/SentinelX/actions/runs/46246100943) also passed both jobs after the runtime changes.

The API now uses an updated Alpine base and a runtime-only dependency lock. The final API image omits pip and ensurepip; the console omits npm and Yarn. Test dependencies remain in a separate API test stage. Both final-image HIGH/CRITICAL scans pass without exclusions or `ignore-unfixed`. This is a point-in-time result, not proof that vulnerabilities cannot exist.

The API test image passes 248 tests with one PostgreSQL-dependent skip; the separate validation job provides PostgreSQL. A built-image rehearsal verifies non-root execution, read-only filesystems, unauthorized and foreign-token rejection, viewer write denial, concurrent intake, duplicate handling, separate stores, survival of 16 acknowledged events across restart, queue drainage and console/API integration.

The rehearsal uses synthetic events and development-mode SQLite. It does not establish production gateway isolation, real SSO, PostgreSQL disaster recovery or capacity. The PostgreSQL test separately checks that a bound database rejects a different organization. See [production acceptance](PRODUCTION_ACCEPTANCE.md) for the remaining launch gates.

The older findings below are retained as historical evidence; they are not the scan inventory of the hardened images. Full new scan output and runtime image identities are retained in the hardening run's artifacts.

## Earlier baseline — 28 November 2026

[GitHub Actions run](https://github.com/darshnoor30/SentinelX/actions/runs/46050864460) tested implementation commit `a2812fa35acb2a19b51591e703c1322e481693f3`.

## Observed results

- Backend: 249 tests passed, including the PostgreSQL-dependent test.
- Browser: 15 workflows passed.
- Optimized frontend build, Python/npm advisory checks and SBOM generation passed.
- Source secret/misconfiguration scan passed at the configured HIGH/CRITICAL threshold.
- API and console Docker images built successfully.
- Both container vulnerability scans failed their HIGH/CRITICAL gates.

Passing application dependency scans does not imply a clean container: base OS packages, bundled tooling and embedded inventories extend the scan scope.

## Container findings and remediation

The scanner reported 60 package/advisory rows covering 20 distinct CVEs: 53 Debian package findings, one Python setuptools finding and six Node.js package findings. These are scanner findings, not 60 independent remotely exploitable vulnerabilities. Reachability has not been independently established.

The API image now applies available OS updates and removes top-level setuptools after installation, with `pip check`. The original fixed-version libzstd finding no longer appeared. The setuptools finding **still appears** in the final container scan; uninstalling the top-level distribution did not resolve every detected copy or inventory reference. It remains open pending package-path investigation.

Remaining Debian findings include util-linux, ACL, ncurses, SQLite, OpenSSL, systemd and Perl packages without a listed fixed version in this scan. Node.js findings concern brace-expansion and undici with fixed versions listed. The next remediation must locate affected runtime/bundled copies, update or remove unnecessary tooling, rebuild, and rerun both scans. A smaller supported runtime base may reduce exposure but requires compatibility testing.

No vulnerability exclusions, `ignore-unfixed` settings or successful-exit overrides were added. Security failure remains visible. No vulnerable container image was pushed to a registry or deployed as a public service.

The scanner installation initially failed its upstream tag lookup. CI now downloads Trivy v0.76.2 from its [official immutable release](https://github.com/aquasecurity/trivy/releases/tag/v0.76.2) and verifies the Linux archive SHA-256 before execution.

## Evidence and remaining acceptance

Full scan JSON is available in the run's `container-and-source-security` artifact; the sanitized finding index is [container-findings-2026-11-28.json](../reports/container-findings-2026-11-28.json). GitHub artifact retention is limited, so the committed index preserves the finding/version inventory.

Successful image builds are not deployment acceptance. Public TLS/SSO, realistic load, container runtime/recovery validation and independent labelled detection evaluation remain open. Local reports dated 26 November are historical and have not been relabelled as hosted results.
