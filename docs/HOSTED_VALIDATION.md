# Hosted validation — 28 November 2026

Status: **portfolio pre-release; production security gate blocked**.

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
