# Supply-chain assessment

Audit date: 2026-11-16 (user timezone). Scope: the Python environment used to build/test SentinelX and the npm dependency lockfile. Reports are scanner outputs, not a claim that packages are free of vulnerabilities.

The initial Python advisory scan flagged pip 25.0.1. Its output contained 12 advisory entries including duplicate IDs/aliases; these are not 12 independent vulnerabilities. The findings concerned archive extraction, wheel/entry-point path handling and related installation behaviors. Upgraded the isolated project environment to pip 26.3 and repeated the scan: **no known vulnerabilities reported**. Both before/after reports are retained in `reports/python-audit-before.json` and `reports/python-audit-after.json`. The post-remediation version is in requirements.lock.

`npm audit` reported **0 known vulnerabilities** after installing exact versions and adding the browser test dependency. See `reports/npm-audit.json`. No force upgrades or vulnerability exclusions were applied. The scan queried current public advisories; it cannot detect unknown vulnerabilities, malicious unpublished behavior, compromised registries or every transitive runtime path.

`reports/sbom.cdx.json` is a CycloneDX 1.5 inventory of the installed Python build/test environment and npm lockfile entries, including optional platform packages. It has package URLs and versions; it is not a full container SBOM and does not include base OS libraries, complete license analysis, artifact signatures or a complete dependency graph. Regenerate with `python scripts/sbom.py` from the installed project environment.

Recheck with `python -m pip_audit --format json --output reports/python-audit-after.json` and `npm audit --json` in frontend. In this authoring environment, the first Python scan failed because a local cache path was unwritable, then because the default certificate bundle lacked the network trust root. The scan succeeded using a workspace cache and the OS trust store, with certificate verification retained. No insecure TLS bypass was used.

Remediation policy: review advisory reachability and upstream fixes, update a narrow set of versions, regenerate locks and SBOM, rerun backend/browser/detection regression, and preserve the before/after scan. Unresolved exploitable high/critical issues block release. No exceptions are currently recorded for the scanned packages.

Remaining release gates: lock artifact hashes for Python, pin container digests, generate per-image SBOMs, scan OS/container layers, complete configured secret scanning and verify artifact provenance/signatures. Docker images were not built or scanned locally because the engine was unavailable. Version locks and a clean advisory scan are not a complete supply-chain security program.


## 0.2 refresh

`python-audit-v2.json` and `npm-audit-v2.json` record the refreshed scans with no known vulnerabilities reported. The version-0.2 CycloneDX inventory contains 133 components. These findings are advisory-database snapshots, not an absence-of-risk guarantee.

CI actions are now pinned to full commits (`reports/action-pins.json`). CI config includes source secret/misconfiguration checks, image builds and high/critical container vulnerability gates. Those jobs have not been executed in this local environment. Base image tags and Python locks still need digest/hash pinning and artifact provenance validation.


## 0.4 refresh

No known Python advisories were reported in the installed build/test environment on 22 November 2026. npm reported zero known advisories on 20 November 2026. See version-4 scanner reports and release-v4.json. The regenerated inventory contains 133 components. No vulnerabilities were suppressed and TLS verification remained enabled. Clean advisory results do not establish that dependencies are safe. Container image scans and registry provenance remain launch requirements.

## 1.0 refresh — 26 November 2026

Python locked-package and npm advisory scans report zero known findings. TLS verification remained enabled; no advisories were suppressed. The refreshed CycloneDX inventory contains 133 environment/lockfile components. See reports/pip-audit-v1.json, npm-audit-v1.json and sbom.cdx.json. Original dataset downloads are pinned to a source commit and verified hashes; their license is retained beside the raw files. Container/OS scanning remains pending a working runner. Clean advisory results do not prove dependency safety.
