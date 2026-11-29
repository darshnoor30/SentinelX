<div align="center">

# SentinelX
### Evidence before conclusions.

A security investigation workbench that makes every finding traceable—and every uncertainty visible.

[Explore the architecture](ARCHITECTURE.md) · [Walk through a case](docs/DEMO.md) · [Inspect validation](TESTING.md) · [Understand the limits](REVIEW_V1.md)

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Console-Next.js-111827?logo=nextdotjs&logoColor=white)
![Licence](https://img.shields.io/badge/Licence-MIT-70e1c3)

</div>

![SentinelX investigation console with evidence graph and competing hypotheses](reports/console-desktop-v1.png)
*Actual application screenshot from a synthetic browser test—not a design mockup or live customer incident.*

## The problem

A suspicious login, an encoded command, or a large network transfer can justify investigation. None proves attacker intent on its own. Security tooling should preserve the underlying evidence, explain the detection, and make alternative explanations reviewable.

SentinelX connects original telemetry to behavioral findings, competing hypotheses, and independently reviewed response recommendations. It separates **observed**, **inferred**, and **unknown** information throughout the investigation.

**Status:** locally validated security engineering portfolio project. Public deployment acceptance and independent detection-effectiveness benchmarking remain open. No autonomous containment is performed.

**Hosted validation:** 249 backend tests and 15 browser workflows passed. Hardened container images pass the configured HIGH/CRITICAL scans and a runtime/restart rehearsal. See the [validation and remediation record](docs/HOSTED_VALIDATION.md) and the remaining [production acceptance gates](docs/PRODUCTION_ACCEPTANCE.md).

## What makes this project different

| Capability | Engineering decision | Why it matters |
|---|---|---|
| Traceable evidence | Original bytes, SHA-256, provenance, audit commitments and external checkpoints | A finding can be traced back to its source; tamper detection has explicit trust boundaries. |
| Competing hypotheses | Malicious activity, authorized testing and legitimate error assessed against evidence | Suspicious behavior is not automatically promoted to an attack narrative. |
| Detection regression | Versioned rule candidates replay historical synthetic scenarios before approval | A threshold change is reviewed against its consequences. |
| Honest data handling | Supported XML/VPC records are normalized; rejected source units retain reasons and byte references | Missing identity fields are not fabricated and unsupported events are not silently discarded. |
| Reviewed model lifecycle | Two explainable statistical baselines, train-only transforms, causal features, independent approval and rollback | Anomaly scores remain research signals, not maliciousness probabilities. |
| Reproducible reliability | Transactional intake, idempotency, persisted processing state and restart/recovery rehearsals | Acknowledged evidence must survive failures. |

## Results you can inspect

These are **local engineering results**, not production detection-accuracy claims. Recorded on 26 November 2026.

| Check | Observed result | Evidence |
|---|---|---|
| Backend suite | **248 passed; 1 PostgreSQL-dependent skip** | [JUnit report](reports/backend-tests-v1.xml) |
| Browser workflows | **15 passed; no page errors** | [Browser report](reports/browser-tests-v1.json) |
| Frontend | Optimized build, TypeScript and prerender passed | [Validation notes](TESTING.md) |
| Real-log integration | **62,403 source units: 60,946 accepted, 1,457 retained rejections** | [Integration report](reports/real-data-integration-v1.json) |
| Local HTTP reliability | Eight concurrent clients, 64 accepted events, zero acknowledged-event loss after restart | [Rehearsal](reports/http-rehearsal-v1.json) |
| Supply chain | Zero known advisories in the recorded Python/npm scans; 133-component SBOM | [Supply-chain scope](SUPPLY_CHAIN.md) |

**Interpret the numbers carefully:** 170 backend cases are transformations of 17 semantic scenarios, not independent attacks. The downloaded sample contains five previously inspected scenario groups. Its demonstrated model split has 155 unique training records and no independently reviewed event-level labels. Accuracy, recall and false-positive claims are therefore unavailable for that dataset.

## From telemetry to a defensible investigation

```mermaid
flowchart LR
    A[Original telemetry] --> B[Hash + provenance]
    B --> C[Accepted records]
    B --> D[Retained rejections]
    C --> E[Behavioral rules]
    C --> F[EDA + statistical experiments]
    E --> G[Evidence graph + timeline]
    G --> H[Competing hypotheses]
    H --> I[Independent review]
    I --> J[Dry-run recommendation]
    F --> K[Reviewed model registry]
    K --> G
```

The console covers investigation, evidence inspection, context, rule regression, datasets/EDA, experiments and model review. The API enforces role boundaries; production configuration additionally requires an operator-provisioned issuer/subject/account match behind an isolated identity gateway.

<details>
<summary><strong>See dataset and model screens</strong></summary>

![Dataset provenance and exploratory analysis](reports/datasets-v1.png)
![Statistical model experiments and evidence-linked scores](reports/models-v1.png)

These screenshots use clearly synthetic browser-test datasets. Real-log results are recorded separately in the integration report.
</details>

## Run locally

Requirements: **Python 3.12**, **Node.js 24**, and PowerShell for the launcher. Use a disposable local workspace with synthetic/public research data.

```powershell
git clone https://github.com/darshnoor30/SentinelX.git
cd SentinelX
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.lock
npm --prefix frontend ci
.\Run-SentinelX.ps1
```

Create your named administrator when prompted, open **http://localhost:3000**, sign in through the individual-account section, and select **Connect / refresh**. No shared access token is required. The launcher creates a local database; do not point a demo at valuable evidence.

Start with **Detection lab → Run multisource exercise**, then open a finding and inspect its original records. Follow the [four-minute demonstration](docs/DEMO.md) for the full story.

### Reproduce the checks

```powershell
.\.venv\Scripts\python.exe -m pytest backend/tests -q
npm --prefix frontend run build
$env:SX_PYTHON = (Resolve-Path .venv/Scripts/python.exe).Path
npx --prefix frontend playwright install chromium
npm --prefix frontend test
```

The browser test starts its own local servers; stop the demo launcher first. See [TESTING.md](TESTING.md) for ports, custom build directories and test boundaries. The optional PostgreSQL test uses a dedicated test service and isolated temporary schema.

## Data, models and boundaries

The external sample comes from a pinned Splunk Attack Data revision; raw files are **not bundled in this repository**. [DATA_CARD.md](DATA_CARD.md) documents the source, hashes, supported schemas, exclusions and limitations. Raw source licences remain applicable independently of this project's licence.

The model component compares standard z-score and robust median/MAD baselines. It uses causal features and training-only transforms, stores inspectable JSON artifacts and requires independent activation. A separate frozen-benchmark workflow accepts complete, provenance-bearing labels from an author and a different reviewer. That mechanism does not create ground truth or establish accuracy by itself. See [MODEL_CARD.md](MODEL_CARD.md).

**Known limits:** full-history replay constrains scale; public PostgreSQL/container/TLS/SSO acceptance is unfinished; no representative independent labelled benchmark exists. Hashes establish local consistency, not truthful source collection or immutability against a compromised host holding the signing key. [SECURITY.md](SECURITY.md) explains the threat model.

## Engineering map

- [Architecture](ARCHITECTURE.md) and [data model](DATA_MODEL.md)
- [Detection engineering](DETECTION_ENGINEERING.md) and [API reference](API.md)
- [Security model](SECURITY.md) and [production launch gates](PRODUCTION.md)
- [Validation evidence](TESTING.md), [SBOM](reports/sbom.cdx.json) and [remaining gaps](REVIEW_V1.md)
- [Contributing](CONTRIBUTING.md) and [changelog](CHANGELOG.md)

## Author and licence

**Darshnoor Kaur** · [GitHub](https://github.com/darshnoor30)

MIT-licensed project code. Public upstream datasets and third-party dependencies retain their own licences. Built with AI-assisted development; the repository exposes implementation, tests, evidence and limitations for review.
