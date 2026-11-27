"""Generate a CycloneDX 1.5 inventory from installed Python metadata and npm lockfile.
This inventory is distinct from advisory scan results; licenses/hashes need enrichment.
"""
import importlib.metadata
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

root = Path(__file__).resolve().parents[1]
components = []
for package in sorted(importlib.metadata.distributions(), key=lambda p: p.metadata["Name"].lower()):
    name, version = package.metadata["Name"], package.version
    components.append({"type": "library", "name": name, "version": version, "purl": f"pkg:pypi/{name.lower().replace('_', '-')}@{version}", "bom-ref": f"python:{name}@{version}"})
lock = root / "frontend/package-lock.json"
if lock.exists():
    for location, package in json.loads(lock.read_text())["packages"].items():
        if not location:
            continue
        name = location.split("node_modules/")[-1]
        components.append({"type": "library", "name": name, "version": package["version"], "bom-ref": "npm:" + location,
                           "purl": f"pkg:npm/{name.replace('@', '%40')}@{package['version']}"})
bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:" + str(uuid4()), "version": 1,
       "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(), "component": {"type": "application", "name": "SentinelX", "version": "1.0.0"},
                    "properties": [{"name": "scope", "value": "Python build/test environment and npm lockfile inventory; excludes base OS/container layers"}, {"name": "python", "value": platform.python_version()}]},
       "components": components}
(root / "reports").mkdir(exist_ok=True)
(root / "reports/sbom.cdx.json").write_text(json.dumps(bom, indent=2), encoding="utf-8")
print(f"Inventoried {len(components)} components")
