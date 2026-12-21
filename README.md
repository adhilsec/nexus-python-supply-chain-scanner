# NEXUS

NEXUS is a local-first, defensive Python software supply chain review tool. It imports pinned Python requirements and supplied CycloneDX JSON/XML SBOMs, stores inventories and findings in SQLite, and can query public OSV.dev, FIRST EPSS, and CISA KEV data. It does not scan hosts, execute package code, or attempt exploitation.

## Quick start

For a first-time tester walkthrough and safe example inputs, see [docs/first-time-tester-guide.md](docs/first-time-tester-guide.md) and [examples/tester-kit](examples/tester-kit/README.md). For the ten manual report tests, follow [docs/manual-test-runbook.md](docs/manual-test-runbook.md).

Requires Python 3.11+, Node.js 20+, and npm. From this repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
cd frontend
npm install
npm run dev
```

In a second terminal at the repository root, run `python -m uvicorn nexus.api:app --app-dir backend --reload` (or activate the virtual environment first). Open http://127.0.0.1:5173. The API is at http://127.0.0.1:8000/docs. SQLite is created as `nexus.sqlite3` in the current directory. Set `NEXUS_DB` to choose another path.

CLI example:

```powershell
nexus examples/requirements.txt --name example-project
nexus examples/requirements.txt --name offline-inventory --offline
```

Pinned `requirements*.txt`/`.in`, `pyproject.toml` dependencies pinned with `==`, and CycloneDX JSON/XML are accepted. Manifest imports record direct dependencies. Transitive relationships are available only when supplied explicitly in CycloneDX dependency edges. Components with non-PyPI purls are ignored.

## Risk model

The score uses available CVSS severity (45%), EPSS probability (25%), and CISA KEV inclusion (30%); absent evidence is removed and remaining weights are normalized. Dependency graph reach can increase a score by up to 15%. Missing all three advisory signals yields `unknown`, never a fabricated zero severity. A finding includes the factors used and fixed versions reported by OSV. Validate recommendations against upstream package releases before changing production dependencies.

The score is a project-specific triage heuristic, not a validated probability of compromise or a claim that it outperforms severity-only ranking. The CI gate fails at `high` by default when explicitly run; tune this policy for a project and inspect generated findings.

## API

- `GET /api/health`, `GET /api/projects`
- `POST /api/scans` multipart fields: `name`, `file`, optional `offline`
- `GET /api/projects/{id}`, `/graph`, `/report.json`, `/report.html`

Uploads are limited to 2 MiB and not written to disk. Network queries use an explicit HTTPS allowlist for public intelligence feeds and have short timeouts. Feed failures appear as warnings, while no advisory feed is a clean bill of health. CycloneDX XML DTD and entity declarations are rejected. All processing and stored data stay local. Bind the API only to loopback for local use.

## Checks

The Stage 2 assessment appears under each finding's JSON `assessment` field. Legacy finding fields remain available. The four bucket caps are 45 for vulnerability evidence, 15 for pinning hygiene, 15 for maintenance, and 25 for provenance. The provenance hook defaults to zero. Confirmed malicious advisories score 100, and KEV matches have a floor of 90.

Candidate verification uses OSV and PyPI metadata. Scans with unknown parent constraints withhold a verified upgrade. The optional multipart `waiver_file` accepts a JSON list or an object with a `waivers` list. Waivers are evaluated at scan time and keep the raw finding and score. License policy supports SPDX AND, OR, and WITH expressions. The API records capped graph paths and announces when it evaluates fewer than all roots.

Stages 0–3 are implemented and verified. The current checkpoint passes backend compilation, 124 pytest tests with 20 subtests and 0 setup errors, plus the Vite production build with zero errors. One existing Starlette/httpx deprecation warning remains.

Stage 2 preserves declaration scopes, extras, markers, hashes, requested versus resolved versions, parent constraints, inferred-root provenance, OpenVEX expiry, and isolation data gaps. Exposure paths use shortest paths from up to 16 roots. Stage 3 provides SPDX/SARIF/OpenVEX-shaped exports, scan diffs, and the Dashboard V2 component set.

The current Stage 2 checkpoint reads pinned packages from Poetry, Pipenv, and uv lockfiles. It imports supported, unambiguous dependency edges from Poetry and uv. Pipenv lockfiles supply an inventory without parent links. Declared custom sources prevent public lookups. Stage 1 and Stage 2 feed behavior is covered by mocked tests; live feed downloads and HTTP/2 negotiation remain environment-dependent and are not claimed as live verification. See [SECURITY.md](SECURITY.md) for the DNS pinning limitation.

Stage 1 passed backend compilation, 36 pytest tests and 20 subtests, and the Vite production build. Pytest reports one Starlette TestClient deprecation warning. Scan outcomes, confidence, and data gaps persist in SQLite and appear in project JSON and the dashboard. Online scans use daily EPSS and KEV snapshots through the allowlisted transport. Mock tests cover snapshot fallback and the 12-request concurrency cap. Advisory links are checked at the backend and dashboard boundaries. Live feed downloads and HTTP/2 negotiation remain unverified. See [SECURITY.md](SECURITY.md) for the DNS pinning limitation.

Run tests with a fresh process-scoped temporary directory (Windows-safe):

```powershell
$env:PYTHONPATH="backend"
$root = Join-Path $env:TEMP ("nexus_py_" + [guid]::NewGuid().ToString("N"))
$bt = Join-Path $root "bt"
New-Item -ItemType Directory -Force -Path $bt | Out-Null
$env:TMP = $root; $env:TEMP = $root
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=$bt
```

Build the dashboard with `cd frontend; npm run build`. The seven mounted Dashboard V2 components are ScanComposer, KpiStrip, FindingsTable, EvidenceDrawer, DependencyGraph, HistoryAndDiff, and ExportMenu.

## Current boundaries

- Python/PyPI only; no other ecosystem matching or package installation.
- No automated dependency resolver. Requirements must be pinned; pyproject dependency ranges that are not exact pins are rejected.
- OSV supplies version/advisory matching; EPSS and KEV coverage requires compatible CVE identifiers. Feed data and connectivity can change.
- CycloneDX supplied relationships are preserved; manifest-only inputs cannot infer transitive dependency edges.
- No authentication because the service is designed for loopback only. Do not expose it on a shared network.
- Baseline evaluation, performance benchmarks, signed builds, and a public release are not included in this local v0.1 implementation.

| Scope | Status |
|---|---|
| Stages 0–3 | Implemented and verified |
| CycloneDX export | Honest HTTP 501/unavailable stub without the official library |
| Poetry `^` / `~` ranges | Raw text preserved; conservative `no_fix` with candidate and unverified note |
| CycloneDX edge-level parent constraints | Ref-only edges remain empty; no guessed ranges |
| Stages 4–6 | `UNSPECIFIED_IN_REPO` |
# Verification status (2026-12-20)

Current verified checkpoint: **124 pytest tests passed**, **20 subtests passed**,
0 setup errors, one existing Starlette/httpx deprecation warning. Backend
compilation and the Vite production build both pass.

Export support currently includes SPDX 2.3-shaped JSON, SARIF 2.1.0-shaped JSON,
OpenVEX-style JSON, scan diffs, and an honest HTTP 501 response when
`cyclonedx-python-lib` is unavailable. No unvalidated CycloneDX 1.7 compliance
claim is made.

Known limitations include DNS pre-resolution TOCTOU, unverified live HTTP/2 and
feed behavior, the 16-root graph cap, unknown archive status, and parked
`pylock.toml` / deps.dev `GetRequirements` support.
