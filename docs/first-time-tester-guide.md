# First-time tester guide

This guide is for a developer who wants to check a Python project's dependency inventory with NEXUS. NEXUS is a defensive inventory and advisory review tool. It does not install packages, inspect hosts, or execute project code.

## Before release

The current NEXUS build is local and has not been published. To let another person test it today, share the repository folder through a trusted private route or work together on the same computer. Do not send secrets, private package credentials, or unreviewed project files. When NEXUS is released, replace the private folder step with the official repository/release URL and publish a checksum for the release archive.

## Start NEXUS on Windows

Install Python 3.11 or newer and Node.js 20 or newer. In PowerShell, change to the repository folder:

```powershell
cd "C:\path\to\nexus"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
```

If PowerShell blocks `.ps1` activation scripts, do not change the system execution policy. Use the virtual-environment Python executable directly as shown below. In a second PowerShell window:

```powershell
cd "C:\path\to\nexus\frontend"
npm.cmd install
npm.cmd run dev
```

In the first window, from the repository root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn nexus.api:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:5173. Keep both server windows open while testing. The API binds to loopback on this computer only.

## Try the supplied test kit

1. In **Run a dependency review**, set the project name to `tester-demo`.
2. Choose `examples\tester-kit\requirements-intentionally-vulnerable.txt` and click **Analyze Project**.
3. Review returned advisories. Search for Django or urllib3 and click a finding to see its explanation and any fixed version included by OSV.
4. Repeat with `examples\tester-kit\sbom-intentionally-vulnerable.cdx.json`. Its supplied dependency edges should make the package graph non-empty.
5. Try the **JSON** and **HTML report** buttons.

The sample uses old package versions associated with specific historical advisories. It is only a fake inventory: do not install it. Public advisory feeds are live and their contents can change. Some results may remain `unknown` when severity, EPSS, KEV, or fix metadata is missing. A warning about an unavailable feed means the scan did not complete all intelligence checks; it is not a clean bill of health.

## Try a real project

Use a pinned Python `requirements.txt`/`.in`, exact-pinned dependencies in `pyproject.toml`, or a CycloneDX JSON/XML SBOM produced by your existing build process. NEXUS currently matches Python/PyPI packages only. Manifest-only inputs show package inventory but do not infer transitive graph edges; use an SBOM with dependency relationships for the graph view.

NEXUS reads the file locally and sends package names and versions to OSV for matching. It may request EPSS scores for returned CVE identifiers and download CISA KEV data. It does not upload source code or require an API key. Do not submit files containing embedded credentials or unrelated secrets.

After analysis, review the finding's advisory IDs, evidence, affected package version, and fixed versions. Confirm a proposed upgrade against the package maintainer and your own compatibility tests before changing a real project. NEXUS priority is a triage heuristic, not proof of exploitability.

## Test installation and API without the browser

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
Invoke-RestMethod http://127.0.0.1:8000/api/health
```

The current automated test suite should report 15 passing tests. Open http://127.0.0.1:8000/docs for the local API reference.

## Current release limits

There is no public release yet. NEXUS has not been evaluated against a severity-only baseline, and it has no independent performance benchmark. A consumer cannot yet install it from a public repository or package registry; when release is requested, publish the reviewed source, setup instructions, checksum, and these limitations together.
