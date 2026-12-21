# NEXUS manual test run

Use these ten samples in order. Each upload is only a dependency inventory; nothing in these files is an installer or executable payload. Do not install the old package versions.

## How to run each case

1. Start the NEXUS API and dashboard as described in the main README.
2. In the dashboard, enter the test label shown below, choose the matching file, and select **Analyze Project**.
3. Wait for the scan status. If advisory feeds are unavailable, record that warning; do not interpret an empty result as a clean scan.
4. Capture a screenshot that includes the project title, summary cards, findings and any warning. For SBOMs, include the dependency map if possible.
5. Send the screenshot here with the test number. I will review it, explain any mismatch and then mark that one item complete in the NEXUS Notion checklist with the current India time.

Run the tests one at a time so each report has an unambiguous name. Use the test label below in the project name field. **Do not check the Notion boxes yourself; we will mark them after screenshot review.**

## Test order

| # | Dashboard project name | File to upload | What it checks | Expected pattern from the live feed check on 20 Dec 2026 |
| --- | --- | --- | --- | --- |
| 01 | `01 empty input` | `01-empty-control/requirements.txt` | Empty-file validation | NEXUS should reject it with “No supported Python package components were found”. No report should be treated as a clean result. |
| 02 | `02 low requests` | `02-low-requests/requirements.txt` | A small, low-priority result | 1 component; 3 low findings were returned in the live check. |
| 03 | `03 certifi` | `03-certifi/requirements.txt` | Advisory evidence with low and moderate scores | 1 component; low and moderate findings. |
| 04 | `04 idna` | `04-idna/requirements.txt` | Another single-package advisory mix | 1 component; low and moderate findings. |
| 05 | `05 django docutils` | `05-moderate-django-docutils/requirements.txt` | Moderate prioritization | 1 component; moderate findings. |
| 06 | `06 wagtail` | `06-moderate-wagtail/pyproject.toml` | `pyproject.toml` manifest parsing | 1 component; low and moderate findings. |
| 07 | `07 weblate` | `07-moderate-weblate/requirements.txt` | A second manifest and advisory mix | 1 component; low and moderate findings. |
| 08 | `08 JSON Django SBOM` | `08-json-django-mixed/sbom.cdx.json` | CycloneDX JSON, two components and one declared edge | 2 components, 1 edge; low, moderate and high findings. |
| 09 | `09 XML Django SBOM` | `09-xml-django-high/sbom.cdx.xml` | CycloneDX XML parsing and higher-priority findings | 1 component; low, moderate and high findings. |
| 10 | `10 mixed dependency graph` | `10-mixed-risk/sbom.cdx.json` | Several packages and declared dependency edges | 5 components, 3 edges; low, moderate and high findings. |

## Reading differences

The expected patterns above are from one successful public OSV/EPSS/KEV check on 20 December 2026. The exact advisory count can change as public databases update. Missing feed access produces warnings and can leave findings absent or unscored. Send the screenshot anyway and include any visible warning.

NEXUS priority is an evidence-weighted triage score using available CVSS, EPSS and CISA KEV inputs, with missing inputs omitted. It can differ from the raw CVSS label on an advisory; a CVSS 9.8 record does not automatically mean the NEXUS priority card says “critical.” Review the score and evidence shown for each finding.

A “high” result means the package/version has matching advisory evidence in the feeds at that time. It does not prove that an application is exploitable or that the vulnerable code path is reachable. These examples do not contain application code and are safe to upload as data.

