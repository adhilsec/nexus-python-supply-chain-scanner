# NEXUS V2 manual test pack

Run each case in the dashboard, one at a time. Record the project name as `V2-01` through `V2-10`, upload the listed file, and save the JSON or HTML report. Send the screenshot/report after each run for V1/V2 comparison.

| Test | File | V2 capability |
|---|---|---|
| 01 | `01-clean-pinned/requirements.txt` | clean count and baseline |
| 02 | `02-low-risk/requirements.txt` | low advisory prioritization |
| 03 | `03-moderate-risk/requirements.txt` | moderate findings |
| 04 | `04-high-risk/sbom.cdx.json` | high-risk SBOM graph |
| 05 | `05-mixed-graph/sbom.cdx.json` | dependency graph and reach |
| 06 | `06-private-index/requirements.txt` | custom-index isolation |
| 07 | `07-non-pypi/requirements.txt` | direct URL/non-PyPI isolation |
| 08 | `08-unresolved-includes/requirements.txt` | unresolved spec and structured include gap |
| 09 | `09-xml-sbom/sbom.cdx.xml` | XML parsing and graph |
| 10 | `10-multi-risk/sbom.cdx.json` | mixed risk, remediation and report export |

V2 is expected to show evidence, confidence, verification status, data gaps, root provenance, and explainable scores; V1 generally showed only component/advisory counts and severity.
