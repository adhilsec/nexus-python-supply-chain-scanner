from __future__ import annotations

import html
import json
from typing import Any
from .presentation import sanitize_finding
from .waivers import reevaluate_scan


def json_report(project: dict[str, Any]) -> str:
    project = reevaluate_scan(project)
    findings = [sanitize_finding(finding) for finding in project.get("findings", [])]
    return json.dumps({**project, "findings": findings}, indent=2, sort_keys=True)


def html_report(project: dict[str, Any]) -> str:
    project = reevaluate_scan(project)
    findings = [sanitize_finding(finding) for finding in project.get("findings", [])]
    assessments = [f["assessment"] for f in findings if isinstance(f.get("assessment"), dict)]
    evidence = "".join(
        "<details><summary>Stage 2 evidence</summary><pre>"
        + html.escape(json.dumps(assessment, indent=2), quote=True)
        + "</pre></details>"
        for assessment in assessments
    )
    rows = "\n".join("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(*(html.escape(str(v)) for v in (f["package"]["name"] + "@" + f["package"]["version"], f["advisory_id"], f["priority"], f["score"], f["summary"]))) for f in findings)
    title = html.escape(str(project.get("name", "")))
    outcome = html.escape(str(project.get("outcome", "unknown")))
    title += f"</p><p>Intelligence outcome: {outcome}"
    return f"<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>NEXUS report</title><style>body{{font:16px system-ui;max-width:1100px;margin:3rem auto;padding:0 1rem;color:#17202a}}table{{width:100%;border-collapse:collapse}}td,th{{border-bottom:1px solid #ddd;padding:.7rem;text-align:left}}th{{background:#f4f6f7}}</style><h1>NEXUS security report</h1><p>Project: {title}</p><p>{len(project.get('packages', []))} packages · {len(findings)} findings</p><table><thead><tr><th>Package</th><th>Advisory</th><th>Priority</th><th>Score</th><th>Summary</th></tr></thead><tbody>{rows}</tbody></table>{evidence}<p>Scores are explainable triage signals, not proof of exploitability.</p></html>"

