from __future__ import annotations

import networkx as nx
from dataclasses import replace
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
import tomllib

from .intel import ScanOutcome, fetch_json, live_enrichment, normalize_findings
from .inventory import custom_index_policy, parse_inventory
from .lockfiles import LOCKFILES, marker_ambiguities, parse_lockfile, parent_constraints
from .manifests import declarations
from .metadata import estimated_edges, release_metadata
from .graph_metrics import exposure_metrics, graph_roots
from .licenses import license_policy, license_fallback
from .remediation import simulate_upgrade
from .waivers import matching_waivers
from .scoring_config import MAX_EXPOSURE_ROOTS
from .models import RiskAssessment
from .risk import evidence_confidence, score_buckets, score_finding
from .storage import Store


def analyze(name: str, filename: str, content: str, store: Store, offline: bool = False, getter=None, *, waivers=(), now=None) -> tuple[int, list[str]]:
    basename = Path(filename).name
    manifest = basename == "pyproject.toml" or Path(filename).suffix.lower() in {".txt", ".in"}
    input_warnings = []
    non_pypi = False
    if manifest:
        packages, input_warnings, non_pypi = declarations(basename, content)
        edges = []
    else:
        packages, edges = parse_inventory(filename, content)
    constraints_by_child = parent_constraints(basename, content) if basename in LOCKFILES else {}
    # Isolation is name-wide within one inventory: a plain declaration must
    # never cause an internal package name to reach public intelligence APIs.
    isolated_names = {package.normalized_name for package in packages if package.non_pypi or package.custom_index}
    custom_names = {package.normalized_name for package in packages if package.custom_index}
    if isolated_names:
        packages = [replace(package,
            non_pypi=package.non_pypi or (package.normalized_name in isolated_names and package.normalized_name not in custom_names),
            custom_index=package.custom_index or package.normalized_name in custom_names)
            for package in packages]
    if not packages:
        raise ValueError("No supported Python package components were found in the supplied inventory")
    warnings: list[str] = []
    gaps: list[dict] = []
    feeds: dict = {}
    custom, mixed = custom_index_policy(content) if filename.lower().endswith((".txt", ".in")) else (False, False)
    if basename in LOCKFILES:
        _, _, custom = parse_lockfile(basename, content)
        if basename != "Pipfile.lock":
            for ambiguous in marker_ambiguities(content):
                gaps.append({"source": "inventory", "state": "marker_ambiguity", "name": ambiguous})
    elif basename == "pyproject.toml":
        tool = tomllib.loads(content).get("tool", {})
        uv = tool.get("uv", {})
        custom = bool(tool.get("poetry", {}).get("source") or any(
            key in uv for key in ("index", "index-url", "extra-index-url", "find-links", "sources")
        ))
    isolated = {p.key for p in packages if p.non_pypi or p.custom_index}
    custom |= non_pypi and not any(not p.non_pypi for p in packages)
    if custom:
        gaps.append({"source": "osv", "state": ScanOutcome.CUSTOM_INDEX})
        matches, epss, kev = [], {}, set()
        warnings.append("Custom index detected. Public advisory checks skipped for this inventory.")
        if mixed:
            warnings.append("dependency_confusion_warning: Dependency confusion risk when public and custom indexes mix.")
    elif offline:
        gaps.append({"source": "osv", "state": ScanOutcome.OFFLINE})
        matches, epss, kev = [], {}, set()
        warnings.append("Offline mode: advisory feeds were not queried")
    else:
        resolved = [package for package in packages if package.version and package.key not in isolated]
        if len(resolved) != len(packages):
            gaps.append({"source": "inventory", "state": "unresolved_version"})
        if resolved:
            args = (resolved,) if getter is None else (resolved, getter)
            matches, epss, kev, warnings = live_enrichment(*args, cache=store, gaps=gaps, feeds=feeds)
        else:
            matches, epss, kev = [], {}, set()
    metadata = {} if custom else release_metadata([p for p in packages if p.key not in isolated], store, getter or fetch_json, offline, gaps)
    if manifest and metadata:
        edges = estimated_edges(packages, metadata)
    warnings = input_warnings + warnings
    findings = normalize_findings(matches, epss, kev)
    graph = nx.DiGraph()
    graph.add_nodes_from(p.key for p in packages)
    graph.add_edges_from((a, b) for a, b in edges if a in graph and b in graph)
    declared_roots = tuple(p.key for p in packages) if manifest else ()
    roots = graph_roots(graph, declared_roots)
    topology = exposure_metrics(graph, declared_roots, max_roots=MAX_EXPOSURE_ROOTS)
    roots_truncated = len(roots) > MAX_EXPOSURE_ROOTS
    if roots_truncated:
        gaps.append({"source": "graph", "state": "roots_truncated"})
    # Edges run from a package to its declared dependency; ancestors are the
    # packages whose dependency chain reaches the vulnerable package.
    reachable = {node: len(nx.ancestors(graph, node)) for node in graph}
    max_reach = max(reachable.values(), default=0)
    for finding in findings:
        score_finding(finding, reachable.get(finding.package.key, 0), max_reach)
    package_rows = [p.__dict__ | {
        "key": p.key, "normalized_name": p.normalized_name, "resolved_version": p.version or None,
        **topology[p.key],
        **metadata.get(p.key, {}),
    } for p in packages]
    if custom:
        for row in package_rows:
            row["verification_status"] = "unverified_custom_index"
    by_package = defaultdict(list)
    for finding in findings:
        by_package[finding.package.key].append(finding)
    serialized_findings = []
    now = now or datetime.now(UTC)
    for package in packages:
        advisories = by_package[package.key]
        details = metadata.get(package.key, {})
        relevant = [gap for gap in gaps if gap.get("package_key", package.key) == package.key]
        if package.key in isolated:
            state = "unverified_custom_index_public_enrichment_skipped" if package.custom_index else "unverified_non_pypi_public_enrichment_skipped"
            relevant.append({"source": "inventory", "state": state, "package_key": package.key})
        if details.get("project_health", {}).get("archived") is None:
            relevant.append({"source": "deps_dev_project", "state": "archive_status_unknown"})
        score, severity, buckets, reasons = score_buckets(package, advisories, details)
        malicious = any(f.is_malicious for f in advisories)
        fixed = sorted({version for f in advisories for version in f.fixed_versions})
        upgrade = {}
        if malicious or (advisories and not offline):
            upgrade = simulate_upgrade(
                package, fixed, getter or fetch_json, now, malicious=malicious,
                constraints=constraints_by_child.get(package.normalized_name, ()),
                parent_constraints_known=(manifest and graph.in_degree(package.key) == 0) or package.normalized_name in constraints_by_child,
                source_lines=[f"{package.normalized_name}=={package.version}\n"] if manifest and package.version else (),
            )
        expression = " AND ".join(f"({value})" for value in details.get("licenses", [])) or None
        license_info = license_fallback(expression, pypi_license=details.get("license") or details.get("license_expression"), classifiers=details.get("classifiers", ()))
        license_risk, license_warnings = license_info["risk"], license_info["warnings"]
        expression = license_info["expression"]
        shared = RiskAssessment(
            name=package.name, normalized_name=package.normalized_name, purl=package.purl,
            requested_spec=package.requested_spec, resolved_version=package.version or None,
            scope=package.scope, **topology[package.key], roots_truncated=roots_truncated,
            risk_score=score, severity_label=severity, score_buckets=buckets, reasons=reasons,
            fixed_version=upgrade.get("fixed_version"), safe_upgrade_status=upgrade.get("status", "not_applicable"),
            remediation=upgrade, license=expression, license_risk=license_risk, license_warnings=license_warnings,
            epss_max=max((f.epss for f in advisories if f.epss is not None), default=None),
            epss_model_version=feeds.get("epss", {}).get("model_version"),
            is_kev=any(f.kev for f in advisories), is_malicious=malicious,
            verification_status="unverified_custom_index" if package.custom_index else "unverified_non_pypi" if package.non_pypi else "unverified_custom_index" if custom else "partial" if relevant else "checked",
            confidence=0 if custom or offline else evidence_confidence(relevant), data_gaps=relevant,
        )
        for finding in advisories:
            active, expired = matching_waivers(package, {finding.advisory_id, *finding.aliases}, {reason.rule_id for reason in reasons}, waivers, now)
            assessment = shared.model_copy(update={
                "waived": bool(active), "waiver_status": "active" if active else "expired" if expired else "not_applicable",
                "active_waivers": active, "expired_waivers": expired,
            })
            serialized_findings.append(finding.to_dict() | {"assessment": assessment.model_dump(mode="json")})
    outcome = gaps[0]["state"] if gaps else ScanOutcome.MATCHED if matches else ScanOutcome.NO_KNOWN_MATCH
    clean_count = sum(1 for row in package_rows if row.get("verification_status", "checked") == "checked" and row.get("version", row.get("resolved_version")) and not by_package.get(row["key"]))
    evidence = {
        "outcome": outcome,
        "confidence": 0.0 if custom or offline or any(g["source"] == "osv" for g in gaps) else 0.5 if gaps else 1.0,
        "data_gaps": gaps,
        "feeds": feeds,
        "roots_truncated": roots_truncated,
        "total_roots": len(roots),
        "evaluated_roots": min(MAX_EXPOSURE_ROOTS, len(roots)),
        "root_provenance": "declared" if declared_roots else "inferred",
        "graph_status": "Declared / Estimated" if manifest else "Resolved (Ground Truth)" if edges else "Unknown",
        "no_known_match_count": len(packages) - len({m["package"].key for m in matches}) if not gaps else 0,
        "clean_count": clean_count,
    }
    project_id = store.save_scan(name, package_rows, edges, serialized_findings, evidence=evidence)
    return project_id, warnings

