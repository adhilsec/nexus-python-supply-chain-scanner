from __future__ import annotations

import math
import re

from .models import Finding, RiskReason
from . import scoring_config as config
from .scoring_config import KEV_MINIMUM_SCORE, MALICIOUS_ADVISORY_SCORE


def score_buckets(package, findings, metadata, *, dev_weight=1.0, provenance_hook=None):
    reasons = []
    totals = dict.fromkeys(config.BUCKET_CAPS, 0.0)

    def add(rule, bucket, points, evidence):
        applied = min(max(0.0, points), config.BUCKET_CAPS[bucket] - totals[bucket])
        totals[bucket] += applied
        reasons.append(RiskReason(rule_id=rule, bucket=bucket, points=round(applied, 2), evidence=evidence))

    malicious = any(f.is_malicious for f in findings)
    kev = any(f.kev for f in findings)
    for finding in sorted(findings, key=lambda item: (-(item.severity or 0), item.advisory_id)):
        if finding.is_malicious or finding.severity is None:
            continue
        probability = finding.epss
        multiplier = next((factor for threshold, factor in config.EPSS_MULTIPLIERS if probability is not None and probability >= threshold), 1.0)
        weight = max(0, min(1, dev_weight)) if package.scope == "dev" else 1
        percentile = getattr(finding, "epss_percentile", None)
        percentile_factor = next((factor for threshold, factor in config.EPSS_PERCENTILE_MULTIPLIERS if percentile is not None and percentile >= threshold), 1.0)
        add("cvss_epss", "vulnerability", finding.severity / 10 * 45 * multiplier * percentile_factor * weight, finding.advisory_id)
    spec = package.requested_spec
    triggers = {
        "unpinned": spec == "" and not package.version,
        "open_range": bool(spec and not package.version and spec.startswith((">", ">=")) and "<" not in spec),
        "missing_hash": spec is not None and not package.hashes,
        "yanked": metadata.get("yanked") is True,
        "cooldown": metadata.get("fresh_release") is True,
    }
    for rule, triggered in triggers.items():
        if triggered:
            add(rule, "hygiene", config.HYGIENE_POINTS[rule], rule.replace("_", " "))
    health = metadata.get("project_health") or {}
    if health.get("archived") is True:
        add("archived", "maintenance", config.MAINTENANCE_POINTS["archived"], "Repository is archived")
    if any(score < config.LOW_SCORECARD for score in health.get("checks", {}).values()):
        add("low_scorecard", "maintenance", config.MAINTENANCE_POINTS["low_scorecard"], "At least one Scorecard check is below policy")
    if health.get("archived") is None:
        reasons.append(RiskReason(rule_id="archive_unknown", bucket="maintenance", points=0, evidence="Archive status unavailable"))
    if health.get("source_repo") in (None, ""):
        add("missing_repo", "maintenance", config.MAINTENANCE_POINTS["missing_repo"], "Source repository is missing")
    points, summary = provenance_hook(package, metadata) if provenance_hook else (0, "Provenance stage not evaluated")
    add("provenance_hook", "provenance", points, summary)
    score = 100 if malicious else max(90 if kev else 0, min(100, sum(totals.values())))
    label = next(label for threshold, label in config.SEVERITY_THRESHOLDS if score >= threshold)
    return round(score, 2), label, {key: round(value, 2) for key, value in totals.items()}, reasons


def evidence_confidence(gaps):
    sources = {gap["source"] for gap in gaps}
    return round(max(0, 1 - sum(config.CONFIDENCE_DEDUCTIONS.get(source, config.DEFAULT_GAP_DEDUCTION) for source in sources)), 2)

_METRICS = {"AV": ("N", "A", "L", "P"), "AC": ("L", "H"), "PR": ("N", "L", "H"), "UI": ("N", "R"), "S": ("U", "C"), "C": ("H", "L", "N"), "I": ("H", "L", "N"), "A": ("H", "L", "N")}


def cvss_v3_base(vector: str) -> float | None:
    try:
        parts = dict(bit.split(":", 1) for bit in vector.split("/")[1:])
        if any(key not in _METRICS or value not in _METRICS[key] for key, value in parts.items()) or not all(k in parts for k in _METRICS):
            return None
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[parts["AV"]]
        ac = {"L": .77, "H": .44}[parts["AC"]]
        ui = {"N": .85, "R": .62}[parts["UI"]]
        scope = parts["S"] == "C"
        pr = ({"N": .85, "L": .68, "H": .5} if scope else {"N": .85, "L": .62, "H": .27})[parts["PR"]]
        impact = 1 - math.prod(1 - v for v in ({"H": .56, "L": .22, "N": 0}[parts[k]] for k in ("C", "I", "A")))
        if impact <= 0:
            return 0.0
        impact_sub = (7.52 * (impact - .029) - 3.25 * ((impact - .02) ** 15)) if scope else 6.42 * impact
        exploit = 8.22 * av * ac * pr * ui
        score = min(1.08 * (impact_sub + exploit), 10) if scope else min(impact_sub + exploit, 10)
        return math.ceil(score * 10) / 10
    except (KeyError, ValueError, ZeroDivisionError):
        return None


def score_finding(finding: Finding, reach: int = 0, max_reach: int = 0) -> Finding:
    if finding.is_malicious:
        finding.score, finding.priority = MALICIOUS_ADVISORY_SCORE, "critical"
        finding.reasons = ["Confirmed malicious package advisory. Remove the package and review credential exposure if it ran."]
        return finding
    # Missing evidence never becomes a zero severity or zero probability claim.
    evidence = []
    if finding.severity is not None:
        evidence.append((finding.severity / 10, .45, "CVSS severity available"))
    if finding.epss is not None:
        evidence.append((finding.epss, .25, "EPSS exploitation probability available"))
    if finding.kev:
        evidence.append((1.0, .30, "CISA KEV lists this CVE as exploited"))
    if not evidence:
        finding.score, finding.priority = 0.0, "unknown"
        finding.reasons = ["No severity, EPSS, or KEV evidence; prioritize manual review"]
        return finding
    numerator = sum(value * weight for value, weight, _ in evidence)
    denominator = sum(weight for _, weight, _ in evidence)
    score = numerator / denominator
    if max_reach:
        reach_factor = 1 + min(reach / max_reach, 1) * .15
        score = min(1.0, score * reach_factor)
        if reach:
            evidence.append((0, 0, f"Dependency graph reach: {reach} downstream package(s)"))
    finding.score = round(score * 100, 1)
    if finding.kev:
        finding.score = max(KEV_MINIMUM_SCORE, finding.score)
    finding.priority = "critical" if finding.score >= 90 else "high" if finding.score >= 70 else "moderate" if finding.score >= 40 else "low"
    finding.reasons = [reason for _, _, reason in evidence]
    if finding.fixed_versions:
        finding.reasons.append("A fixed version is listed by OSV")
    else:
        finding.reasons.append("No fixed version was supplied by OSV; verify upstream guidance")
    return finding

