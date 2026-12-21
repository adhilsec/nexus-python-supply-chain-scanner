import pytest

from nexus.models import Finding, Package, RiskAssessment
from nexus.risk import evidence_confidence, score_buckets


@pytest.mark.parametrize(("malicious", "kev", "expected"), [(True, False, 100), (False, True, 90)])
def test_bucket_override(malicious, kev, expected):
    package = Package("demo", "1")
    finding = Finding(package, "OSV-test", "", severity=1, kev=kev, is_malicious=malicious)
    assert score_buckets(package, [finding], {})[:2] == (expected, "Critical")


def test_bucket_caps_and_schema_round_trip():
    package = Package("demo", "1", requested_spec="==1")
    rows = [Finding(package, f"OSV-{index}", "", severity=10, priority="critical") for index in range(3)]
    score, severity, totals, reasons = score_buckets(package, rows, {
        "yanked": True, "fresh_release": True,
        "project_health": {"archived": True, "checks": {"Maintained": 1}},
    }, provenance_hook=lambda *_: (50, "fixture"))
    assert totals == {"vulnerability": 45, "hygiene": 15, "maintenance": 15, "provenance": 25}
    assessment = RiskAssessment(name="demo", normalized_name="demo", scope="runtime",
        dependency_type="direct", exposure_paths=[], transitive_depth=0, roots_truncated=False,
        risk_score=score, severity_label=severity, score_buckets=totals, reasons=reasons,
        verification_status="checked", confidence=1, data_gaps=[])
    assert RiskAssessment.model_validate_json(assessment.model_dump_json()) == assessment

def test_epss_percentile_tiers_change_bucket_without_crash():
    package=Package('demo','1'); values=[]
    for percentile in (0.1,0.8,0.99,None):
        finding=Finding(package,'CVE-X','',severity=8,epss=.5)
        if percentile is not None: finding.epss_percentile=percentile
        values.append(score_buckets(package,[finding],{})[2]['vulnerability'])
    assert values[0] < values[1] <= values[2] <= 45 and values[3] > 0

def test_missing_repo_penalty_and_unknown_archive_evidence():
    package=Package('demo','1')
    _,_,buckets,reasons=score_buckets(package,[],{'project_health':{}})
    assert buckets['maintenance'] == 5
    assert any(r.rule_id=='archive_unknown' and r.points==0 for r in reasons)


def test_dev_weight_does_not_hide_finding():
    package = Package("demo", "1", scope="dev")
    finding = Finding(package, "OSV-1", "", severity=10)
    assert score_buckets(package, [finding], {}, dev_weight=.5)[2]["vulnerability"] == 22.5


def test_confidence_clamps_and_deduplicates_sources():
    assert evidence_confidence([{"source": "osv"}] * 5) == .4
    assert evidence_confidence([{"source": name} for name in ("osv", "inventory", "epss")]) == 0
