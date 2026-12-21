from datetime import UTC, datetime
import json

import pytest

from nexus.licenses import license_policy, license_fallback
from nexus.models import Package
from nexus.waivers import load_waivers, matching_waivers, load_openvex, reevaluate_scan


@pytest.mark.parametrize(("expression", "risk"), [
    ("MIT", "permissive"), ("Apache-2.0", "permissive"),
    ("LGPL-3.0-only", "weak_copyleft"), ("GPL-3.0-only", "strong_copyleft"),
    ("BUSL-1.1", "restrictive"), ("NOASSERTION", "unknown"), (None, "unknown"),
    ("MIT AND GPL-3.0-only", "strong_copyleft"),
    ("MIT OR AGPL-3.0-only", "permissive"),
    ("GPL-2.0-only WITH Classpath-exception-2.0", "strong_copyleft"),
    ("MIT <script>", "unknown"),
])
def test_spdx_policy(expression, risk):
    actual, warnings = license_policy(expression)
    assert actual == risk
    if expression and " OR " in expression:
        assert any("choice" in warning for warning in warnings)
    if expression and " WITH " in expression:
        assert any("Classpath" in warning for warning in warnings)

def test_license_fallback_is_estimated_or_unknown():
    assert license_fallback(None, pypi_license="MIT")["source"] == "estimated"
    assert license_fallback("NOASSERTION", classifiers=["License :: OSI Approved :: MIT License"])["risk"] == "permissive"
    assert license_fallback(None)["risk"] == "unknown"
    assert license_fallback(None, license_expression="Apache-2.0")["source"] == "estimated"


WAIVER = {"waiver_id": "demo", "vuln_id": "CVE-2026-1", "package": "Demo_Pkg", "justification": "isolated fixture", "approver": "reviewer", "created_at": "2026-01-01T00:00:00Z", "expires_at": "2026-02-01T00:00:00Z"}


@pytest.mark.parametrize("missing", ["approver", "justification", "expires_at"])
def test_invalid_waivers_rejected(missing):
    with pytest.raises(ValueError, match=missing):
        load_waivers(json.dumps([{k: v for k, v in WAIVER.items() if k != missing}]).encode())


@pytest.mark.parametrize(("month", "active_count", "expired_count"), [(1, 1, 0), (2, 0, 1)])
def test_waiver_expiry_boundary(month, active_count, expired_count):
    waivers = load_waivers(json.dumps([WAIVER]).encode())
    active, expired = matching_waivers(Package("demo-pkg", "1"), {"CVE-2026-1"}, set(), waivers, datetime(2026, month, 1, tzinfo=UTC))
    assert len(active) == active_count
    assert len(expired) == expired_count

def test_openvex_filters_affected_and_requires_expiry():
    raw=json.dumps({"statements":[{"status":"affected","vulnerability":{"name":"CVE-X"},"products":["pkg:pypi/demo@1"],"expires_at":"2099-01-01T00:00:00Z"},{"status":"fixed","vulnerability":{"name":"CVE-Y"},"products":["pkg:pypi/demo@1"],"expires_at":"2099-01-01T00:00:00Z"}]}).encode()
    assert [w.vuln_id for w in load_openvex(raw)] == ["CVE-Y"]
    with pytest.raises(ValueError): load_openvex(b'{"statements":[{"status":"fixed","vulnerability":{"name":"CVE-Z"}}]}')

def test_reevaluate_scan_is_non_mutating_and_counts_expired():
    payload={"findings":[{"assessment":{"waived":True,"active_waivers":[{"expires_at":"2020-01-01T00:00:00+00:00"}],"expired_waivers":[],"risk_score":88}}]}
    out=reevaluate_scan(payload, datetime(2021,1,1,tzinfo=UTC))
    assert payload["findings"][0]["assessment"]["waived"] is True
    assert out["findings"][0]["assessment"]["waived"] is False and out["expired_waiver_count"] == 1


def test_openvex_seven_path_matrix():
    valid = {"status": "fixed", "vulnerability": {"name": "CVE-1"}, "products": ["pkg:pypi/demo@1"], "expires_at": "2099-01-01T00:00:00Z", "justification": "reviewed", "author": "sec"}
    assert load_openvex(json.dumps({"statements": [valid]}).encode())[0].justification == "reviewed"
    with pytest.raises(ValueError): load_openvex(json.dumps({"statements": [{**valid, "expires_at": None}]}).encode())
    with pytest.raises(ValueError): load_waivers(json.dumps([WAIVER, WAIVER]).encode())
    assert load_openvex(json.dumps({"statements": [{**valid, "status": "affected"}]}).encode()) == []
    waiver = load_waivers(json.dumps([WAIVER]).encode())[0]
    active, expired = matching_waivers(Package("demo-pkg", "1"), {"CVE-2026-1"}, set(), [waiver], datetime(2026, 1, 15, tzinfo=UTC))
    assert len(active) == 1 and not expired
    payload = {"findings": [{"assessment": {"waived": True, "active_waivers": [waiver.model_dump(mode="json")], "expired_waivers": []}}]}
    assert reevaluate_scan(payload, datetime(2026, 3, 1, tzinfo=UTC))["expired_waiver_count"] == 1
