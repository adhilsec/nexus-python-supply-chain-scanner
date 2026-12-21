from datetime import UTC, datetime

import pytest

from nexus.models import Package
from nexus.remediation import simulate_upgrade


NOW = datetime(2026, 12, 20, tzinfo=UTC)


@pytest.mark.parametrize(("first", "expected"), [("yanked", "1.10"), ("advisory", "1.10"), ("clear", "1.2")])
def test_candidates_use_pep440_order(first, expected):
    def getter(url, query=None):
        if query:
            version = query["queries"][0]["version"]
            return {"results": [{"vulns": [{"id": "CVE-test"}]} if version == "1.2" and first == "advisory" else {}]}
        return {"urls": [{"yanked": url.endswith("/1.2/json") and first == "yanked", "upload_time_iso_8601": "2026-01-01T00:00:00Z"}]}
    result = simulate_upgrade(Package("demo", "1"), ["1.10", "bad", "1.2"], getter, NOW, source_lines=["demo==1\n"])
    assert result["fixed_version"] == expected
    assert "+demo==" + expected in result["diff"]


@pytest.mark.parametrize(("constraints", "fresh", "expected"), [
    (("<2",), False, "blocked_by_constraint"),
    ((), True, "cooldown_warning"),
    ((), False, "verified"),
])
def test_candidate_constraints_and_cooldown(constraints, fresh, expected):
    def getter(url, query=None):
        if query:
            return {"results": [{}]}
        return {"urls": [{"yanked": False, "upload_time_iso_8601": "2026-12-19T00:00:00Z" if fresh else "2026-01-01T00:00:00Z"}]}
    result = simulate_upgrade(Package("demo", "1"), ["2"], getter, NOW, constraints=constraints)
    assert result["status"] == expected
    if expected == "blocked_by_constraint":
        assert any("<2" in note for note in result["notes"])


def test_malicious_incident_has_no_upgrade():
    def getter(*args):
        pytest.fail("Incident handling must not make requests")
    result = simulate_upgrade(Package("demo", "1"), ["2"], getter, NOW, malicious=True)
    assert "requirement" not in result
    assert any("credentials" in step for step in result["incident_response"])


def test_unparseable_parent_constraint_withholds_verified():
    result = simulate_upgrade(Package("demo", "1"), ["2"], lambda *args: {}, NOW, constraints=(">>bad",))
    assert result["status"] == "no_fix" and result["fixed_version"] == "2"
    assert "unparseable" in result["notes"][0]


def test_multiple_parent_constraints_are_all_checked():
    def getter(url, query=None):
        return {"results": [{}]} if query else {"urls": [{"yanked": False, "upload_time_iso_8601": "2026-01-01T00:00:00Z"}]}
    result = simulate_upgrade(Package("demo", "1"), ["1.5"], getter, NOW, constraints=(">=1,<2", ">=1.8"))
    assert result["status"] == "blocked_by_constraint"
    assert ">=1.8" in result["notes"][0]


def test_lockfile_parent_constraints_accumulate_parent_names():
    from nexus.lockfiles import parent_constraints
    result = parent_constraints("poetry.lock", '[[package]]\nname="a"\nversion="1"\n[package.dependencies]\nchild=">=1,<3"\n[[package]]\nname="b"\nversion="1"\n[package.dependencies]\nchild=">=1,<2"')
    assert result["child"] == [{"parent": "a", "specifier": ">=1,<3"}, {"parent": "b", "specifier": ">=1,<2"}]


def test_parent_constraint_evidence_names_blocking_parent():
    result = simulate_upgrade(Package("child", "1"), ["2"], lambda *args: {}, NOW,
                              constraints=({"parent": "parent-b", "specifier": ">=1,<2"},))
    assert result["status"] == "blocked_by_constraint"
    assert "parent-b" in result["notes"][0]
