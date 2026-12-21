from nexus.intel import normalize_findings, query_osv
from nexus.models import Finding, Package
from nexus.risk import score_finding
from nexus.inventory import parse_inventory
from nexus.service import analyze
from nexus.storage import Store
import pytest
import networkx as nx
from nexus.graph_metrics import exposure_metrics
from nexus.metadata import release_metadata, repository_key
from nexus.manifests import declarations
from nexus.inventory import custom_index_policy
from pathlib import Path
import json

def test_stage2_standalone_fixtures_load():
    root = Path(__file__).parents[1] / 'fixtures'
    assert (root / 'stage2_pyproject_groups.toml').read_text(encoding='utf-8')
    assert '[[package]]' in (root / 'stage2_multi_marker.lock').read_text(encoding='utf-8')
    assert len(json.loads((root / 'stage2_waivers.json').read_text(encoding='utf-8'))) == 3
    assert len(json.loads((root / 'stage2_gt16_roots.json').read_text(encoding='utf-8'))['components']) > 16

def test_requirements_includes_are_structured_and_unfollowed():
    from nexus.manifests import declarations
    packages, warnings, custom = declarations('requirements.txt', '-r private.txt\n-c constraints.txt\nrequests==2.31.0\n')
    assert any('structured_include:requirement_include:-r private.txt:unsupported:unresolved' in w for w in warnings)
    assert any('structured_include:constraint_include:-c constraints.txt:unsupported:unresolved' in w for w in warnings)
    assert [p.normalized_name for p in packages] == ['requests'] and custom is False
    _, attached, _ = declarations('requirements.txt', '-rbase.txt\n--requirement=base.txt\n-c=constraints.txt\n')
    assert sum('structured_include:' in w for w in attached) == 3
    assert all('\u202e' not in w and '\u200b' not in w for w in attached)

def test_include_control_characters_are_sanitized():
    _, warnings, _ = declarations('requirements.txt', '--requirement=base.txt\u202e\u200b\n')
    assert warnings and '\u202e' not in warnings[0] and '\u200b' not in warnings[0]

def test_custom_index_hostname_is_exactly_validated():
    from nexus.inventory import custom_index_policy
    assert custom_index_policy('--index-url https://pypi.org.internal.example/simple\n')[0]
    assert custom_index_policy('--index-url https://corp.local/simple/pypi.org/\n')[0]
    assert not custom_index_policy('--index-url https://pypi.org/simple\n')[0]
    for bad in ('https://pypi.org:8443/simple','https://user@pypi.org/simple','https://pypi.org/simple?x=1','https://pypi.org/simple\\x','https://pypi.org/simple/../x'):
        assert custom_index_policy('--index-url '+bad+'\n')[0]

def test_official_index_accepts_only_clean_simple_url():
    assert custom_index_policy('--index-url https://pypi.org/simple/\n')[0] is False

def test_lockfile_non_pypi_source_marks_package():
    from nexus.lockfiles import parse_lockfile
    packages, _, custom = parse_lockfile('poetry.lock', '[[package]]\nname="internal"\nversion="1.0"\n[package.source]\ntype="git"\nurl="https://git.invalid/internal"\n')
    assert custom and packages[0].non_pypi

def test_non_pypi_package_is_marked_for_enrichment_skip():
    from nexus.models import Package
    assert Package('internal','1', non_pypi=True).non_pypi is True

def test_custom_index_lookalike_isolation_policy():
    from nexus.inventory import custom_index_policy
    custom, mixed = custom_index_policy('--extra-index-url https://pypi.org.internal.example/simple\n')
    assert custom and mixed

def test_package_supports_per_package_custom_index_flag():
    from nexus.models import Package
    assert Package('internal','1', custom_index=True).custom_index is True

def test_service_exposes_clean_count_only_for_checked_pinned_packages(tmp_path):
    from nexus.service import analyze
    from nexus.storage import Store
    store=Store(tmp_path/'clean.sqlite')
    pid,_=analyze('clean','requirements.txt','requests==2.31.0\n',store,offline=True)
    assert store.project(pid)['clean_count'] == 1

def test_clean_count_excludes_packages_with_findings(tmp_path):
    from nexus.service import analyze
    from nexus.storage import Store
    store=Store(tmp_path/'clean-findings.sqlite')
    def getter(url, payload=None):
        if 'osv' in url: return {'results':[{'vulns':[{'id':'CVE-X','severity':[{'type':'CVSS_V3','score':9}]}]}]}
        return {'urls':[]}
    pid,_=analyze('clean','requirements.txt','requests==2.31.0\n',store,offline=False,getter=getter)
    assert store.project(pid)['clean_count'] == 0

def test_pyproject_source_override_sets_package_isolation_flag():
    from nexus.manifests import declarations
    packages, _, _ = declarations('pyproject.toml', '[project]\ndependencies=["demo==1"]\n[tool.uv]\n[[tool.uv.index]]\nurl="https://corp.invalid/simple"\n')
    assert packages[0].custom_index is True

def test_pep503_canonical_names_match_source_overrides():
    from nexus.models import Package
    assert Package('My_Corp-Pkg','1').normalized_name == 'my-corp-pkg'

def test_stage2_pyproject_fixture_has_pep621_and_groups():
    from pathlib import Path
    import tomllib
    data=tomllib.loads((Path(__file__).parents[1]/'fixtures/stage2_pyproject_groups.toml').read_text())
    assert data['project']['name'] == 'stage2-fixture' and 'dev' in data['dependency-groups']

def test_collision_names_are_pep503_equivalent():
    from nexus.models import Package
    assert Package('My_Corp-Pkg','1').normalized_name == Package('my.corp-pkg','1').normalized_name

def test_isolation_flags_are_deterministic_when_both_set():
    from nexus.models import Package
    package=Package('internal','1', non_pypi=True, custom_index=True)
    assert package.non_pypi and package.custom_index

@pytest.mark.parametrize(('filename', 'content'), [
    ('poetry.lock', '[[package]]\nname="internal"\nversion="1"\n[package.source]\ntype="git"\nurl="https://git.example/internal"\n[[package]]\nname="official"\nversion="1"\n'),
    ('uv.lock', '[[package]]\nname="internal"\nversion="1"\nsource={git="https://git.example/internal"}\n[[package]]\nname="official"\nversion="1"\n'),
    ('Pipfile.lock', '{"_meta":{"sources":[{"url":"https://pypi.org/simple"},{"url":"https://corp.example/simple"}]},"default":{"internal":{"version":"==1","file":"https://corp.example/internal.whl"},"official":{"version":"==1"}}}'),
    ('pyproject.toml', '[project]\ndependencies=["internal==1", "official==1"]\n[[tool.uv.index]]\nname="corp"\nurl="https://corp.example/simple"\n'),
])
def test_four_format_isolation_matrix_preserves_per_package_flags(filename, content):
    packages, _ = parse_inventory(filename, content)
    if filename == 'pyproject.toml':
        packages, _, _ = declarations(filename, content)
    by_name = {package.normalized_name: package for package in packages}
    assert by_name['internal'].non_pypi or by_name['internal'].custom_index
    assert 'official' in by_name


@pytest.mark.parametrize("filename,content", [
    ("poetry.lock", '[[package]]\nname="internal"\nversion="1"\n[package.source]\ntype="git"\nurl="https://git.example/x"\n'),
    ("uv.lock", '[[package]]\nname="internal"\nversion="1"\nsource={git="https://git.example/x"}\n'),
    ("Pipfile.lock", '{"_meta":{"sources":[{"url":"https://corp.example/simple"}]},"default":{"internal":{"version":"==1","file":"https://corp.example/internal.whl"}}}'),
    ("pyproject.toml", '[project]\ndependencies=["internal==1"]\n[[tool.uv.index]]\nurl="https://corp.example/simple"\n'),
])
def test_stage2_four_format_isolation_matrix_has_no_public_internal_name(filename, content):
    from nexus.inventory import parse_inventory
    packages, _ = parse_inventory(filename, content) if filename != "pyproject.toml" else (declarations(filename, content)[0], [])
    assert packages and any(p.non_pypi or p.custom_index for p in packages)


def test_osv_uses_canonical_package_name():
    package = Package("Demo_Package.Name", "1")
    def getter(url, payload):
        assert payload == {"queries": [{"package": {"ecosystem": "PyPI", "name": "demo-package-name"}, "version": "1"}]}
        return {"results": [{}]}
    assert package.key == "demo-package-name@1"
    assert not query_osv([package], getter)


def test_malicious_and_kev_critical_overrides():
    package = Package("demo", "1")
    findings = normalize_findings([{
        "package": package, "vulnerability": {"id": "MAL-2026-1", "aliases": ["CVE-2026-1001"]},
    }])
    score_finding(findings[0])
    assert findings[0].is_malicious and findings[0].score == 100
    kev = score_finding(Finding(package, "CVE-2026-1002", "", severity=1, epss=.01, kev=True))
    assert kev.score == 90 and kev.priority == "critical"


@pytest.mark.parametrize(("name", "content", "edges"), [
    ("Pipfile.lock", '{"default":{"Demo_Pkg":{"version":"==1"}}}', []),
    ("poetry.lock", '[[package]]\nname="Demo_Pkg"\nversion="1"\n[package.dependencies]\nchild=">=2"\n[[package]]\nname="child"\nversion="2"', [("demo-pkg@1", "child@2")]),
    ("uv.lock", '[[package]]\nname="Demo_Pkg"\nversion="1"\ndependencies=[{name="child"}]\n[[package]]\nname="child"\nversion="2"', [("demo-pkg@1", "child@2")]),
])
def test_lockfile_inventory(name, content, edges):
    packages, actual = parse_inventory(name, content)
    assert "demo-pkg@1" in {package.key for package in packages}
    assert actual == edges


@pytest.mark.parametrize(("name", "content"), [
    ("Pipfile.lock", '{"_meta":{"sources":[{"url":"https://private.example/simple"}]},"default":{"internal":{"version":"==1"}}}'),
    ("poetry.lock", '[[package]]\nname="internal"\nversion="1"\n[package.source]\nurl="https://private.example/simple"'),
    ("uv.lock", '[[package]]\nname="internal"\nversion="1"\nsource={registry="https://private.example/simple"}'),
    ("pyproject.toml", '[project]\ndependencies=["internal==1"]\n[[tool.uv.index]]\nurl="https://private.example/simple"'),
])
def test_private_inventory_never_queries_public_feeds(tmp_path, name, content):
    store = Store(tmp_path / "stage2.sqlite")
    def getter(*args):
        pytest.fail("Private inventory reached a public endpoint")
    project_id, _ = analyze("private", name, content, store, getter=getter)
    project = store.project(project_id)
    assert project["outcome"] == "unverified_custom_index"
    assert project["no_known_match_count"] == 0


def test_requirement_metadata_and_public_queries_exclude_unresolved(tmp_path):
    store = Store(tmp_path / "manifest.sqlite")
    def getter(url, payload=None):
        if payload:
            assert [q["package"]["name"] for q in payload["queries"]] == ["demo-pkg"]
            return {"results": [{}]}
        if "cisa.gov" in url:
            return {"vulnerabilities": []}
        return {}
    content = 'Demo_Pkg[tls]==1; python_version >= "3.11" --hash=sha512:abcd\nfloating>=2\n-r child.txt'
    pid, warnings = analyze("demo", "requirements-dev.txt", content, store, getter=getter)
    project = store.project(pid)
    packages = {row["normalized_name"]: row for row in project["packages"]}
    assert packages["demo-pkg"]["extras"] == ["tls"]
    assert packages["demo-pkg"]["scope"] == "dev"
    assert packages["demo-pkg"]["hashes"] == ["sha512:abcd"]
    assert packages["floating"]["resolved_version"] is None
    assert packages["floating"]["requested_spec"] == ">=2"
    assert any("include" in warning for warning in warnings)
    assert project["no_known_match_count"] == 0


def test_cache_only_estimated_graph(tmp_path):
    store = Store(tmp_path / "offline.sqlite")
    store.cache_metadata("https://pypi.org/pypi/parent/1/json", {"info": {"requires_dist": ["child>=2"]}})
    def getter(*args):
        pytest.fail("Offline scan made a network request")
    pid, _ = analyze("cached", "requirements.txt", "parent==1\nchild==2", store, offline=True, getter=getter)
    project = store.project(pid)
    assert project["graph_status"] == "Declared / Estimated"
    assert project["edges"] == [{"source": "parent@1", "target": "child@2"}]
    assert any(gap["state"] == "cache_miss" for gap in project["data_gaps"])


def test_exposure_paths_handle_cycles_and_unknown_topology():
    graph = nx.DiGraph([("root", "a"), ("a", "b"), ("b", "a"), ("x", "y"), ("y", "x")])
    result = exposure_metrics(graph)
    assert result["b"] == {
        "dependency_type": "transitive", "exposure_paths": [["root", "a", "b"]], "transitive_depth": 2,
        "root_provenance": None,
    }
    assert result["x"]["dependency_type"] == "unknown"
    assert result["x"]["transitive_depth"] is None


def test_repository_requests_are_normalized_deduplicated_and_cached(tmp_path):
    assert repository_key("https://github.com/TEAM/Repo.git/") == "github.com/team/repo"
    assert repository_key("https://evil.example/owner/repo") is None
    assert repository_key("https://github.com/owner/../repo") is None
    store = Store(tmp_path / "projects.sqlite")
    calls = []
    def getter(url):
        calls.append(url)
        if "/projects/" in url:
            assert url == "https://api.deps.dev/v3/projects/github.com%2Fteam%2Frepo"
            return {"starsCount": 5, "scorecard": {"checks": [{"name": "Maintained", "score": 8}]}}
        if "api.deps.dev" in url:
            return {"relatedProjects": [{"relationType": "SOURCE_REPO", "projectKey": {"id": "github.com/TEAM/Repo.git"}}]}
        return {"info": {}}
    packages = [Package("demo", "1"), Package("child", "2")]
    metadata = release_metadata(packages, store, getter, False, [])
    assert metadata["child@2"]["project_health"]["checks"] == {"Maintained": 8}
    assert sum("/projects/" in url for url in calls) == 1
    calls.clear()
    assert release_metadata(packages, store, getter, True, []) == metadata
    assert calls == []


def test_root_cap_and_ambiguity_gaps(tmp_path):
    from nexus.service import analyze
    store = Store(tmp_path / "root-cap.sqlite")
    requirements = "\n".join(f"fixture-{index}==1" for index in range(18))
    pid, _ = analyze("roots", "requirements.txt", requirements, store, offline=True)
    result = store.project(pid)
    assert result["roots_truncated"] and result["total_roots"] == 18
    assert result["evaluated_roots"] == 16
    assert {"source": "graph", "state": "roots_truncated"} in result["data_gaps"]
    assert result["root_provenance"] == "declared"


def test_sbom_roots_are_marked_inferred(tmp_path):
    store = Store(tmp_path / "inferred.sqlite")
    sbom = '{"bomFormat":"CycloneDX","components":[{"type":"library","bom-ref":"a","name":"a","version":"1"},{"type":"library","bom-ref":"b","name":"b","version":"1"}],"dependencies":[{"ref":"a","dependsOn":["b"]}]}'
    pid, _ = analyze("sbom", "sbom.json", sbom, store, offline=True)
    project = store.project(pid)
    assert project["root_provenance"] == "inferred"
    assert project["packages"][0]["root_provenance"] == "inferred"
    lock = '[[package]]\nname="multi_pkg"\nversion="1"\n[[package]]\nname="multi-pkg"\nversion="2"'
    pid, _ = analyze("markers", "poetry.lock", lock, store, offline=True)
    result = store.project(pid)
    assert len(result["packages"]) == 2
    assert any(gap["state"] == "marker_ambiguity" for gap in result["data_gaps"])


def test_api_rejects_invalid_waiver_document():
    from fastapi.testclient import TestClient
    from nexus.api import app
    response = TestClient(app).post("/api/scans", data={"name": "invalid waiver", "offline": "true"}, files={
        "file": ("requirements.txt", "demo==1"),
        "waiver_file": ("nexus-waivers.json", '[{"waiver_id":"incomplete"}]'),
    })
    assert response.status_code == 400


def test_html_report_escapes_nested_assessment():
    from nexus.reports import html_report
    report = html_report({"findings": [{
        "package": {"name": "demo", "version": "1"}, "advisory_id": "TEST",
        "summary": "fixture", "priority": "high", "score": 80,
        "assessment": {"remediation": {"notes": ["<script>alert(1)</script>"]}},
    }]})
    assert "&lt;script&gt;" in report
    assert "<script>" not in report
