import json
import tempfile
import unittest
from pathlib import Path

from nexus.intel import fetch_json, normalize_findings, parse_cvss, query_osv
from nexus.inventory import InventoryError, parse_cyclonedx_json, parse_inventory, parse_pyproject, parse_requirements
from nexus.models import Finding, Package
from nexus.reports import html_report, json_report
from nexus.risk import cvss_v3_base, score_finding
from nexus.storage import Store


class InventoryTests(unittest.TestCase):
    def test_pinned_requirements(self):
        result = parse_requirements("requests==2.31.0\ncertifi (2024.2.2)\n# comment\n")
        self.assertEqual([p.key for p in result], ["certifi@2024.2.2", "requests@2.31.0"])

    def test_unpinned_requirement_is_rejected(self):
        with self.assertRaises(InventoryError):
            parse_requirements("requests>=2")

    def test_pyproject(self):
        result = parse_pyproject('[project]\ndependencies=["idna==3.7"]')
        self.assertEqual(result[0].key, "idna@3.7")

    def test_cyclonedx_json_dependency_edges_and_python_filter(self):
        doc = {"bomFormat":"CycloneDX", "components":[
            {"type":"library","name":"a","version":"1","bom-ref":"a","purl":"pkg:pypi/a@1"},
            {"type":"library","name":"b","version":"2","bom-ref":"b","purl":"pkg:pypi/b@2"},
            {"type":"library","name":"c","version":"3","bom-ref":"c","purl":"pkg:npm/c@3"}],
            "dependencies":[{"ref":"a","dependsOn":["b","c"]}]}
        packages, edges = parse_cyclonedx_json(json.dumps(doc))
        self.assertEqual({p.name for p in packages}, {"a", "b"})
        self.assertEqual(edges, [("a@1", "b@2")])

    def test_cyclonedx_xml_reads_component_type_attribute(self):
        xml = '''<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"><components><component type="library" bom-ref="a"><name>a</name><version>1.0</version><purl>pkg:pypi/a@1.0</purl></component></components><dependencies><dependency ref="a" /></dependencies></bom>'''
        packages, edges = parse_inventory("sbom.cdx.xml", xml)
        self.assertEqual([package.key for package in packages], ["a@1.0"])
        self.assertEqual(edges, [])

    def test_unsupported_filename(self):
        with self.assertRaises(InventoryError):
            parse_inventory("package-lock.json", "{}")

    def test_cyclonedx_xml_rejects_external_entity_declarations(self):
        xml = '<!DOCTYPE bom [<!ENTITY xxe SYSTEM "file:///secret">]><bom></bom>'
        with self.assertRaises(InventoryError):
            parse_inventory("sbom.cdx.xml", xml)

    def test_tester_kit_sbom_has_python_graph_edges(self):
        path = Path(__file__).parents[1] / "examples" / "tester-kit" / "sbom-intentionally-vulnerable.cdx.json"
        packages, edges = parse_cyclonedx_json(path.read_text(encoding="utf-8"))
        self.assertEqual(len(packages), 6)
        self.assertEqual(len(edges), 4)
        self.assertIn(("requests@2.31.0", "urllib3@1.26.3"), edges)


class RiskTests(unittest.TestCase):
    def test_cvss_known_vector(self):
        self.assertEqual(cvss_v3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)

    def test_cvss_invalid_vector(self):
        self.assertIsNone(cvss_v3_base("CVSS:3.1/AV:X"))

    def test_missing_evidence_is_unknown(self):
        finding = score_finding(Finding(Package("x", "1"), "OSV-1", "issue"))
        self.assertEqual(finding.priority, "unknown")
        self.assertIn("No severity", finding.reasons[0])

    def test_known_evidence_and_fix_reason(self):
        finding = Finding(Package("x", "1"), "CVE-1", "issue", severity=9.8, epss=.8, kev=True, fixed_versions=["2"])
        score_finding(finding, 1, 2)
        self.assertEqual(finding.priority, "critical")
        self.assertTrue(any("fixed version" in r for r in finding.reasons))

    def test_cvss_risk_bands(self):
        cases = [(3.1, "low"), (5.3, "moderate"), (7.5, "high"), (9.8, "critical")]
        for severity, expected in cases:
            with self.subTest(severity=severity):
                finding = score_finding(Finding(Package("x", "1"), "CVE-1", "issue", severity=severity))
                self.assertEqual(finding.priority, expected)

    def test_dependency_reach_increases_score_by_at_most_fifteen_percent(self):
        plain = score_finding(Finding(Package("x", "1"), "CVE-1", "issue", severity=5))
        reached = score_finding(Finding(Package("x", "1"), "CVE-1", "issue", severity=5), reach=3, max_reach=3)
        self.assertEqual(plain.score, 50.0)
        self.assertEqual(reached.score, 57.5)

    def test_osv_matches_packages_in_order(self):
        packages = [Package("x", "1")]
        def getter(url, payload=None):
            if payload is not None:
                return {"results":[{"vulns":[{"id":"OSV-1","modified":"2026-01-01T00:00:00Z"}]}]}
            self.assertEqual(url, "https://api.osv.dev/v1/vulns/OSV-1")
            return {"id":"OSV-1","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
        rows = query_osv(packages, getter)
        self.assertEqual(rows[0]["package"], packages[0])
        self.assertEqual(parse_cvss(rows[0]["vulnerability"]), 9.8)

    def test_osv_fixed_versions_do_not_claim_vulnerable_versions_as_fixes(self):
        finding = normalize_findings([{"package":Package("x", "1"), "vulnerability":{"id":"OSV-1","affected":[{"package":{"ecosystem":"PyPI"},"versions":["1"]}]}}])[0]
        self.assertEqual(finding.fixed_versions, [])

    def test_duplicate_osv_alias_records_merge_once_per_package(self):
        package = Package("x", "1")
        rows = normalize_findings([
            {"package":package,"vulnerability":{"id":"PYSEC-1","aliases":["CVE-2026-1"],"summary":"first","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}},
            {"package":package,"vulnerability":{"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2026-1"],"summary":"second","references":[{"url":"https://example.test/advisory"}]}}
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].advisory_id, "CVE-2026-1")
        self.assertEqual(rows[0].severity, 9.8)
        self.assertIn("GHSA-aaaa-bbbb-cccc", rows[0].aliases)

    def test_epss_uses_latest_scores_without_pinning_today(self):
        captured = []
        def getter(url):
            captured.append(url)
            return {"data":[{"cve":"CVE-2026-1","epss":"0.42"}]}
        from nexus.intel import fetch_epss
        scores = fetch_epss({"CVE-2026-1"}, getter)
        self.assertEqual(scores["CVE-2026-1"], 0.42)
        self.assertNotIn("date=", captured[0])

    def test_intelligence_fetch_rejects_unapproved_hosts(self):
        with self.assertRaises(ValueError):
            fetch_json("https://example.com/data.json")


class StoreAndReportTests(unittest.TestCase):
    def test_scan_persists_and_reports_escape_html(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(Path(root) / "test.db")
            finding = Finding(Package("<script>", "1"), "OSV-1", "<img onerror=1>", severity=8)
            score_finding(finding)
            project_id = store.save_scan("demo", [{"key":"<script>@1","name":"<script>","version":"1"}], [], [finding.to_dict()])
            project = store.project(project_id)
            self.assertEqual(len(project["findings"]), 1)
            self.assertIn("&lt;img", html_report(project))
            self.assertEqual(json.loads(json_report(project))["name"], "demo")


class ApiTests(unittest.TestCase):
    def test_local_offline_scan_and_exports(self):
        from fastapi.testclient import TestClient
        from nexus.api import app
        client = TestClient(app)
        response = client.post("/api/scans", data={"name":"api-test", "offline":"true"}, files={"file":("requirements.txt", "idna==3.7\n", "text/plain")})
        self.assertEqual(response.status_code, 200, response.text)
        project_id = response.json()["project_id"]
        self.assertEqual(client.get(f"/api/projects/{project_id}/graph").json()["nodes"][0]["name"], "idna")
        self.assertEqual(client.get(f"/api/projects/{project_id}/report.json").status_code, 200)
        self.assertEqual(client.get(f"/api/projects/{project_id}/report.html").status_code, 200)
        self.assertEqual(client.get("/api/projects/999999").status_code, 404)


if __name__ == "__main__":
    unittest.main()
