import tempfile
import unittest
from unittest.mock import patch
import httpx
from pathlib import Path

from nexus.intel import _validate_dns, fetch_json, query_osv
from nexus.inventory import InventoryError, parse_cyclonedx_xml
from nexus.models import Package
from nexus.service import analyze
from nexus.storage import Store


class CheckpointATests(unittest.TestCase):
    def test_cache_refetches_corruption_and_bypasses_missing_revision(self):
        calls = []
        revision = "first"

        def getter(url, payload=None):
            record = {"id": "OSV-1", "modified": revision}
            if payload is not None:
                return {"results": [{"vulns": [record]}]}
            calls.append(revision)
            return record

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "cache.sqlite")
            with store._db() as db:
                db.execute("INSERT INTO osv_records VALUES (?, ?, ?)", ("OSV-1", revision, "{"))
            with self.assertLogs("nexus.storage", level="WARNING"):
                query_osv([Package("demo", "1")], getter, cache=store)
            revision = ""
            for _ in range(2):
                query_osv([Package("demo", "1")], getter, cache=store)
        self.assertEqual(calls, ["first", "", ""])

    def test_osv_cache_hits_only_matching_revision(self):
        revision = "first"
        calls = []

        def getter(url, payload=None):
            record = {"id": "OSV-1", "modified": revision}
            if payload is not None:
                return {"results": [{"vulns": [record]}]}
            calls.append(revision)
            return record

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "cache.sqlite")
            for revision in ("first", "first", "second"):
                query_osv([Package("demo", "1")], getter, cache=store)
        self.assertEqual(calls, ["first", "second"])

    def test_legacy_advisory_is_sanitized_on_read(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "legacy.sqlite")
            pid = store.save_scan("legacy", [], [], [{
                "advisory_id": "OSV-1", "package": {"key": "demo@1"},
                "summary": "<b>\u202e\u200b\x00legacy</b>",
                "references": ["javascript:alert(1)", "https://example.org/advisory"],
            }])
            finding = store.project(pid)["findings"][0]
            self.assertEqual(finding["summary"], "<b>legacy</b>")
            self.assertEqual(finding["references"], ["https://example.org/advisory"])

    def test_dns_rejects_private_mapped_ipv6(self):
        with patch("nexus.intel.socket.getaddrinfo", return_value=[
            (0, 0, 0, "", ("8.8.8.8", 443)),
            (0, 0, 0, "", ("::ffff:127.0.0.1", 443, 0, 0)),
        ]):
            with self.assertRaisesRegex(ValueError, "non-public"):
                _validate_dns("api.osv.dev")

    def test_http2_client_retries_transient_only(self):
        url = "https://api.osv.dev/v1/querybatch"
        for statuses, expected_calls in [([429, 503, 200], 3), ([400], 1), ([404], 1), ([302], 1)]:
            with self.subTest(statuses=statuses), patch("nexus.intel.httpx.Client") as factory, patch("nexus.intel._validate_dns"), patch("nexus.intel.time.sleep") as sleep, patch("nexus.intel.random.uniform", return_value=0.1):
                request = factory.return_value.__enter__.return_value.request
                request.side_effect = [
                    httpx.Response(status, json={}, request=httpx.Request("GET", url))
                    for status in statuses
                ]
                if statuses[-1] == 200:
                    self.assertEqual(fetch_json(url), {})
                else:
                    with self.assertRaises(OSError):
                        fetch_json(url)
                factory.assert_called_once_with(http2=True, trust_env=False, follow_redirects=False, timeout=8.0)
                self.assertEqual(request.call_count, expected_calls)
                self.assertEqual([call.args[0] for call in sleep.call_args_list], [0.35, 0.6] if expected_calls == 3 else [])

    def test_token_only_page_preserves_alignment(self):
        def getter(url, payload=None):
            if payload is None:
                return {"id": "OSV-1"}
            queries = payload["queries"]
            if len(queries) == 2:
                return {"results": [{}, {"next_page_token": "more"}]}
            self.assertEqual(queries[0]["package"]["name"], "second")
            self.assertEqual(queries[0]["page_token"], "more")
            return {"results": [{"vulns": [{"id": "OSV-1"}]}]}

        rows = query_osv([Package("first", "1"), Package("second", "2")], getter)
        self.assertEqual([row["package"].name for row in rows], ["second"])

    def test_deep_xml_is_rejected(self):
        with self.assertRaisesRegex(InventoryError, "nesting"):
            parse_cyclonedx_xml("<bom>" + "<x>" * 64 + "</x>" * 64 + "</bom>")

    def test_custom_index_suppresses_public_queries_and_persists_status(self):
        def getter(*args):
            self.fail("Custom manifest reached a public feed")

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "index.sqlite")
            project_id, warnings = analyze(
                "private", "requirements.txt",
                "--extra-index-url=https://private.example/simple\ninternal==1",
                store, getter=getter,
            )
            self.assertTrue(any("Dependency confusion" in warning for warning in warnings))
            self.assertEqual(store.project(project_id)["packages"][0]["verification_status"], "unverified_custom_index")

    def test_large_upload_returns_413(self):
        from fastapi.testclient import TestClient
        from nexus.api import app

        response = TestClient(app).post(
            "/api/scans", data={"name": "large"},
            files={"file": ("requirements.txt", b"x" * (2 * 1024 * 1024 + 1))},
        )
        self.assertEqual(response.status_code, 413)
