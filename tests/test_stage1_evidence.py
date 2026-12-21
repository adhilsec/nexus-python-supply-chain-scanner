import gzip
import json
import tempfile
import unittest
import threading
from concurrent.futures import ThreadPoolExecutor
import httpx
from unittest.mock import patch
from pathlib import Path

from nexus.intel import IntelligenceHTTPError, daily_feed, fetch_json
from nexus.inventory import InventoryError, parse_cyclonedx_xml
from nexus.presentation import safe_reference
from nexus.service import analyze
from nexus.snapshots import parse_epss, parse_kev, save_snapshot
from nexus.storage import Store


class StageOneEvidenceTests(unittest.TestCase):
    def test_parallel_requests_observe_outbound_cap(self):
        limit = 12
        lock = threading.Lock()
        saturated = threading.Event()
        release = threading.Event()
        active = peak = 0
        url = "https://api.osv.dev/v1/querybatch"

        def request(*args, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                if active == limit:
                    saturated.set()
            try:
                self.assertTrue(release.wait(5))
                return httpx.Response(200, json={}, request=httpx.Request("GET", url))
            finally:
                with lock:
                    active -= 1

        with patch("nexus.intel.httpx.Client") as client, patch("nexus.intel._validate_dns"):
            client.return_value.__enter__.return_value.request.side_effect = request
            with ThreadPoolExecutor(max_workers=20) as workers:
                futures = [workers.submit(fetch_json, url) for _ in range(20)]
                try:
                    self.assertTrue(saturated.wait(5))
                finally:
                    release.set()
                self.assertEqual([future.result() for future in futures], [{}] * 20)
        self.assertEqual(peak, limit)

    def test_daily_feed_refresh_and_stale_fallback(self):
        raw = gzip.compress(b"#model_version:v5,score_date:2026-12-20\ncve,epss\nCVE-2026-1234,0.2\n")
        with tempfile.TemporaryDirectory() as tmp, patch.dict("os.environ", {"NEXUS_CACHE": tmp}):
            path = Path(tmp) / "epss.json"
            with patch("nexus.intel._fetch", return_value=raw) as fetch:
                gaps, warnings, feeds = [], [], {}
                self.assertEqual(daily_feed("epss", "test", parse_epss, gaps, warnings, feeds), {"CVE-2026-1234": 0.2})
                self.assertEqual(feeds["epss"]["model_version"], "v5")
                daily_feed("epss", "test", parse_epss, gaps, warnings, feeds)
                fetch.assert_called_once()
            snapshot = json.loads(path.read_bytes())
            snapshot["metadata"]["fetch_date"] = "2000-01-01T00:00:00+00:00"
            path.write_text(json.dumps(snapshot), encoding="utf-8")
            with patch("nexus.intel._fetch", side_effect=TimeoutError):
                self.assertEqual(daily_feed("epss", "test", parse_epss, gaps, warnings, feeds), {"CVE-2026-1234": 0.2})
                self.assertEqual(gaps[-1]["state"], "stale_snapshot")
                self.assertEqual(daily_feed("kev", "test", parse_kev, gaps, warnings, feeds), {})
                self.assertEqual(gaps[-1]["state"], "missing_snapshot")

    def test_osv_outcomes_are_persisted(self):
        cases = [
            (None, "no_known_match"), (400, "invalid_input"), (404, "not_found"),
            (503, "unknown_error"), ("timeout", "unknown_error"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "test.sqlite")
            for error, outcome in cases:
                with self.subTest(outcome=outcome, error=error):
                    def getter(url, payload=None):
                        if error == "timeout":
                            raise TimeoutError()
                        if error:
                            raise IntelligenceHTTPError(error)
                        return {"results": [{}]} if payload else {"vulnerabilities": []}
                    pid, _ = analyze("demo", "requirements.txt", "demo==1", store, getter=getter)
                    result = store.project(pid)
                    self.assertEqual(result["outcome"], outcome)
                    self.assertEqual(result["confidence"], float(error is None))
                    self.assertEqual(result["no_known_match_count"], int(error is None))
                    self.assertEqual(bool(result["data_gaps"]), error is not None)

    def test_snapshot_rollback_and_model_shift(self):
        def epss(version):
            return gzip.compress(f"#model_version:{version},score_date:2026-12-20\ncve,epss\nCVE-2026-1234,0.2\n".encode())

        kev = json.dumps({
            "catalogVersion": "2026.12.20",
            "dateReleased": "2026-12-20T00:00:00Z",
            "vulnerabilities": [{"cveID": "CVE-2026-1234", "optional": True}],
        }).encode()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "epss.json"
            old, _ = save_snapshot(path, epss("v4"), parse_epss)
            new, warnings = save_snapshot(path, epss("v5"), parse_epss)
            self.assertEqual(new["metadata"]["score_date"], "2026-12-20")
            self.assertIn("v4 to v5", warnings[0])
            self.assertEqual(json.loads(path.with_suffix(".previous.json").read_bytes()), old)
            restored, warnings = save_snapshot(path, b"invalid", parse_epss)
            self.assertEqual(restored, new)
            self.assertIn("stale", warnings[0])
            kev_path = Path(tmp) / "kev.json"
            previous, _ = save_snapshot(kev_path, kev, parse_kev)
            self.assertEqual(save_snapshot(kev_path, b"{}", parse_kev)[0], previous)
        with self.assertRaisesRegex(ValueError, "decompression limit"):
            parse_epss(epss("v5"), limit=10)

    def test_xml_rejects_internal_entities(self):
        xml = '<!DOCTYPE bom [<!ENTITY a "x"><!ENTITY b "&a;&a;">]><bom>&b;</bom>'
        with self.assertRaises(InventoryError):
            parse_cyclonedx_xml(xml)

    def test_reference_requires_https(self):
        for value in ("javascript:alert(1)", "data:text/html,a", "vbscript:a", "http://example.org", "//evil.example", "https://user:pass@example.org", "https://example.org/a b"):
            with self.subTest(value=value):
                self.assertFalse(safe_reference(value))
        self.assertTrue(safe_reference("https://example.org/advisory"))
