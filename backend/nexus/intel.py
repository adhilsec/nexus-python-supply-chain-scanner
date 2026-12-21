from __future__ import annotations

import ipaddress
import socket
import re
import random
import time
import unicodedata
import urllib.error
import urllib.parse
import httpx
import os
from pathlib import Path
from datetime import UTC, datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from threading import BoundedSemaphore
from enum import StrEnum
from packaging.utils import canonicalize_name

from .models import Finding, Package
from .snapshots import load_snapshot, parse_epss, parse_kev, save_snapshot

OSV_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_BULK_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
ALLOWED_HOSTS = {"api.osv.dev", "api.first.org", "www.cisa.gov", "epss.empiricalsecurity.com", "api.deps.dev", "pypi.org"}
_OUTBOUND = BoundedSemaphore(12)


class ScanOutcome(StrEnum):
    MATCHED = "matched"
    NO_KNOWN_MATCH = "no_known_match"
    INVALID_INPUT = "invalid_input"
    NOT_FOUND = "not_found"
    UNKNOWN_ERROR = "unknown_error"
    CUSTOM_INDEX = "unverified_custom_index"
    OFFLINE = "offline"


class IntelligenceHTTPError(OSError):
    def __init__(self, status: int):
        self.status = status
        super().__init__(f"Intelligence request returned HTTP {status}")


def _validate_dns(host: str) -> None:
    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("Intelligence host did not resolve")
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise ValueError("Intelligence host resolved to a non-public address")


def _safe_text(value: Any, limit: int = 600) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(
        " " if ch in "\r\n\t" else ch
        for ch in value[:limit]
        if ch in "\r\n\t" or not unicodedata.category(ch).startswith("C")
    ).strip()


def fetch_json(url: str, payload: dict[str, Any] | None = None, timeout: float = 8.0) -> Any:
    return _fetch(url, payload, timeout)


def _fetch(url, payload, timeout, *, byte_limit=None):
    parsed = urllib.parse.urlparse(url)
    if (parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS
            or parsed.port not in (None, 443) or parsed.username is not None):
        raise ValueError("Outbound host is not on the NEXUS intelligence allowlist")
    with httpx.Client(http2=True, trust_env=False, follow_redirects=False, timeout=timeout) as client:
        for attempt in range(3):
            with _OUTBOUND:
                _validate_dns(parsed.hostname)
                try:
                    if byte_limit is not None:
                        with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
                            response.raise_for_status()
                            data = bytearray()
                            for chunk in response.iter_raw():
                                if len(data) + len(chunk) > byte_limit:
                                    raise ValueError("Feed download exceeds byte limit")
                                data.extend(chunk)
                            return bytes(data)
                    response = client.request("GET" if payload is None else "POST", url, json=payload)
                    response.raise_for_status()
                    return response.json()
                except httpx.HTTPStatusError as exc:
                    status = exc.response.status_code
                    if attempt == 2 or not (status == 429 or 500 <= status < 600):
                        raise IntelligenceHTTPError(status) from exc
                except httpx.RequestError as exc:
                    raise OSError("Intelligence transport failed") from exc
            time.sleep(0.25 * 2 ** attempt + random.uniform(0, 0.2))


def query_osv(packages: list[Package], getter=fetch_json, *, cache=None) -> list[dict[str, Any]]:
    if not packages:
        return []
    queries = [{"package": {"name": p.normalized_name, "ecosystem": "PyPI"}, "version": p.version} for p in packages]
    result_slots = [{"vulns": []} for _ in queries]
    pending = dict(enumerate(queries))
    seen_tokens = {index: set() for index in pending}
    for _ in range(100):
        response = getter(OSV_URL, {"queries": list(pending.values())})
        slots = response.get("results") if isinstance(response, dict) else None
        if not isinstance(slots, list) or len(slots) != len(pending):
            raise ValueError("OSV response did not match the requested query count")
        followups = {}
        for index, slot in zip(pending, slots):
            if not isinstance(slot, dict) or not isinstance(slot.get("vulns", []), list):
                raise ValueError("Invalid OSV result slot")
            records = slot.get("vulns", [])
            if any(not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"] for v in records):
                raise ValueError("Invalid OSV advisory stub")
            result_slots[index]["vulns"].extend(records)
            token = slot.get("next_page_token")
            if token:
                if not isinstance(token, str) or token in seen_tokens[index]:
                    raise ValueError("Invalid or repeated OSV page token")
                seen_tokens[index].add(token)
                followups[index] = {**queries[index], "page_token": token}
        if not followups:
            break
        pending = followups
    else:
        raise ValueError("OSV pagination limit exceeded")
    revisions = {}
    for slot in result_slots:
        for stub in slot["vulns"]:
            revision = stub.get("modified")
            if isinstance(revision, str) and revision:
                revisions.setdefault(stub["id"], set()).add(revision)
            else:
                revisions.setdefault(stub["id"], set())
    ids = list(revisions)
    full_records: dict[str, dict[str, Any]] = {}

    def fetch_record(vuln_id: str) -> tuple[str, dict[str, Any] | None, str | None]:
        url = OSV_VULN_URL + urllib.parse.quote(vuln_id, safe="")
        try:
            revision = next(iter(revisions[vuln_id])) if len(revisions[vuln_id]) == 1 else None
            if cache is not None and revision:
                stored = cache.cached_advisory(vuln_id, revision)
                if stored is not None:
                    return vuln_id, stored, None
            record = getter(url)
            if not isinstance(record, dict) or record.get("id") != vuln_id:
                raise ValueError("Invalid OSV hydration response")
            if cache is not None and revision and record.get("modified") == revision:
                cache.cache_advisory(vuln_id, revision, record)
            return vuln_id, record, None
        except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            return vuln_id, None, str(exc)

    detail_errors: dict[str, str] = {}
    if ids:
        with ThreadPoolExecutor(max_workers=min(12, len(ids))) as pool:
            futures = [pool.submit(fetch_record, vuln_id) for vuln_id in ids]
            for future in as_completed(futures):
                vuln_id, record, error = future.result()
                if record:
                    full_records[vuln_id] = record
                elif error:
                    detail_errors[vuln_id] = error
    result: list[dict[str, Any]] = []
    for package, slot in zip(packages, result_slots):
        seen_ids = set()
        for stub in slot.get("vulns", []):
            vuln_id = stub.get("id", "UNKNOWN")
            if vuln_id in seen_ids:
                continue
            seen_ids.add(vuln_id)
            record = dict(full_records.get(vuln_id, stub))
            if vuln_id in detail_errors:
                record["_details_error"] = detail_errors[vuln_id]
            result.append({"package": package, "vulnerability": record})
    return result


def parse_cvss(vuln: dict[str, Any]) -> float | None:
    values: list[float] = []
    for entry in vuln.get("severity", []):
        try:
            if entry.get("type") == "CVSS_V3":
                score = re.search(r"(?:CVSS:3\.[01]/)(.+)", entry.get("score", ""))
                if score:
                    from .risk import cvss_v3_base
                    parsed = cvss_v3_base("CVSS:3.1/" + score.group(1))
                    if parsed is not None:
                        values.append(parsed)
            elif entry.get("type") == "CVSS_V2":
                raw = entry.get("score", "")
                if re.fullmatch(r"(?:10(?:\.0)?|[0-9](?:\.[0-9])?)", raw):
                    values.append(float(raw))
        except (ValueError, TypeError):
            pass
    for item in vuln.get("database_specific", {}).values():
        if isinstance(item, dict):
            for key in ("cvss", "severity"):
                if isinstance(item.get(key), (int, float)):
                    values.append(float(item[key]))
    return max(values) if values else None


def fixed_versions(vuln: dict[str, Any], package: Package) -> list[str]:
    versions: set[str] = set()
    for affected in vuln.get("affected", []):
        target = affected.get("package", {})
        if target.get("ecosystem") != "PyPI" or canonicalize_name(target.get("name", "")) != package.normalized_name:
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if event.get("fixed"):
                    versions.add(event["fixed"])
    return sorted(versions)


def normalize_findings(matches: list[dict[str, Any]], epss: dict[str, float] | None = None, kev_ids: set[str] | None = None) -> list[Finding]:
    epss, kev_ids = epss or {}, kev_ids or set()
    findings: list[Finding] = []
    for match in matches:
        pkg, vuln = match["package"], match["vulnerability"]
        aliases = list(dict.fromkeys(vuln.get("aliases", [])))
        advisory_id = vuln.get("id", "UNKNOWN")
        ids = {advisory_id, *aliases}
        refs = [r.get("url") for r in vuln.get("references", []) if r.get("url", "").startswith("https://")]
        findings.append(Finding(package=pkg, advisory_id=advisory_id, summary=_safe_text(vuln.get("summary")) or _safe_text(vuln.get("details"), 300) or "No advisory summary supplied", aliases=aliases, severity=parse_cvss(vuln), epss=max((epss[i] for i in ids if i in epss), default=None), kev=bool(ids & kev_ids), fixed_versions=fixed_versions(vuln, pkg), references=refs, is_malicious=advisory_id.startswith("MAL-") and not vuln.get("_details_error") and not vuln.get("withdrawn")))

    # OSV can return distinct GHSA/PYSEC records for the same issue. Merge
    # records per package when their IDs share an explicit alias.
    parent = list(range(len(findings)))

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def join(left: int, right: int) -> None:
        a, b = root(left), root(right)
        if a != b:
            parent[b] = a

    seen_ids: dict[tuple[str, str, bool], int] = {}
    for index, finding in enumerate(findings):
        for advisory_id in {finding.advisory_id, *finding.aliases}:
            key = (finding.package.key, advisory_id, finding.advisory_id.startswith("MAL-"))
            if key in seen_ids:
                join(index, seen_ids[key])
            else:
                seen_ids[key] = index
    groups: dict[int, list[Finding]] = {}
    for index, finding in enumerate(findings):
        groups.setdefault(root(index), []).append(finding)
    merged = []
    for group in groups.values():
        first = group[0]
        identifiers = {identifier for item in group for identifier in [item.advisory_id, *item.aliases]}
        cves = sorted(identifier for identifier in identifiers if identifier.startswith("CVE-"))
        if cves and not first.advisory_id.startswith("MAL-"):
            first.advisory_id = cves[0]
        first.aliases = sorted(identifiers - {first.advisory_id})
        first.severity = max((item.severity for item in group if item.severity is not None), default=None)
        first.epss = max((item.epss for item in group if item.epss is not None), default=None)
        first.kev = any(item.kev for item in group)
        first.is_malicious = any(item.is_malicious for item in group)
        first.fixed_versions = sorted({version for item in group for version in item.fixed_versions})
        first.references = list(dict.fromkeys(reference for item in group for reference in item.references))
        first.summary = next((item.summary for item in group if item.summary != "No advisory summary supplied"), first.summary)
        merged.append(first)
    return merged


def fetch_epss(ids: set[str], getter=fetch_json) -> dict[str, float]:
    if not ids:
        return {}
    result: dict[str, float] = {}
    ordered = sorted(ids)
    for start in range(0, len(ordered), 100):
        # Omitting date asks FIRST for the latest published scores. Requesting
        # today's historical snapshot can fail before its daily publication.
        url = EPSS_URL + "?cve=" + urllib.parse.quote(",".join(ordered[start:start + 100]))
        for row in getter(url).get("data", []):
            try:
                result[row["cve"]] = float(row["epss"])
            except (KeyError, ValueError, TypeError):
                continue
    return result


def fetch_kev_ids(getter=fetch_json) -> set[str]:
    doc = getter(KEV_URL)
    return {item["cveID"] for item in doc.get("vulnerabilities", []) if item.get("cveID")}


def daily_feed(source, url, parser, gaps, warnings, feeds):
    path = Path(os.environ.get("NEXUS_CACHE", ".nexus-cache")) / f"{source}.json"
    cached = load_snapshot(path)
    today = datetime.now(UTC).date().isoformat()
    if cached and cached[0] == path and str(cached[1]["metadata"].get("fetch_date", "")).startswith(today):
        snapshot = cached[1]
    else:
        try:
            raw = _fetch(url, None, 15.0, byte_limit=32 * 1024 * 1024)
            snapshot, notes = save_snapshot(path, raw, parser)
        except (OSError, ValueError):
            snapshot = cached[1] if cached else None
            notes = [f"{source.upper()} refresh failed."]
            gaps.append({"source": source, "state": "stale_snapshot" if snapshot else "missing_snapshot"})
        else:
            if any("stale snapshot" in note for note in notes):
                gaps.append({"source": source, "state": "stale_snapshot"})
        warnings.extend(notes)
    if snapshot:
        feeds[source] = snapshot["metadata"]
        return snapshot["rows"]
    return {}


def live_enrichment(packages: list[Package], getter=fetch_json, *, cache=None, gaps=None, feeds=None) -> tuple[list[dict[str, Any]], dict[str, float], set[str], list[str]]:
    matches, epss, kev, warnings = [], {}, set(), []
    gaps = [] if gaps is None else gaps
    try:
        matches = query_osv(packages, getter, cache=cache)
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        status = getattr(exc, "status", getattr(exc, "code", None))
        state = {400: ScanOutcome.INVALID_INPUT, 404: ScanOutcome.NOT_FOUND}.get(status, ScanOutcome.UNKNOWN_ERROR)
        gaps.append({"source": "osv", "state": state})
        warnings.append(f"OSV {state}: {exc}")
        return [], {}, set(), warnings
    detail_failures = sum(bool(match["vulnerability"].get("_details_error")) for match in matches)
    if detail_failures:
        gaps.append({"source": "osv_details", "state": ScanOutcome.UNKNOWN_ERROR})
        warnings.append(f"OSV advisory details unavailable for {detail_failures} matched record(s)")
    ids = {v for match in matches for v in [match["vulnerability"].get("id", ""), *match["vulnerability"].get("aliases", [])] if v.startswith("CVE-")}
    if getter is fetch_json and feeds is not None:
        scores = daily_feed("epss", EPSS_BULK_URL, parse_epss, gaps, warnings, feeds)
        kev = daily_feed("kev", KEV_URL, parse_kev, gaps, warnings, feeds)
        return matches, {key: scores[key] for key in ids if key in scores}, set(kev), warnings
    try:
        epss = fetch_epss(ids, getter)
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        warnings.append(f"EPSS unavailable: {exc}")
        gaps.append({"source": "epss", "state": ScanOutcome.UNKNOWN_ERROR})
    try:
        kev = fetch_kev_ids(getter)
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        warnings.append(f"CISA KEV unavailable: {exc}")
        gaps.append({"source": "kev", "state": ScanOutcome.UNKNOWN_ERROR})
    return matches, epss, kev, warnings

