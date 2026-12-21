"""Validate and atomically retain daily intelligence snapshots."""

import csv
import gzip
import hashlib
import io
import json
import os
import re
import tempfile
from datetime import UTC, date, datetime
from pathlib import Path

MAX_EPSS_BYTES = 96 * 1024 * 1024
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def parse_epss(raw: bytes, limit: int = MAX_EPSS_BYTES) -> tuple[dict, dict]:
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as zipped:
        decoded = zipped.read(limit + 1)
    if len(decoded) > limit:
        raise ValueError("EPSS exceeds decompression limit")
    lines = io.StringIO(decoded.decode("utf-8-sig"))
    header = lines.readline()
    if not header.startswith("#"):
        raise ValueError("EPSS metadata header missing")
    fields = dict(re.findall(r"(model_version|score_date)\s*:\s*([^,\s]+)", header))
    if not fields.get("model_version") or not fields.get("score_date"):
        raise ValueError("EPSS version or score date missing")
    date.fromisoformat(fields["score_date"])
    scores = {}
    for row in csv.DictReader(line for line in lines if not line.startswith("#")):
        cve, score = row["cve"], float(row["epss"])
        if not CVE.fullmatch(cve) or not 0 <= score <= 1:
            raise ValueError("Invalid EPSS row")
        scores[cve] = score
    if not scores:
        raise ValueError("Empty EPSS snapshot")
    return fields | {"row_count": len(scores)}, scores


def parse_kev(raw: bytes) -> tuple[dict, dict]:
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("Invalid KEV document")
    version, released = document.get("catalogVersion"), document.get("dateReleased")
    vulnerabilities = document.get("vulnerabilities")
    if not isinstance(version, str) or not version or not isinstance(released, str):
        raise ValueError("Missing KEV catalog version or release date")
    datetime.fromisoformat(released.replace("Z", "+00:00"))
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        raise ValueError("Empty KEV catalog")
    rows = {}
    for row in vulnerabilities:
        if not isinstance(row, dict) or not CVE.fullmatch(str(row.get("cveID", ""))):
            raise ValueError("Invalid KEV record")
        rows[row["cveID"]] = row
    return {"catalogVersion": version, "dateReleased": released, "row_count": len(rows)}, rows


def save_snapshot(path: Path, raw: bytes, parser) -> tuple[dict, list[str]]:
    """Replace one envelope so content and freshness metadata change together."""
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = path.with_suffix(".previous.json")
    try:
        metadata, rows = parser(raw)
        current = load_snapshot(path)
        snapshot = {"metadata": metadata | {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "fetch_date": datetime.now(UTC).isoformat(),
        }, "rows": rows}
        if current and current[0] == path:
            _atomic_json(previous, current[1])
        _atomic_json(path, snapshot)
    except (OSError, ValueError, KeyError, TypeError) as error:
        fallback = load_snapshot(path)
        if fallback:
            return fallback[1], ["Feed refresh failed. Using a stale snapshot."]
        raise ValueError("Feed unavailable and no valid snapshot exists") from error
    old_model = current[1]["metadata"].get("model_version") if current else None
    new_model = metadata.get("model_version")
    warnings = [f"EPSS model changed from {old_model} to {new_model}."] if old_model and old_model != new_model else []
    return snapshot, warnings


def load_snapshot(path: Path) -> tuple[Path, dict] | None:
    for candidate in (path, path.with_suffix(".previous.json")):
        try:
            snapshot = json.loads(candidate.read_bytes())
            if isinstance(snapshot["metadata"], dict) and isinstance(snapshot["rows"], dict) and snapshot["rows"]:
                return candidate, snapshot
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return None


def _atomic_json(path: Path, payload: dict) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(json.dumps(payload, allow_nan=False).encode())
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.replace(temporary, path)
        finally:
            handle.close()
            temporary.unlink(missing_ok=True)
