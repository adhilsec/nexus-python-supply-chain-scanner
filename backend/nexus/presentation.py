"""Sanitize advisory data at the boundary, including older persisted scans."""

import unicodedata
from urllib.parse import urlsplit


def safe_text(value, limit=600):
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value[:limit] if not unicodedata.category(ch).startswith("C"))


def safe_reference(value):
    if not isinstance(value, str) or value != safe_text(value, 2048):
        return False
    if not value.startswith("https://") or any(ch.isspace() for ch in value) or "\\" in value:
        return False
    try:
        url = urlsplit(value)
        return bool(url.hostname and url.username is None and url.port in (None, 443))
    except ValueError:
        return False


def sanitize_finding(finding):
    result = dict(finding)
    for field in ("advisory_id", "summary"):
        if field in result:
            result[field] = safe_text(result[field])
    for field in ("aliases", "fixed_versions", "reasons"):
        if isinstance(result.get(field), list):
            result[field] = [safe_text(value) for value in result[field][:100]]
    if isinstance(result.get("references"), list):
        result["references"] = [url for url in result["references"][:100] if safe_reference(url)]
    return result
