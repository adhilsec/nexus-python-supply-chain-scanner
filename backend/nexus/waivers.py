"""Validate time-limited triage waivers without changing raw evidence."""

import json
import copy
from datetime import UTC, datetime
from packaging.utils import canonicalize_name
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .presentation import safe_text

MAX_WAIVER_BYTES = 2 * 1024 * 1024


class Waiver(BaseModel):
    model_config = ConfigDict(extra="forbid")
    waiver_id: str = Field(min_length=1, max_length=128)
    vuln_id: str | None = Field(default=None, max_length=128)
    rule_id: str | None = Field(default=None, max_length=128)
    package: str = Field(min_length=1, max_length=200)
    version: str | None = Field(default=None, max_length=100)
    purl: str | None = Field(default=None, max_length=512)
    justification: str = Field(min_length=1, max_length=600)
    approver: str = Field(min_length=1, max_length=128)
    created_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def validate_lifecycle(self):
        for name in ("waiver_id", "justification", "approver", "vuln_id", "rule_id"):
            value = getattr(self, name)
            if value is not None:
                clean = safe_text(value).strip()
                if not clean:
                    raise ValueError(f"{name} cannot be blank")
                setattr(self, name, clean)
        if not (self.vuln_id or self.rule_id):
            raise ValueError("A vulnerability or rule ID is required")
        if any(value.utcoffset() != UTC.utcoffset(None) for value in (self.created_at, self.expires_at)):
            raise ValueError("Waiver timestamps must be UTC")
        if self.expires_at <= self.created_at:
            raise ValueError("Waiver expiry must follow creation")
        self.package = canonicalize_name(self.package, validate=True)
        return self


def load_waivers(raw):
    if len(raw) > MAX_WAIVER_BYTES:
        raise ValueError("Waiver payload exceeds 2 MiB")
    document = json.loads(raw)
    entries = document.get("waivers") if isinstance(document, dict) else document
    if not isinstance(entries, list):
        raise ValueError("Expected a waiver list")
    waivers = [Waiver.model_validate(entry) for entry in entries]
    if len({waiver.waiver_id for waiver in waivers}) != len(waivers):
        raise ValueError("Duplicate waiver IDs")
    return waivers

def load_openvex(raw):
    """Import NEXUS-expiring OpenVEX statements; never create permanent waivers."""
    document = json.loads(raw)
    statements = document.get("statements") if isinstance(document, dict) else None
    if not isinstance(statements, list):
        raise ValueError("Expected OpenVEX statements")
    entries = []
    for statement in statements:
        if statement.get("status") not in {"not_affected", "fixed"}:
            continue
        if not statement.get("expires_at"):
            raise ValueError("OpenVEX statement missing required expires_at under NEXUS policy")
        vuln = statement.get("vulnerability")
        vuln_id = vuln.get("name") if isinstance(vuln, dict) else vuln
        products = statement.get("products") or []
        product = products[0] if products else None
        package = (product or "").split("/")[-1].split("@")[0] or statement.get("package")
        entries.append({"waiver_id": statement.get("@id", vuln_id), "vuln_id": vuln_id, "package": package, "purl": product, "justification": statement.get("justification") or statement.get("impact_statement") or "OpenVEX statement", "approver": statement.get("author", "OpenVEX"), "created_at": statement.get("timestamp") or datetime.now(UTC).isoformat(), "expires_at": statement["expires_at"]})
    return load_waivers(json.dumps(entries).encode())

def reevaluate_scan(scan_payload, now_utc=None):
    """Recompute waiver state without changing stored raw scores."""
    now = now_utc or datetime.now(UTC)
    out = copy.deepcopy(scan_payload)
    active_total = expired_total = 0
    for finding in out.get("findings", []) or []:
        assessment = finding.get("assessment")
        if not isinstance(assessment, dict):
            continue
        def is_expired(w):
            try:
                return bool(w.get("expires_at") and datetime.fromisoformat(w["expires_at"].replace("Z", "+00:00")) <= now)
            except (TypeError, ValueError):
                return True
        expired = [w for w in assessment.get("active_waivers", []) if is_expired(w)]
        if expired:
            assessment["active_waivers"] = [w for w in assessment.get("active_waivers", []) if w not in expired]
            assessment.setdefault("expired_waivers", []).extend(expired)
            assessment["waived"] = False
            assessment["waiver_status"] = "expired"
        active_total += len(assessment.get("active_waivers", [])); expired_total += len(assessment.get("expired_waivers", []))
    out["active_waiver_count"] = active_total
    out["expired_waiver_count"] = expired_total
    return out


def matching_waivers(package, identifiers, rule_ids, waivers, now):
    active, expired = [], []
    for waiver in waivers:
        if waiver.package != package.normalized_name or (waiver.version and waiver.version != package.version) or (waiver.purl and waiver.purl != package.purl):
            continue
        if not (waiver.vuln_id in identifiers or waiver.rule_id in rule_ids) or now < waiver.created_at:
            continue
        (active if now < waiver.expires_at else expired).append(waiver.model_dump(mode="json"))
    return active, expired
