from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from packaging.utils import canonicalize_name
from pydantic import BaseModel, Field


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str = "PyPI"
    purl: str | None = None
    requested_spec: str | None = None
    scope: str = "unknown"
    extras: tuple[str, ...] = ()
    marker: str | None = None
    hashes: tuple[str, ...] = ()
    non_pypi: bool = False
    custom_index: bool = False

    @property
    def normalized_name(self) -> str:
        return canonicalize_name(self.name)

    @property
    def key(self) -> str:
        return f"{self.normalized_name}@{self.version}"


@dataclass
class Finding:
    package: Package
    advisory_id: str
    summary: str
    aliases: list[str] = field(default_factory=list)
    severity: float | None = None
    epss: float | None = None
    kev: bool = False
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    score: float = 0.0
    priority: str = "unknown"
    reasons: list[str] = field(default_factory=list)
    is_malicious: bool = False

    def to_dict(self) -> dict[str, Any]:
        package = asdict(self.package)
        package["key"] = self.package.key
        return {**asdict(self), "package": package}


class RiskReason(BaseModel):
    rule_id: str
    bucket: str
    points: float
    evidence: str
    source_url: str | None = None
    untrusted_summary: str | None = None


class RiskAssessment(BaseModel):
    name: str
    normalized_name: str
    purl: str | None = None
    requested_spec: str | None = None
    resolved_version: str | None = None
    scope: str
    dependency_type: str
    exposure_paths: list[list[str]]
    transitive_depth: int | None
    roots_truncated: bool
    risk_score: float = Field(ge=0, le=100)
    severity_label: str
    score_buckets: dict[str, float]
    reasons: list[RiskReason]
    fixed_version: str | None = None
    safe_upgrade_status: str = "not_applicable"
    remediation: dict[str, Any] = Field(default_factory=dict)
    license: str | None = None
    license_risk: str = "unknown"
    license_warnings: list[str] = Field(default_factory=list)
    epss_max: float | None = None
    epss_model_version: str | None = None
    is_kev: bool = False
    is_malicious: bool = False
    attestation_status: str = "not_evaluated"
    phantom_release_status: str = "not_evaluated"
    pep770_sbom_detected: bool | None = None
    verification_status: str
    waived: bool = False
    waiver_status: str = "not_applicable"
    active_waivers: list[dict[str, Any]] = Field(default_factory=list)
    expired_waivers: list[dict[str, Any]] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
    data_gaps: list[dict[str, Any]]

