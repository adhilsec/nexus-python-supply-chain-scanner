"""Evaluate candidate releases using advisory and release metadata only."""

from datetime import datetime, timedelta
from difflib import unified_diff
from urllib.parse import quote
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version
from .intel import OSV_URL
from .scoring_config import COOLDOWN_DAYS

VERIFY = ["Review release notes and provenance.", "Regenerate the lockfile and artifact hashes.", "Run project tests before deploying."]

def _valid_version(value):
    try:
        Version(value)
        return True
    except (InvalidVersion, TypeError):
        return False


def simulate_upgrade(package, candidates, getter, now, *, constraints=(), source_lines=(), malicious=False, parent_constraints_known=True):
    if malicious:
        return {
            "status": "malicious_or_yanked", "fixed_version": None,
            "incident_response": ["Stop installation and remove the affected release.",
                                  "Isolate affected hosts or CI runners if it ran.",
                                  "Rotate exposed credentials and review logs and build outputs."],
        }
    if not parent_constraints_known:
        return {"status": "no_fix", "fixed_version": next((str(v) for v in candidates if _valid_version(v)), None),
                "notes": ["Parent constraints are unavailable. A safe upgrade could not be verified."],
                "verification": VERIFY}
    versions = set()
    notes = []
    for candidate in candidates:
        try:
            versions.add(Version(candidate))
        except (InvalidVersion, TypeError):
            notes.append("An invalid fixed-version value was skipped.")
    blocked = fresh = unsafe = False
    invalid_constraints = []
    parsed_constraints = []
    for constraint in constraints:
        label = constraint.get("specifier") if isinstance(constraint, dict) else str(constraint)
        parent = constraint.get("parent") if isinstance(constraint, dict) else None
        try:
            parsed_constraints.append((f"{parent}: {label}" if parent else label, SpecifierSet(label)))
        except (TypeError, ValueError):
            invalid_constraints.append(f"{parent}: {label}" if parent else label)
    if invalid_constraints:
        return {"status": "no_fix", "fixed_version": next((str(v) for v in candidates if _valid_version(v)), None),
                "notes": ["Parent constraints are unparseable: " + ", ".join(invalid_constraints)],
                "verification": VERIFY}
    for version in sorted(versions):
        if package.version and version <= Version(package.version):
            continue
        incompatible = [(spec, specset) for spec, specset in parsed_constraints
                        if not specset.contains(version, prereleases=True)]
        if incompatible:
            blocked = True
            notes.append(f"Candidate {version} blocked by parent constraint(s): " + ", ".join(spec for spec, _ in incompatible))
            continue
        query = {"queries": [{"package": {"ecosystem": "PyPI", "name": package.normalized_name}, "version": str(version)}]}
        url = f"https://pypi.org/pypi/{quote(package.normalized_name, safe='')}/{quote(str(version), safe='')}/json"
        try:
            slots = getter(OSV_URL, query)["results"]
            if not isinstance(slots, list) or len(slots) != 1 or not isinstance(slots[0], dict) or slots[0].get("next_page_token"):
                raise ValueError
            matches = slots[0].get("vulns", [])
            if not isinstance(matches, list):
                raise ValueError
            if matches:
                unsafe = True
                continue
            files = getter(url)["urls"]
            if not files or any(type(record.get("yanked")) is not bool for record in files):
                raise ValueError
            valid = [record for record in files if not record["yanked"]]
            if not valid:
                unsafe = True
                continue
            published = min(datetime.fromisoformat(record["upload_time_iso_8601"].replace("Z", "+00:00")) for record in valid)
            if now - published < timedelta(days=COOLDOWN_DAYS):
                fresh = True
                continue
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            notes.append(f"Verification evidence unavailable for {version}.")
            continue
        line = f"{package.normalized_name}=={version}"
        update = [line + "\n"]
        diff = "".join(unified_diff(source_lines, update, fromfile="current-pin", tofile="candidate-pin")) if source_lines else None
        evidence = [f"Checked parent constraint: {spec}" for spec, _ in parsed_constraints]
        return {"status": "verified", "fixed_version": str(version), "requirement": line, "diff": diff, "verification": VERIFY, "notes": notes + evidence}
    status = "cooldown_warning" if fresh else "blocked_by_constraint" if blocked else "malicious_or_yanked" if unsafe else "no_fix"
    return {"status": status, "fixed_version": None, "notes": notes, "verification": VERIFY,
            "guidance": "Review upstream guidance and mitigate exposure while candidate verification is incomplete."}
