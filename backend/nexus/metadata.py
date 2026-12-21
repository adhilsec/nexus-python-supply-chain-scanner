"""Cache package metadata and derive declared links among supplied packages."""

from urllib.parse import quote
from collections import defaultdict
from datetime import UTC, datetime, timedelta
import re
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from .presentation import safe_text
from .scoring_config import COOLDOWN_DAYS

TTL_SECONDS = 24 * 60 * 60
REPO = re.compile(r"(?:https://)?(github\.com|gitlab\.com|bitbucket\.org)/([\w.-]+)/([\w.-]+)/?", re.ASCII | re.IGNORECASE)


def repository_key(value):
    match = REPO.fullmatch(value) if isinstance(value, str) else None
    if not match:
        return None
    host, owner, repo = match.groups()
    repo = repo.lower().removesuffix(".git")
    if owner in {".", ".."} or repo in {"", ".", ".."}:
        return None
    return f"{host.lower()}/{owner.lower()}/{repo}"


def release_metadata(packages, store, getter, offline, gaps):
    results = {}
    by_url = {}
    def read(source, url, package_key):
        if url not in by_url:
            data = store.cached_metadata(url, TTL_SECONDS)
            if data is None and not offline:
                try:
                    data = getter(url)
                    if not isinstance(data, dict):
                        raise ValueError("Invalid metadata response")
                    store.cache_metadata(url, data)
                except (OSError, ValueError):
                    data = None
            by_url[url] = data
        if by_url[url] is None:
            gaps.append({"source": source, "state": "cache_miss" if offline else "unknown_error", "package_key": package_key})
        return by_url[url] or {}

    for package in packages:
        if not package.version or package.non_pypi or package.key in results:
            continue
        name = quote(package.normalized_name, safe="")
        version = quote(package.version, safe="")
        urls = {
            "pypi_release": f"https://pypi.org/pypi/{name}/{version}/json",
            "deps_dev": f"https://api.deps.dev/v3/systems/pypi/packages/{name}/versions/{version}",
        }
        records = {source: read(source, url, package.key) for source, url in urls.items()}
        info = records.get("pypi_release", {}).get("info")
        details = {"requires_dist": []}
        if isinstance(info, dict) and isinstance(info.get("requires_dist"), list):
            details["requires_dist"] = [safe_text(item) for item in info["requires_dist"] if isinstance(item, str)]
        files = records["pypi_release"].get("urls")
        if isinstance(files, list) and files:
            if all(isinstance(item, dict) and type(item.get("yanked")) is bool for item in files):
                details["yanked"] = all(item["yanked"] for item in files)
            try:
                dates = [datetime.fromisoformat(item["upload_time_iso_8601"].replace("Z", "+00:00")) for item in files]
                details["fresh_release"] = datetime.now(UTC) - min(dates) < timedelta(days=COOLDOWN_DAYS)
            except (TypeError, AttributeError, KeyError, ValueError):
                pass
        licenses = records.get("deps_dev", {}).get("licenses")
        if isinstance(licenses, list):
            details["licenses"] = [safe_text(item) for item in licenses if isinstance(item, str)]
        related = records["deps_dev"].get("relatedProjects", [])
        if isinstance(related, list):
            for relation in related:
                if not isinstance(relation, dict) or relation.get("relationType") != "SOURCE_REPO":
                    continue
                key = relation.get("projectKey")
                repo = repository_key(key.get("id")) if isinstance(key, dict) else None
                if repo is None:
                    continue
                project = read("deps_dev_project", "https://api.deps.dev/v3/projects/" + quote(repo, safe=""), package.key)
                scorecard = project.get("scorecard")
                checks = scorecard.get("checks", []) if isinstance(scorecard, dict) else []
                details["project_health"] = {
                    "repository": repo,
                    "stars": project.get("starsCount") if type(project.get("starsCount")) is int else None,
                    "open_issues": project.get("openIssuesCount") if type(project.get("openIssuesCount")) is int else None,
                    "archived": project.get("archived") if type(project.get("archived")) is bool else None,
                    "license": safe_text(project.get("license")),
                    "checks": {row["name"]: row["score"] for row in checks
                               if isinstance(row, dict) and row.get("name") in ("Maintained", "Code-Review", "Dangerous-Workflow")
                               and type(row.get("score")) in (int, float) and 0 <= row["score"] <= 10} if isinstance(checks, list) else {},
                }
                break
        results[package.key] = details
    return results


def estimated_edges(packages, metadata):
    edges = set()
    by_name = defaultdict(list)
    for package in packages:
        if package.version:
            by_name[package.normalized_name].append(package)
    for parent in packages:
        for declaration in metadata.get(parent.key, {}).get("requires_dist", []):
            try:
                requirement = Requirement(declaration)
            except InvalidRequirement:
                continue
            if requirement.url or requirement.marker:
                continue
            for child in by_name[canonicalize_name(requirement.name)]:
                if (parent.key != child.key and child.version
                        and requirement.specifier.contains(child.version, prereleases=True)):
                    edges.add((parent.key, child.key))
    return sorted(edges)
