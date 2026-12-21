"""Read resolved dependency inventories without running a package manager."""

import json
import tomllib
from dataclasses import replace
from collections import defaultdict
from packaging.utils import canonicalize_name
from packaging.version import Version
from packaging.specifiers import SpecifierSet
from .models import Package

LOCKFILES = {"poetry.lock", "Pipfile.lock", "uv.lock"}
PUBLIC_INDEXES = {"https://pypi.org/simple", "https://pypi.org"}


def marker_ambiguities(content):
    counts = defaultdict(int)
    for record in tomllib.loads(content).get("package", []):
        counts[canonicalize_name(record["name"])] += 1
    return sorted(name for name, count in counts.items() if count > 1)


def _public(url):
    from urllib.parse import urlsplit
    if not isinstance(url, str): return False
    parsed=urlsplit(url)
    return parsed.scheme == 'https' and parsed.hostname == 'pypi.org' and parsed.port in (None,443) and parsed.path.rstrip('/') in ('','/simple') and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment and '\\' not in url


def _locked_package(name, version):
    canonicalize_name(name, validate=True)
    return Package(name, str(Version(version)))


def parse_lockfile(filename, content):
    if filename == "Pipfile.lock":
        document = json.loads(content)
        sources = document.get("_meta", {}).get("sources", [])
        custom = any(not _public(source.get("url")) for source in sources)
        packages = {}
        for group in ("default", "develop"):
            for name, entry in document.get(group, {}).items():
                custom |= any(key in entry for key in ("git", "file", "path", "uri"))
                version = entry.get("version", "")
                if version.startswith("==") and "*" not in version:
                    package = replace(_locked_package(name, version[2:]), non_pypi=any(key in entry for key in ("git", "file", "path", "uri")))
                    packages[package.key] = package
        # Pipfile.lock normally lists pins without parent/child edges.
        return list(packages.values()), [], custom

    document = tomllib.loads(content)
    records = document.get("package", [])
    packages = {}
    by_name = defaultdict(list)
    dependencies = []
    custom = False
    for record in records:
        source = record.get("source")
        non_pypi_source = isinstance(source, dict) and any(key in source for key in ("git", "path", "directory", "file", "url", "workspace", "editable", "virtual"))
        custom_source = isinstance(source, dict) and ("registry" in source and not _public(source.get("registry")) or "url" in source and not _public(source.get("url")))
        if source is not None:
            if filename == "uv.lock":
                # A virtual workspace project supplies dependency declarations,
                # but is not a release to send to an advisory service.
                if "virtual" in source or "editable" in source:
                    custom = True
                    continue
                custom |= not _public(source.get("registry"))
            else:
                custom |= not _public(source.get("url"))
        package = replace(_locked_package(record["name"], record["version"]), non_pypi=non_pypi_source, custom_index=custom_source and not non_pypi_source)
        packages[package.key] = package
        if package.key not in by_name[package.normalized_name]:
            by_name[package.normalized_name].append(package.key)
        dependencies.append((package, record.get("dependencies", [])))

    edges = set()
    for parent, entries in dependencies:
        if isinstance(entries, dict):
            entries = [
                {"name": name, "constraint": value if isinstance(value, str) else value.get("version")}
                for name, value in entries.items() if isinstance(value, (str, dict))
            ]
        for entry in entries:
            candidates = by_name[canonicalize_name(entry["name"])]
            version = entry.get("version")
            constraint = entry.get("constraint")
            if version:
                candidates = [key for key in candidates if Version(packages[key].version) == Version(version)]
            elif constraint and constraint != "*":
                try:
                    supported = SpecifierSet(constraint)
                except ValueError:
                    # Poetry has constraint syntax beyond PEP 440 specifiers.
                    continue
                candidates = [key for key in candidates if supported.contains(packages[key].version, prereleases=True)]
            if len(candidates) == 1 and parent.key != candidates[0]:
                edges.add((parent.key, candidates[0]))
    return list(packages.values()), sorted(edges), custom


def parent_constraints(filename, content):
    """Return child canonical name -> all declared parent constraints."""
    if filename not in {"poetry.lock", "uv.lock"}:
        return {}
    document = tomllib.loads(content)
    records = document.get("package", [])
    result = defaultdict(list)
    for record in records:
        parent = canonicalize_name(record.get("name", ""))
        dependencies = record.get("dependencies", {})
        items = dependencies.items() if isinstance(dependencies, dict) else ((item.get("name"), item) for item in dependencies if isinstance(item, dict))
        for child, raw in items:
            if not child:
                continue
            spec = raw if isinstance(raw, str) else raw.get("version") if isinstance(raw, dict) else None
            if spec and spec != "*":
                result[canonicalize_name(child)].append({"parent": parent, "specifier": str(spec)})
    return dict(result)
