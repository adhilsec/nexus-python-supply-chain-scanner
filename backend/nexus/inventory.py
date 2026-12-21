from __future__ import annotations

import json
import io
import re
import tomllib
from urllib.parse import urlsplit
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .models import Package
from .lockfiles import LOCKFILES, parse_lockfile

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\(([^)]+)\)|==\s*([^\s;]+))")


class InventoryError(ValueError):
    pass


def custom_index_policy(text: str) -> tuple[bool, bool]:
    custom = mixed = False
    for line in text.splitlines():
        match = re.match(r"^\s*(--index-url|--extra-index-url|--find-links|-i|-f)(?:\s+|=|$)(.*)", line)
        if match:
            option, value = match.groups()
            raw = value.strip()
            parsed = urlsplit(raw)
            official = (parsed.scheme == "https" and parsed.hostname == "pypi.org" and parsed.port in (None, 443)
                        and parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment
                        and "\\" not in raw and parsed.path in ("/simple", "/simple/"))
            if option in {"--find-links", "-f"} or not official:
                custom = True
                mixed |= option == "--extra-index-url"
    return custom, mixed


def _package(name: str, version: str, purl: str | None = None) -> Package:
    name, version = name.strip(), version.strip()
    if not name or not version or any(ch in name + version for ch in "\r\n\0"):
        raise InventoryError("Package name and version must be present and valid")
    return Package(name=name, version=version, purl=purl)


def parse_requirements(text: str) -> list[Package]:
    packages: dict[str, Package] = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:")):
            continue
        match = _REQ.match(line)
        if not match:
            raise InventoryError(f"Line {number}: pin each dependency with == or provide name (version)")
        name, version = match.group(1), match.group(2) or match.group(3)
        package = _package(name, version)
        packages[package.normalized_name] = package
    return sorted(packages.values(), key=lambda p: p.name.lower())


def parse_pyproject(data: str) -> list[Package]:
    try:
        parsed = tomllib.loads(data)
    except tomllib.TOMLDecodeError as exc:
        raise InventoryError(f"Invalid pyproject.toml: {exc}") from exc
    raw = parsed.get("project", {}).get("dependencies", [])
    return parse_requirements("\n".join(raw))


def _cyclonedx_component(component: dict[str, Any]) -> Package | None:
    if component.get("type") != "library":
        return None
    name, version = component.get("name"), component.get("version")
    purl = component.get("purl")
    if not name or not version:
        return None
    if purl and not purl.startswith("pkg:pypi/"):
        return None
    return _package(name, version, purl)


def parse_cyclonedx_json(data: str) -> tuple[list[Package], list[tuple[str, str]]]:
    try:
        doc = json.loads(data)
    except json.JSONDecodeError as exc:
        raise InventoryError(f"Invalid JSON SBOM: {exc}") from exc
    if doc.get("bomFormat") != "CycloneDX":
        raise InventoryError("Expected a CycloneDX JSON SBOM")
    packages: dict[str, Package] = {}
    for item in doc.get("components", []):
        pkg = _cyclonedx_component(item)
        if pkg:
            packages[pkg.key] = pkg
    edges: list[tuple[str, str]] = []
    refs = {item.get("bom-ref"): _cyclonedx_component(item) for item in doc.get("components", [])}
    for dep in doc.get("dependencies", []):
        parent = refs.get(dep.get("ref"))
        if not parent:
            continue
        for ref in dep.get("dependsOn", []):
            child = refs.get(ref)
            if child:
                edges.append((parent.key, child.key))
    return sorted(packages.values(), key=lambda p: p.key), edges


def parse_cyclonedx_xml(data: str) -> tuple[list[Package], list[tuple[str, str]]]:
    if re.search(r"<!DOCTYPE|<!ENTITY", data, flags=re.IGNORECASE):
        raise InventoryError("CycloneDX XML must not contain DTD or entity declarations")
    try:
        parser = ElementTree.iterparse(io.StringIO(data), events=("start", "end"))
        depth = 0
        for event, _ in parser:
            depth += 1 if event == "start" else -1
            if depth > 64:
                raise InventoryError("CycloneDX XML nesting exceeds 64 levels")
        root = parser.root
    except ElementTree.ParseError as exc:
        raise InventoryError(f"Invalid XML SBOM: {exc}") from exc
    if not root.tag.endswith("bom"):
        raise InventoryError("Expected a CycloneDX XML SBOM")
    packages: dict[str, Package] = {}
    refs: dict[str, Package] = {}
    for node in root.iter():
        if not node.tag.endswith("component"):
            continue
        values = {child.tag.rsplit("}", 1)[-1]: (child.text or "") for child in node}
        if node.attrib.get("type") != "library" or not values.get("name") or not values.get("version"):
            continue
        purl = values.get("purl") or None
        if purl and not purl.startswith("pkg:pypi/"):
            continue
        pkg = _package(values["name"], values["version"], purl)
        packages[pkg.key] = pkg
        if node.attrib.get("bom-ref"):
            refs[node.attrib["bom-ref"]] = pkg
    edges: list[tuple[str, str]] = []
    for dep in (node for node in root.iter() if node.tag.endswith("dependency")):
        parent = refs.get(dep.attrib.get("ref", ""))
        if not parent:
            continue
        for child in dep:
            target = refs.get(child.attrib.get("ref", ""))
            if child.tag.endswith("dependency") and target:
                edges.append((parent.key, target.key))
    return sorted(packages.values(), key=lambda p: p.key), edges


def parse_inventory(filename: str, data: str) -> tuple[list[Package], list[tuple[str, str]]]:
    suffix = Path(filename).suffix.lower()
    if Path(filename).name in LOCKFILES:
        try:
            packages, edges, _ = parse_lockfile(Path(filename).name, data)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise InventoryError("Invalid lockfile or unsupported package record") from exc
        return packages, edges
    if Path(filename).name == "pyproject.toml":
        return parse_pyproject(data), []
    if Path(filename).name in {"requirements.txt", "requirements-dev.txt"} or suffix in {".txt", ".in"}:
        return parse_requirements(data), []
    if suffix == ".json":
        return parse_cyclonedx_json(data)
    if suffix == ".xml":
        return parse_cyclonedx_xml(data)
    raise InventoryError("Supported inputs: pinned requirements files, pyproject.toml, and CycloneDX JSON/XML")

