"""Read Python requirement declarations without resolving or executing them."""

import re
import tomllib

from packaging.requirements import Requirement
from packaging.version import Version

from .models import Package
from .presentation import safe_text

HASH = re.compile(r"(?:^|\s)--hash(?:=|\s+)((?:sha256|sha384|sha512):[0-9a-fA-F]+)(?=\s|$)")
INCLUDE = re.compile(r"^(?:-[rc]|--requirement|--constraint)(?:\s|=|[^-]|$)")


def declarations(filename, content):
    warnings = []
    custom = False
    project_custom = False
    if filename == "pyproject.toml":
        document = tomllib.loads(content)
        project = document.get("project", {})
        scoped = [(item, "runtime") for item in project.get("dependencies", [])]
        for entries in project.get("optional-dependencies", {}).values():
            scoped.extend((entry, "runtime") for entry in entries)
        groups = document.get("dependency-groups", {})
        poetry_sources = document.get("tool", {}).get("poetry", {}).get("source", [])
        uv_indexes = document.get("tool", {}).get("uv", {}).get("index", [])
        project_custom = bool(poetry_sources or uv_indexes)

        def group_entries(name, trail):
            if name in trail or name not in groups or len(trail) >= 32:
                raise ValueError("Invalid or cyclic dependency-group include")
            for entry in groups[name]:
                if isinstance(entry, str):
                    yield entry
                elif isinstance(entry, dict) and set(entry) == {"include-group"}:
                    yield from group_entries(entry["include-group"], (*trail, name))
                else:
                    raise ValueError("Invalid dependency-group entry")

        for group in groups:
            scoped.extend((entry, "dev") for entry in group_entries(group, ()))
    else:
        scope = "dev" if filename == "requirements-dev.txt" else "runtime"
        scoped = []
        for line in re.sub(r"\\\r?\n", " ", content).splitlines():
            line = re.split(r"\s+#|^#", line, maxsplit=1)[0].strip()
            if not line:
                continue
            if INCLUDE.match(line) or re.match(r"^-r[^-\s].+", line) or re.match(r"^-c[^-\s].+", line):
                kind = "constraint_include" if line.startswith(("-c", "--constraint")) else "requirement_include"
                raw = safe_text(line, 512)
                warnings.append(f"structured_include:{kind}:{raw}:unsupported:unresolved:data_gap=local_file_not_followed")
                continue
            if line.startswith(("-e ", "--editable ", "git+", "file:", "./", "../", "/", "\\")) or (line.startswith(("http:", "https:")) and " @ " not in line):
                custom = True
                warnings.append("Non-PyPI dependency declaration was not resolved.")
                continue
            if line.startswith("-"):
                continue
            scoped.append((line, scope))

    packages = {}
    for line, scope in scoped:
        hashes = tuple(sorted(set(HASH.findall(line))))
        text = HASH.sub("", line).strip()
        legacy = re.fullmatch(r"([\w.-]+)\s*\(([^)]+)\)", text)
        if legacy and not legacy[2].startswith(("=", "<", ">", "!", "~")):
            text = f"{legacy[1]}=={legacy[2]}"
        requirement = Requirement(text)
        specifiers = list(requirement.specifier)
        version = ""
        if len(specifiers) == 1 and specifiers[0].operator == "==" and "*" not in specifiers[0].version:
            version = str(Version(specifiers[0].version))
        custom |= requirement.url is not None
        package = Package(
            requirement.name, version, requested_spec=str(requirement.specifier),
            scope=scope, extras=tuple(sorted(requirement.extras)),
            marker=str(requirement.marker) if requirement.marker else None,
            hashes=hashes, non_pypi=requirement.url is not None,
            custom_index=project_custom and requirement.url is None,
        )
        previous = packages.get(package.key)
        if previous is not None and previous != package:
            warnings.append(f"Multiple declarations for {package.normalized_name}; first declaration retained.")
        packages.setdefault(package.key, package)
    return list(packages.values()), list(dict.fromkeys(warnings)), custom
