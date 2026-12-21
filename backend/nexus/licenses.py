"""Conservative policy classification for SPDX expressions."""

import re
from .scoring_config import LICENSE_PREFIXES, LICENSE_SETS
from .presentation import safe_text

ORDER = ("permissive", "weak_copyleft", "strong_copyleft", "restrictive", "unknown")
TOKEN = re.compile(r"\(|\)|[A-Za-z0-9][A-Za-z0-9.:+_-]*")

def license_fallback(spdx=None, *, pypi_license=None, license_expression=None, classifiers=()):
    """Return conservative classification plus evidence source."""
    if spdx and str(spdx).strip().upper() != "NOASSERTION":
        risk, warnings = license_policy(spdx)
        return {"risk": risk, "source": "spdx", "expression": safe_text(spdx), "warnings": warnings}
    text = " ".join([str(license_expression or ""), str(pypi_license or ""), *[str(x) for x in classifiers]])
    if not text.strip():
        return {"risk": "unknown", "source": "unknown", "expression": None, "warnings": ["License evidence is missing."]}
    risk, warnings = license_policy("MIT" if "MIT License" in text else text)
    return {"risk": risk, "source": "estimated", "expression": safe_text(text), "warnings": warnings + ["Estimated from PyPI metadata; verify with the publisher."]}


def license_policy(expression):
    raw = safe_text(expression, 500)
    tokens = TOKEN.findall(raw)
    warnings = []
    pos = 0

    def consume():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError
        token = tokens[pos]
        pos += 1
        return token

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def atom(depth):
        if depth > 24:
            raise ValueError
        token = consume()
        if token == "(":
            outcome = choice(depth + 1)
            if consume() != ")":
                raise ValueError
            return outcome
        if token in ("AND", "OR", "WITH", ")"):
            raise ValueError
        risk = next((level for level in ORDER if token in LICENSE_SETS.get(level, ()) or token.startswith(LICENSE_PREFIXES.get(level, ()))), "unknown")
        if peek() == "WITH":
            consume()
            exception = consume()
            if exception in ("AND", "OR", "WITH", "(", ")"):
                raise ValueError
            warnings.append(f"Review SPDX exception {exception}.")
        return ORDER.index(risk)

    def conjunction(depth):
        result = atom(depth)
        while peek() == "AND":
            consume()
            result = max(result, atom(depth))
        return result

    def choice(depth):
        result = conjunction(depth)
        while peek() == "OR":
            consume()
            result = min(result, conjunction(depth))
            warnings.append("SPDX OR requires an explicit license choice.")
        return result

    try:
        if "".join(tokens) != re.sub(r"\s+", "", raw):
            raise ValueError
        risk = ORDER[choice(0)]
        if peek() is not None:
            raise ValueError
    except ValueError:
        risk = "unknown"
        warnings = []
    if risk != "permissive":
        warnings.append(f"License policy classification: {risk}. Review before distribution.")
    return risk, list(dict.fromkeys(warnings))
