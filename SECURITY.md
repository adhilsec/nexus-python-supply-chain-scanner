# NEXUS security boundaries

Intelligence calls use a fixed HTTPS host allowlist, TLS verification, and no automatic redirects or environment proxies. Before each request, NEXUS checks every DNS answer for a public unicast address. HTTPX resolves the hostname again when connecting. This leaves a DNS rebinding and time-of-check/time-of-use gap because the validated address is not pinned.

Manifests and SBOMs are treated as data. Keep the API on the local loopback interface. Files that declare a custom index are excluded from public intelligence queries.

Source repository identifiers are restricted to recognized repository hosts and owner/repository paths. NEXUS sends them to the fixed deps.dev API endpoint. Repository hosts are never fetched directly by enrichment. Official PyPI validation requires HTTPS, exact host `pypi.org`, default/443 port, `/simple` or `/simple/`, and no userinfo, query, fragment, backslash, traversal, or lookalike hostname.

Exposure paths are capped at 16 roots and expose `root_provenance` as `declared` or `inferred`. Missing archive metadata lowers assessment confidence without an archive penalty. Candidate checks use known advisory and release metadata. Non-PyPI/custom-index entries and PEP 503 canonical-name collisions are isolated before public enrichment, with `unverified_non_pypi` / `unverified_custom_index` statuses and skipped-enrichment gaps. `clean_count` excludes findings, unresolved, offline, and isolated entries. Unknown licenses remain `NOASSERTION`/unknown.

MAL- and malicious findings short-circuit remediation to removal and credential-rotation guidance. Missing or unsupported parent constraints conservatively produce `no_fix` rather than a verified upgrade. OpenVEX waivers are time-limited and expiry reevaluation does not mutate stored raw findings.

The frontend filters advisory links to HTTPS and the audit found no `dangerouslySetInnerHTML` or `innerHTML` sinks. Remaining boundaries are the CycloneDX HTTP 501 stub, DNS validation TOCTOU, external-feed availability, and unspecified Stages 4–6.

The local environment has HTTPX 0.28.1, h2 4.4.1, and packaging 26.4. HTTP/2 is configured, with live negotiation still unverified. The v1 segment of the FIRST EPSS API denotes the API version. Snapshot model versions come from the feed header.
## Current verification

The local defensive scanner has 88 passing tests and 20 passing subtests. The
frontend production build passes. A single existing Starlette/httpx deprecation
warning remains. CycloneDX export is explicitly unavailable unless the optional
library is installed; the application does not claim schema compliance without
that dependency.

Residual risks include DNS validation TOCTOU, unverified live-feed behavior,
unknown archive metadata, and the 16-root graph limit. These are surfaced as
limitations rather than treated as clean security evidence.
