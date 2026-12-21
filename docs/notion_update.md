# NEXUS Notion catch-up

Live Notion editing was not available in this environment, so this file is the
ready-to-paste update for project page `43c23887-d3ad-8120-9513-cf727b4da5c5`.

## Commit chain

`7960811d` → `3cd1e23d` → `ec7e179c` → `1a248202` → `bd94cb67` → `315d5602` →
`1d3f2a60` → `ced352c0` → `9bf9bb90` → `35fa2ea7` → `0eba89cc` → `1ba52db4` →
`0b542a5b` → `59ee0e99` → `1fa9bc89` → `c4fe86ed` → `96ceb7cc` → `4adede59` →
`8b99eefb`.

## Verified status

- Backend compilation: passed.
- Pytest: 124 passed, 20 subtests, 0 setup errors, one existing Starlette/httpx deprecation warning.
- Vite production build: passed.
- Export formats: SPDX 2.3-shaped JSON, SARIF 2.1.0-shaped JSON, OpenVEX-style JSON, HTML/JSON reports, honest HTTP 501 CycloneDX guard.
- Waiver expiry: OpenVEX parsing and reevaluation are wired into stored scans, exports, reports, and scan diffs.

## Remaining work

Stages 0–3 are complete for the verified local scope. CycloneDX export remains
an honest 501 stub and CycloneDX ref-only edges do not invent constraints.

Parked: `pylock.toml`, deps.dev `GetRequirements`, and optional
`cyclonedx-python-lib`.

## Verified catch-up through `cfb9d000`

Notion API unavailable - docs/notion_update.md synced. The commits after
`8b99eefb` are recorded below from `git log --oneline 8b99eefb..HEAD`:

- `db98d28` through `cfb9d00`: PEP 503 canonical matching, custom-index and
  non-PyPI isolation, clean-count guards, structured includes, parent
  constraint extraction/remediation, inferred-root provenance, Stage 2
  isolation/waiver matrix tests, and Stage 3 export/dashboard verification.
- `3d16c68`, `857346d`, `bd8ce19`, and `cfb9d00` are the major phase
  checkpoints for parent remediation, root provenance, Stage 2 closure, and
  Stage 3 export/build audit.

Current exact verification: backend compilation passed; **124 pytest tests**,
20 subtests, 0 setup errors, and one existing Starlette/httpx deprecation
warning. `npm run build` passed with zero errors. No `tsconfig.json` is present,
so there was no separate TypeScript compiler check. CycloneDX export remains an
honest 501/unavailable stub without `cyclonedx-python-lib`; CycloneDX ref-only
edges do not invent parent version constraints. Stages 4–6 are
`UNSPECIFIED_IN_REPO`.
