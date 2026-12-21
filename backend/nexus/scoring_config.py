"""Stage 2 policy override thresholds."""

MALICIOUS_ADVISORY_SCORE = 100
KEV_MINIMUM_SCORE = 90
COOLDOWN_DAYS = 7
MAX_EXPOSURE_ROOTS = 16
BUCKET_CAPS = {"vulnerability": 45, "hygiene": 15, "maintenance": 15, "provenance": 25}
HYGIENE_POINTS = {"unpinned": 5, "open_range": 4, "missing_hash": 3, "yanked": 8, "cooldown": 4}
MAINTENANCE_POINTS = {"archived": 10, "low_scorecard": 5, "stale": 5, "missing_repo": 5}
LICENSE_SETS = {
    "permissive": frozenset("MIT BSD-2-Clause BSD-3-Clause Apache-2.0 ISC PSF-2.0 0BSD Unlicense".split()),
    "weak_copyleft": frozenset(("MPL-2.0", "EPL-2.0")),
}
LICENSE_PREFIXES = {"weak_copyleft": ("LGPL-",), "strong_copyleft": ("GPL-", "AGPL-"), "restrictive": ("SSPL-", "BUSL-", "LicenseRef-Proprietary", "LicenseRef-NonCommercial")}
CONFIDENCE_DEDUCTIONS = {"osv": .6, "inventory": .4, "graph": .1, "epss": .1, "kev": .15, "deps_dev_project": .1}
DEFAULT_GAP_DEDUCTION = .1
EPSS_MULTIPLIERS = ((.75, 1.0), (.25, .9), (.05, .8), (0, .7))
EPSS_PERCENTILE_MULTIPLIERS = ((.95, 1.0), (.75, .95), (.5, .85), (0, .75))
LOW_SCORECARD = 4
SEVERITY_THRESHOLDS = ((90, "Critical"), (70, "High"), (40, "Medium"), (0, "Low"))
