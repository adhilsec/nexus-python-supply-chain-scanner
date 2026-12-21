from __future__ import annotations

import argparse
import sys

from nexus.storage import Store

ORDER = {"low": 1, "moderate": 2, "high": 3, "critical": 4}


def main() -> int:
    parser = argparse.ArgumentParser(description="Fail CI when NEXUS findings meet the selected priority")
    parser.add_argument("--db", default="nexus.sqlite3")
    parser.add_argument("--project", type=int, required=True)
    parser.add_argument("--fail-on", choices=["moderate", "high", "critical"], default="high")
    args = parser.parse_args()
    project = Store(args.db).project(args.project)
    if project is None:
        print("NEXUS CI gate: project not found", file=sys.stderr)
        return 2
    blockers = [f for f in project["findings"] if ORDER.get(f["priority"], 0) >= ORDER[args.fail_on]]
    print(f"NEXUS CI gate: {len(blockers)} finding(s) at or above {args.fail_on}")
    for finding in blockers:
        print(f"{finding['priority'].upper()} {finding['package']['name']}@{finding['package']['version']} {finding['advisory_id']}")
    return 1 if blockers else 0


if __name__ == "__main__":
    raise SystemExit(main())

