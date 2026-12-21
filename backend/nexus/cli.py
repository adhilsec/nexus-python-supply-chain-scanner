from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .inventory import InventoryError
from .service import analyze
from .storage import Store


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze a Python dependency manifest or CycloneDX SBOM")
    parser.add_argument("file")
    parser.add_argument("--name", default="local-project")
    parser.add_argument("--offline", action="store_true", help="store the inventory without contacting public advisory feeds")
    parser.add_argument("--db", default="nexus.sqlite3")
    args = parser.parse_args()
    path = Path(args.file)
    try:
        project_id, warnings = analyze(args.name, path.name, path.read_text(encoding="utf-8-sig"), Store(args.db), args.offline)
    except (OSError, InventoryError, ValueError) as exc:
        print(f"NEXUS: {exc}", file=sys.stderr)
        return 2
    print(f"Stored project {project_id} in {args.db}")
    for warning in warnings:
        print(f"Warning: {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

