from __future__ import annotations

import json
import logging
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any
from .presentation import sanitize_finding
from .waivers import reevaluate_scan

logger = logging.getLogger(__name__)


class Store:
    def __init__(self, path: str | Path = "nexus.sqlite3") -> None:
        self.path = str(path)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def _db(self):
        with closing(self.connect()) as db:
            with db:
                yield db

    def initialize(self) -> None:
        with self._db() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA foreign_keys=ON;
                CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
                CREATE TABLE IF NOT EXISTS packages(project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, package_key TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, purl TEXT, PRIMARY KEY(project_id, package_key));
                CREATE TABLE IF NOT EXISTS edges(project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, source TEXT NOT NULL, target TEXT NOT NULL, PRIMARY KEY(project_id, source, target));
                CREATE TABLE IF NOT EXISTS findings(project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, advisory_id TEXT NOT NULL, package_key TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(project_id, advisory_id, package_key));
                CREATE TABLE IF NOT EXISTS osv_records(advisory_id TEXT NOT NULL, modified TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(advisory_id, modified));
                CREATE TABLE IF NOT EXISTS scan_evidence(project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS package_metadata(project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, package_key TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(project_id, package_key));
                CREATE TABLE IF NOT EXISTS upstream_metadata(url TEXT PRIMARY KEY, fetched_at REAL NOT NULL, payload TEXT NOT NULL);
            """)

    def cached_metadata(self, url, ttl):
        with self._db() as db:
            row = db.execute("SELECT fetched_at,payload FROM upstream_metadata WHERE url=?", (url,)).fetchone()
        if row is not None and time.time() - row[0] <= ttl:
            try:
                value = json.loads(row[1])
                if isinstance(value, dict):
                    return value
            except ValueError:
                logger.warning("Ignoring invalid upstream metadata cache entry")
        return None

    def cache_metadata(self, url, payload):
        with self._db() as db:
            db.execute("INSERT OR REPLACE INTO upstream_metadata VALUES (?, ?, ?)", (url, time.time(), json.dumps(payload)))

    def cached_advisory(self, advisory_id: str, modified: str) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT payload FROM osv_records WHERE advisory_id=? AND modified=?", (advisory_id, modified)).fetchone()
            if row:
                try:
                    payload = json.loads(row[0])
                    if isinstance(payload, dict) and payload.get("id") == advisory_id and payload.get("modified") == modified:
                        return payload
                except (ValueError, TypeError):
                    pass
                logger.warning("Ignoring invalid cached OSV advisory record")
            return None

    def cache_advisory(self, advisory_id: str, modified: str, record: dict[str, Any]) -> None:
        with self._db() as db:
            db.execute("INSERT OR REPLACE INTO osv_records VALUES (?, ?, ?)", (advisory_id, modified, json.dumps(record)))

    def save_scan(self, name: str, packages: list[dict[str, Any]], edges: list[tuple[str, str]], findings: list[dict[str, Any]], *, evidence=None) -> int:
        with self._db() as db:
            db.execute("INSERT INTO projects(name) VALUES (?)", (name,))
            project_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
            if evidence is not None:
                db.execute("INSERT INTO scan_evidence VALUES (?, ?)", (project_id, json.dumps(evidence)))
            db.executemany("INSERT INTO packages VALUES (?, ?, ?, ?, ?)", [(project_id, p["key"], p["name"], p["version"], p.get("purl")) for p in packages])
            db.executemany("INSERT INTO package_metadata VALUES (?, ?, ?)", [
                (project_id, p["key"], json.dumps({key: value for key, value in p.items() if key not in {"key", "name", "version", "purl"}}))
                for p in packages
            ])
            db.execute("CREATE TABLE IF NOT EXISTS package_verification (project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE, package_key TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY(project_id, package_key))")
            db.executemany("INSERT INTO package_verification VALUES (?, ?, ?)", [(project_id, p["key"], p["verification_status"]) for p in packages if "verification_status" in p])
            db.executemany("INSERT INTO edges VALUES (?, ?, ?)", [(project_id, a, b) for a, b in edges if a != b])
            db.executemany("INSERT INTO findings VALUES (?, ?, ?, ?)", [(project_id, f["advisory_id"], f["package"]["key"], json.dumps(f)) for f in findings])
            return project_id

    def project(self, project_id: int) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
            if not row:
                return None
            project = dict(row)
            evidence = db.execute("SELECT payload FROM scan_evidence WHERE project_id=?", (project_id,)).fetchone()
            if evidence:
                project.update(json.loads(evidence[0]))
            project["packages"] = [dict(r) for r in db.execute("SELECT package_key AS key,name,version,purl FROM packages WHERE project_id=? ORDER BY name", (project_id,))]
            metadata = dict(db.execute("SELECT package_key,payload FROM package_metadata WHERE project_id=?", (project_id,)))
            for package in project["packages"]:
                if package["key"] in metadata:
                    package.update(json.loads(metadata[package["key"]]))
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='package_verification'").fetchone():
                statuses = dict(db.execute("SELECT package_key,status FROM package_verification WHERE project_id=?", (project_id,)))
                for package in project["packages"]:
                    if package["key"] in statuses:
                        package["verification_status"] = statuses[package["key"]]
            project["edges"] = [dict(r) for r in db.execute("SELECT source,target FROM edges WHERE project_id=?", (project_id,))]
            project["findings"] = [sanitize_finding(json.loads(r["payload"])) for r in db.execute("SELECT payload FROM findings WHERE project_id=? ORDER BY json_extract(payload,'$.score') DESC", (project_id,))]
            return reevaluate_scan(project)

    def projects(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            return [dict(r) for r in db.execute("SELECT p.id,p.name,p.created_at,(SELECT count(*) FROM packages x WHERE x.project_id=p.id) AS package_count,(SELECT count(*) FROM findings f WHERE f.project_id=p.id) AS finding_count FROM projects p ORDER BY p.id DESC")]

