from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .inventory import InventoryError
from .reports import html_report, json_report
from .service import analyze
from .storage import Store
from .waivers import load_waivers
from .waivers import load_openvex, reevaluate_scan
from .exports import cyclonedx, diff_projects, openvex, sarif21, spdx23

DB_PATH = os.environ.get("NEXUS_DB", "nexus.sqlite3")
store = Store(DB_PATH)
app = FastAPI(title="NEXUS", description="Local defensive Python supply chain risk analysis", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_methods=["GET", "POST"], allow_headers=["*"])
MAX_UPLOAD = 2 * 1024 * 1024


@app.get("/api/health")
def health():
    return {"status": "ok", "storage": "sqlite", "scope": "python-only"}


@app.get("/api/projects")
def projects():
    return store.projects()


@app.post("/api/scans")
async def scan(name: str = Form(...), file: UploadFile = File(...), offline: bool = Form(False), waiver_file: UploadFile | None = File(None)):
    if not name.strip() or len(name) > 120:
        raise HTTPException(400, "Project name must be 1–120 characters")
    content = await file.read(MAX_UPLOAD + 1)
    if len(content) > MAX_UPLOAD:
        raise HTTPException(413, "Uploads are limited to 2 MiB")
    waiver_bytes = await waiver_file.read(MAX_UPLOAD + 1) if waiver_file is not None else None
    if waiver_bytes is not None and len(waiver_bytes) > MAX_UPLOAD:
        raise HTTPException(413, "Waiver uploads are limited to 2 MiB")
    try:
        text = content.decode("utf-8-sig")
        waivers = (load_openvex(waiver_bytes) if b'"statements"' in (waiver_bytes or b'') else load_waivers(waiver_bytes)) if waiver_bytes is not None else ()
        project_id, warnings = analyze(name.strip(), Path(file.filename or "inventory.txt").name, text, store, offline, waivers=waivers)
    except (InventoryError, UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"project_id": project_id, "warnings": warnings, "project": store.project(project_id)}


@app.get("/api/projects/{project_id}")
def project(project_id: int):
    data = store.project(project_id)
    if not data:
        raise HTTPException(404, "Project not found")
    return data


@app.get("/api/projects/{project_id}/report.json")
def report_json(project_id: int):
    data = store.project(project_id)
    if not data:
        raise HTTPException(404, "Project not found")
    return JSONResponse(content=__import__("json").loads(json_report(data)), headers={"Content-Disposition": f'attachment; filename="nexus-{project_id}.json"'})


@app.get("/api/projects/{project_id}/report.html", response_class=HTMLResponse)
def report_html(project_id: int):
    data = store.project(project_id)
    if not data:
        raise HTTPException(404, "Project not found")
    return HTMLResponse(html_report(data), headers={"Content-Disposition": f'attachment; filename="nexus-{project_id}.html"'})


@app.get("/api/projects/{project_id}/graph")
def graph(project_id: int):
    data = store.project(project_id)
    if not data:
        raise HTTPException(404, "Project not found")
    return {"nodes": data["packages"], "edges": data["edges"]}

def _download_name(project_id: int, fmt: str) -> str:
    return f"nexus-{int(project_id)}-{fmt}.json"

@app.get("/api/scans/{project_id}/export/{fmt}")
def export_scan(project_id: int, fmt: str):
    data = store.project(project_id)
    if not data: raise HTTPException(404, "Scan not found")
    if fmt not in {"json", "spdx", "sarif", "openvex", "cyclonedx"}:
        raise HTTPException(404, "Unsupported export format")
    try:
        payload = {"json": data, "spdx": spdx23(data), "sarif": sarif21(data), "openvex": openvex(data), "cyclonedx": cyclonedx(data)}[fmt]
    except RuntimeError as exc:
        raise HTTPException(501, str(exc))
    return JSONResponse(payload, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{_download_name(project_id, fmt)}"', "X-Content-Type-Options":"nosniff"})

@app.get("/api/sample-presets")
def sample_presets():
    return {"presets": [
        {"id":"outdated-pinned","label":"Outdated pinned library","filename":"requirements.txt","content":"requests==2.31.0\n"},
        {"id":"floating","label":"Floating unpinned manifest","filename":"requirements.txt","content":"requests\n"},
        {"id":"typo","label":"Simulated typo name","filename":"requirements.txt","content":"requestss==1.0\n"},
        {"id":"lock-tree","label":"Multi-level lockfile tree","filename":"pyproject.toml","content":"[project]\ndependencies=['requests==2.31.0']\n"},
        {"id":"custom-index","label":"Custom-index mix","filename":"requirements.txt","content":"--extra-index-url https://packages.example.invalid/simple\ninternal-demo==1.0\n"},
    ]}

@app.get("/api/scans/diff")
def scan_diff(base: int, target: int):
    left, right = store.project(base), store.project(target)
    if not left or not right: raise HTTPException(404, "Scan not found")
    return diff_projects(reevaluate_scan(left), reevaluate_scan(right))

