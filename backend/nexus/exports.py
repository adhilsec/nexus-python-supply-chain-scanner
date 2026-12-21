from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from .presentation import safe_reference, safe_text
from .waivers import reevaluate_scan

SCHEMA_CDX = "CycloneDX 1.7 (unavailable unless cyclonedx-python-lib is installed)"

def _findings(project: dict[str, Any]):
    return project.get("findings", []) or []

def spdx23(project: dict[str, Any]) -> dict[str, Any]:
    project = reevaluate_scan(project)
    packages = []
    for p in project.get("packages", []):
        packages.append({"SPDXID": "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", p["key"]), "name": safe_text(p.get("name", ""), 200), "versionInfo": safe_text(p.get("version", ""), 100), "downloadLocation": "NOASSERTION", "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "externalRefs": ([{"referenceCategory":"PACKAGE-MANAGER", "referenceType":"purl", "referenceLocator":p["purl"]}] if p.get("purl") else [])})
    return {"spdxVersion":"SPDX-2.3", "dataLicense":"CC0-1.0", "SPDXID":"SPDXRef-DOCUMENT", "name":safe_text(project.get("name", "NEXUS"), 200), "documentNamespace":f"https://nexus.local/spdx/{project.get('id','unknown')}", "creationInfo":{"created":datetime.now(timezone.utc).isoformat(),"creators":["Tool: NEXUS"]}, "packages":packages, "relationships":[], "annotations":[]}

def sarif21(project: dict[str, Any]) -> dict[str, Any]:
    project = reevaluate_scan(project)
    results=[]; rules={}
    for f in _findings(project):
        aid=safe_text(f.get("advisory_id", "unknown"), 200); level={"critical":"error","high":"error","moderate":"warning","low":"note"}.get(f.get("priority"),"none")
        rules.setdefault(aid,{"id":aid,"name":aid,"shortDescription":{"text":safe_text(f.get("summary", ""),600)}})
        result={"ruleId":aid,"level":level,"message":{"text":safe_text(f.get("summary", ""),600)},"properties":{"package":safe_text(f.get("package",{}).get("name", ""),200),"score":f.get("score")}}
        refs=[u for u in f.get("references",[]) if safe_reference(u)]
        if refs: result["relatedLocations"]=[{"id":i,"message":{"text":"Advisory reference"},"properties":{"uri":u}} for i,u in enumerate(refs)]
        results.append(result)
    return {"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"NEXUS","rules":list(rules.values())}},"results":results}]}

def openvex(project: dict[str, Any]) -> dict[str, Any]:
    project = reevaluate_scan(project)
    statements=[]
    for f in _findings(project):
        statements.append({"vulnerability":{"name":safe_text(f.get("advisory_id","unknown"),200)},"products":[f.get("package",{}).get("purl") or f.get("package",{}).get("key")],"status":"under_investigation","justification":"component_not_present" if False else "vulnerable_code_not_in_execute_path","impact_statement":safe_text(f.get("summary",""),600)})
    return {"@context":"https://openvex.dev/ns/v0.2.0","@id":f"https://nexus.local/openvex/{project.get('id','unknown')}","author":"NEXUS","timestamp":datetime.now(timezone.utc).isoformat(),"statements":statements}

def cyclonedx(project: dict[str, Any]) -> dict[str, Any]:
    try:
        import cyclonedx  # type: ignore
    except ImportError as exc:
        raise RuntimeError("CycloneDX export unavailable: install cyclonedx-python-lib; no compliance claim made") from exc
    return {"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":f"urn:uuid:nexus-{project.get('id','unknown')}","version":1,"components":project.get("packages",[]),"dependencies":project.get("edges",[])}

def diff_projects(base: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    bf={(f.get("package",{}).get("key"),f.get("advisory_id")):f for f in _findings(base)}; tf={(f.get("package",{}).get("key"),f.get("advisory_id")):f for f in _findings(target)}
    bp={p.get("key") for p in base.get("packages",[])}; tp={p.get("key") for p in target.get("packages",[])}
    return {"base":base.get("id"),"target":target.get("id"),"new_findings":[tf[k] for k in tf.keys()-bf.keys()],"resolved_findings":[bf[k] for k in bf.keys()-tf.keys()],"score_delta":(target.get("score") or 0)-(base.get("score") or 0),"new_dependencies":sorted(tp-bp),"removed_dependencies":sorted(bp-tp)}
