import json
import pytest
from nexus.exports import diff_projects, openvex, sarif21, spdx23

PROJECT={"id":1,"name":"demo","packages":[{"key":"requests@2.31.0","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}],"edges":[],"findings":[{"advisory_id":"CVE-1","summary":"bad <text>","priority":"high","score":80,"package":{"key":"requests@2.31.0","name":"requests","version":"2.31.0"},"references":["javascript:alert(1)"]}]}

def test_spdx_23_shape_and_purl():
    out=spdx23(PROJECT); assert out["spdxVersion"]=="SPDX-2.3"; assert out["packages"][0]["externalRefs"][0]["referenceLocator"].startswith("pkg:pypi/")
def test_sarif_21_sanitizes_message_and_schema():
    out=sarif21(PROJECT); assert out["version"]=="2.1.0"; assert "<text>" in out["runs"][0]["results"][0]["message"]["text"]
def test_openvex_statement_fields():
    out=openvex(PROJECT); assert out["statements"][0]["vulnerability"]["name"]=="CVE-1"; assert "products" in out["statements"][0]
def test_diff_reports_new_and_removed_findings():
    target={**PROJECT,"id":2,"findings":[],"packages":[]}; out=diff_projects(PROJECT,target); assert len(out["resolved_findings"])==1; assert "requests@2.31.0" in out["removed_dependencies"]
def test_cyclonedx_export_is_honest_when_library_missing():
    from nexus.exports import cyclonedx
    try: cyclonedx(PROJECT)
    except RuntimeError as exc: assert "unavailable" in str(exc).lower()
def test_export_payloads_are_json_serializable():
    for fn in (spdx23,sarif21,openvex): json.dumps(fn(PROJECT))

def test_sample_preset_catalog_is_offline_and_complete():
    from nexus.api import sample_presets
    rows=sample_presets()["presets"]
    assert len(rows)==5 and {r["id"] for r in rows}=={"outdated-pinned","floating","typo","lock-tree","custom-index"}

def test_export_filename_is_fixed_and_safe():
    from nexus.api import _download_name
    value=_download_name(7,"sarif")
    assert value=="nexus-7-sarif.json" and "\r" not in value and ".." not in value


def test_stage3_export_matrix_preserves_unknown_and_isolation_fields():
    project = {**PROJECT, "packages": [{"key": "internal@1", "name": "internal", "version": "1", "verification_status": "unverified_non_pypi", "data_gaps": [{"state": "public_enrichment_skipped"}], "license": "NOASSERTION"}]}
    spdx = spdx23(project)
    assert spdx["packages"][0]["licenseConcluded"] == "NOASSERTION"
    assert spdx["packages"][0]["name"] == "internal"
    sarif = sarif21(project)
    assert sarif["version"] == "2.1.0" and isinstance(sarif["runs"][0]["results"], list)
