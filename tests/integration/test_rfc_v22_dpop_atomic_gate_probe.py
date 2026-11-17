"""A whole-checklist fact must not count as thirteen independent checks."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/build_rfc_v22_dpop_atomic_gate_probe.py"
FROZEN = ROOT / "tests/fixtures/rfc_v22_dpop_atomic_gate_probe_v1.json"
CATALOG = ROOT / "artifacts/layer1-handoff-20260924/rfc-v22-dpop-source-catalog-v1.json"
CANDIDATE = ROOT / "tests/fixtures/rfc_v22_dpop_network_key_candidate_v1"


def run(tmp_path, *, catalog=CATALOG, candidate=CANDIDATE):
    output = tmp_path / "probe.json"
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--catalog", str(catalog),
         "--candidate-dir", str(candidate), "--output", str(output)],
        cwd=ROOT, text=True, capture_output=True,
    )
    return result, output


def test_atomic_gate_probe_reports_all_thirteen_as_missing_independent_checks(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    report = json.loads(output.read_text(encoding="utf8"))
    assert report == json.loads(FROZEN.read_text(encoding="utf8"))
    assert len(report["gates"]) == 13
    assert len({gate["id"] for gate in report["gates"]}) == 13
    assert all(gate["atomic_check_fact_ids"] == [] for gate in report["gates"])
    assert report["gates"][5]["related_atomic_operation_fact_ids"] == ["fact_operation_verify_dpop"]
    assert report["gates"][5]["status"] == "atomic_operation_present_grant_guard_unverified"
    assert all(gate["status"] == "source_present_atomic_representation_missing"
               for gate in report["gates"] if gate["id"] != "jws_signature")
    assert report["summary"]["atomic_check_facts"] == 0
    assert report["summary"]["atomic_operation_facts"] == 1
    assert report["summary"]["gates_with_verified_grant_guard"] == 0
    assert report["summary"]["gates_missing_check_or_guard_evidence"] == 13
    assert report["runtime_admission_granted"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0
    assert report["gates"][9]["applicability"] == "only_if_server_provided_nonce"
    assert report["gates"][11]["applicability"] == "protected_resource_with_access_token"
    assert report["gates"][12]["applicability"] == "protected_resource_with_access_token"


def test_atomic_gate_probe_rejects_changed_catalog(tmp_path):
    changed = tmp_path / "changed-catalog.json"
    catalog = json.loads(CATALOG.read_text(encoding="utf8"))
    catalog["segments"][36]["text"] += " forged"
    changed.write_text(json.dumps(catalog), encoding="utf8")
    result, output = run(tmp_path, catalog=changed)
    assert result.returncode != 0
    assert not output.exists()


def test_atomic_gate_probe_rejects_changed_candidate(tmp_path):
    changed = tmp_path / "changed-candidate"
    shutil.copytree(CANDIDATE, changed)
    proposal = json.loads((changed / "proposal.json").read_text(encoding="utf8"))
    proposal["structure"]["modules"]["interaction"]["facts"][1]["fields"]["predicate"]["value"] = "all good"
    (changed / "proposal.json").write_text(json.dumps(proposal), encoding="utf8")
    result, output = run(tmp_path, candidate=changed)
    assert result.returncode != 0
    assert not output.exists()
