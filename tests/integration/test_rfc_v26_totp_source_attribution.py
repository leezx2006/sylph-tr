"""RFC 6238 generic algorithm statements must not claim a prover actor."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
V5 = ROOT / "tests/fixtures/rfc_v25_totp_key_identity_candidate_v1"
V6 = ROOT / "tests/fixtures/rfc_v26_totp_source_attribution_candidate_v1"
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v26_totp_source_attribution_candidate.py"
FIELDS = {
    ("fact_operation_totp", "actor"),
    ("fact_operation_compute_T", "actor"),
    ("fact_function_support_large_T", "subject"),
    ("fact_function_use_hotp", "subject"),
    ("fact_function_default_time_step", "subject"),
    ("fact_function_default_time_step", "peer"),
    ("fact_threat_delay_window", "capabilities"),
}


def run(tmp_path, *, base=V5):
    output = tmp_path / "v6"
    result = subprocess.run([sys.executable, str(SCRIPT), "--base-candidate-dir", str(base),
                             "--output-dir", str(output)], cwd=ROOT, text=True, capture_output=True)
    return result, output


def test_unattributed_actors_and_threat_capability_become_unknown_without_losing_source(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("request.json", "proposal.json", "draft.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (V6 / name).read_text(encoding="utf8"))
    proposal = json.loads((output / "proposal.json").read_text(encoding="utf8"))
    from sylph_tr.requirements.layer1_schema import iter_facts
    facts = {fact["id"]: fact for _, _, fact in iter_facts(proposal["structure"])}
    for identity, field in FIELDS:
        assert facts[identity]["fields"][field]["status"] == "not_stated"
        assert facts[identity]["fields"][field]["value"] is None
        assert facts[identity]["fields"][field]["question"]
        assert facts[identity]["source"]["kind"] == "original_explicit"
    assert facts["fact_operation_totp"]["fields"]["composition"]["value"] == "TOTP = HOTP(K, T)"
    assert proposal["structure"]["logic_groups"][0]["operator"] == "at_least_one"
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    assert report["runtime_admission_granted"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0


def test_source_attribution_revision_refuses_changed_v5(tmp_path):
    changed = tmp_path / "changed-base"
    shutil.copytree(V5, changed)
    path = changed / "proposal.json"
    proposal = json.loads(path.read_text(encoding="utf8"))
    proposal["structure"]["objects"][0]["aliases"].append("forged")
    path.write_text(json.dumps(proposal), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()
