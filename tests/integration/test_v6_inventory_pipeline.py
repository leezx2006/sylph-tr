"""Current pipeline inventory with a declared fake proof tool, never proof authority."""
from copy import deepcopy
import json
from pathlib import Path

from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity
from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.verification.evidence_inventory import validate_current_candidate_evidence, evidence_checker_identity
from sylph_tr.domain.candidate_evidence import build_candidate_evidence_manifest
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan


def test_actual_pipeline_binds_v6_inventory_and_never_promotes_its_flags(tmp_path):
    result=run_semantic_action_pipeline(run_id='v6-inventory',requirement_environment=base_environment(),
        semantic_action_plan=base_plan(),source_text='public fixture',
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)),artifact_dir=tmp_path/'artifacts'))
    assert result['accepted'] is False
    assert result['source_stateful_v6_inventory']['proof_authority']=='none'
    assert result['source_stateful_v6_inventory']['lean_invocations']==0
    assert result['source_stateful_v6_inventory']['components']['actual_model_sha256']==result['model_sha256']
    model=Path(result['model_path']).read_bytes()
    assert validate_current_candidate_evidence(result,source_text='public fixture',actual_model=model)
    forged=deepcopy(result);forged['source_stateful_v6_inventory']['discharged_blockers']=['all']
    forged['candidate_evidence_manifest']=build_candidate_evidence_manifest(forged,source_text='public fixture',checker_identity=evidence_checker_identity())
    assert not validate_current_candidate_evidence(forged,source_text='public fixture',actual_model=model)


def test_public_signed_challenge_pipeline_binds_actual_verification_site_without_proof_authority(tmp_path):
    # The legacy base fixture above does not satisfy the complete V6 profile.
    # Use the actual public v3 request so this assertion reaches a represented
    # verification site through elaboration, compilation and the pipeline.
    request = json.loads((Path(__file__).resolve().parents[2] /
        'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    environment = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
        source_text=request['source_text'])['requirement_environment']
    result = run_semantic_action_pipeline(run_id='public-v6-verification-origin',
        requirement_environment=environment, semantic_action_plan=request['semantic_action_plan'],
        source_text=request['source_text'],
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path/'artifacts'))
    inventory = result['source_stateful_v6_inventory']
    assert inventory['status'] == 'binding_checked', inventory
    assert all(inventory['coverage'][name] for name in
        ('all_source_steps', 'all_actual_rules', 'all_actual_formulas'))
    sites = inventory['verification_origin_sites']
    assert len(sites) == 1 and sites[0]['status'] == 'closed_check_required'
    assert inventory['proof_authority'] == 'none' and inventory['discharged_blockers'] == []
    assert inventory['lean_invocations'] == 0 and result['accepted'] is False
    assert 'typed_signature_key_identity.concrete_refinement_unproved' in result['certification_blockers']
    model = Path(result['model_path']).read_bytes()
    assert validate_current_candidate_evidence(result, source_text=request['source_text'], actual_model=model)
    forged = deepcopy(result)
    forged['source_stateful_v6_inventory']['verification_origin_sites'][0]['status'] = 'kernel_checked'
    record = forged['source_stateful_v6_inventory']
    record['record_sha256'] = canonical_sha256({k: v for k, v in record.items() if k != 'record_sha256'})
    forged['candidate_evidence_manifest'] = build_candidate_evidence_manifest(forged,
        source_text=request['source_text'], checker_identity=evidence_checker_identity())
    assert not validate_current_candidate_evidence(forged, source_text=request['source_text'], actual_model=model)
