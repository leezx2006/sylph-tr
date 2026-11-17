"""Only a resolved source session reference and identity may name a witness lemma."""
import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_compiler_lineage import trace_layer1_compilation
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface
from unit.test_source_session_alignment import check
from unit.test_source_session_execution import inputs


@pytest.mark.parametrize('pending_field', [None, 'session', 'identity_values'])
def test_compiler_lineage_requires_both_explicit_session_and_identity_match(pending_field):
    bundle, env, plan = inputs()
    alignment = check(bundle, env, plan)
    if pending_field is not None:
        row = next(f for f in alignment['facts'] if f['id'] == 'session_definition')
        row['fields'][pending_field]['status'] = 'pending'
        alignment['alignment_sha256'] = canonical_sha256({k: v for k, v in alignment.items() if k != 'alignment_sha256'})
    projection = compile_semantic_action_plan(plan, env)
    lineage = trace_layer1_compilation(bundle, alignment=alignment, requirement_environment=env,
        semantic_action_plan=plan, projection=projection, surface_check=crosscheck_codegen_surface(projection['compiled_protocol']))
    row = next(f for f in lineage['facts'] if f['id'] == 'session_definition')
    assert row['property_ids'] == (['ConcurrentCompletion'] if pending_field is None else [])
    assert not lineage['semantic_fidelity_passed']


@pytest.mark.parametrize('goal_index', [0, 99])
def test_session_lineage_rejects_a_relabelled_or_missing_compiled_goal(goal_index):
    bundle, env, plan = inputs()
    alignment = check(bundle, env, plan)
    row = next(f for f in alignment['facts'] if f['id'] == 'session_definition')
    row['fields']['session']['output_locations'][0]['pointer'] = f'/security_goals/{goal_index}/execution_witness/source_session_ref'
    alignment['alignment_sha256'] = canonical_sha256({k: v for k, v in alignment.items() if k != 'alignment_sha256'})
    projection = compile_semantic_action_plan(plan, env)
    with pytest.raises(ValueError, match='layer1 lineage:'):
        trace_layer1_compilation(bundle, alignment=alignment, requirement_environment=env,
            semantic_action_plan=plan, projection=projection, surface_check=crosscheck_codegen_surface(projection['compiled_protocol']))
