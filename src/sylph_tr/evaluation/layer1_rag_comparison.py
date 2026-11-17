"""Freeze comparable public A/B/C requests without executing or admitting them.

This is an offline experiment boundary, not a new workflow executor or review
authority. Audit labels are host-supplied annotations, never model messages.
Character limits are not tokenizer counts or provider-enforced token limits.
"""
from copy import deepcopy
import json
import math

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer2_input import (
    REQUIREMENT_INSTRUCTIONS_V11, REQUIREMENT_INSTRUCTIONS_V1,
    build_layer2_input, layer2_instructions, validate_layer2_input,
)
from sylph_tr.generation.search.retrieval_search import (
    prepare_retrieval_search_context, validate_retrieval_search_context,
)

VERSION = 'sylph-tr.layer1-rag-comparison/1.2'
PRIOR_VERSION = 'sylph-tr.layer1-rag-comparison/1.1'
LEGACY_VERSION = 'sylph-tr.layer1-rag-comparison/1.0'
ARMS = ('A', 'B', 'C')


def comparison_has_public_knowledge(comparison):
    """Fail closed when any prepared catalog or delivered public evidence is nonempty.

    The comparison is caller-controlled; no single count or scope field grants
    permission to run without the host-pinned reviewed release.
    """
    empty = canonical_sha256([])
    if not isinstance(comparison, dict):
        return True
    if (comparison.get('configured_document_count') != 0
            or comparison.get('configured_catalog_sha256') != empty
            or comparison.get('public_document_count') != 0):
        return True
    binding = comparison.get('catalog_binding')
    if (not isinstance(binding, dict)
            or binding.get('catalog_sha256') != empty
            or binding.get('operator_catalog_sha256') != empty):
        return True
    arms = comparison.get('arms')
    if not isinstance(arms, dict) or set(arms) != set(ARMS):
        return True
    for record in arms.values():
        if not isinstance(record, dict) or not isinstance(record.get('retrieval'), dict):
            return True
        context = record['retrieval']
        retrieval, prompt = context.get('retrieval'), context.get('prompt_context')
        if not isinstance(retrieval, dict) or not isinstance(prompt, dict):
            return True
        if (retrieval.get('catalog_sha256') != empty
                or retrieval.get('operator_catalog_sha256') != empty
                or retrieval.get('retrieved_units') != []
                or retrieval.get('retrieved_executable_operators') != []
                or prompt.get('retrieved_cross_family_semantics') != []
                or prompt.get('retrieved_executable_operators') != []):
            return True
    return False


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def _nonretrieval(packet):
    return {k: v for k, v in packet.items() if k not in {'retrieval_context', 'retrieval_context_sha256'}}


def _settings(model, budget, audit):
    if (not isinstance(model, dict) or set(model) != {'provider', 'model', 'revision', 'temperature'}
            or any(not isinstance(model[k], str) or not model[k].strip() for k in ('provider', 'model'))
            or model['revision'] is not None and (not isinstance(model['revision'], str) or not model['revision'].strip())
            or type(model['temperature']) not in (int, float) or not math.isfinite(model['temperature'])
            or not 0 <= model['temperature'] <= 2):
        raise ValueError('comparison.model: explicit common model settings required')
    if (not isinstance(budget, dict) or set(budget) != {'max_calls_per_arm', 'max_message_chars', 'max_output_tokens'}
            or any(type(v) is not int or v <= 0 for v in budget.values())):
        raise ValueError('comparison.budget: positive common limits required')
    if (not isinstance(audit, dict) or audit.get('layer1_input_kind') not in {
            'reviewed_correct', 'observed_layer1', 'analyst_development', 'synthetic_fixture'}
            or audit.get('annotation_status') not in {'reviewed', 'pending_review', 'test_fixture_only'}):
        raise ValueError('comparison.audit: input origin and review status required outside model input')
    if audit['layer1_input_kind'] == 'reviewed_correct' and audit['annotation_status'] != 'reviewed':
        raise ValueError('comparison.audit: reviewed_correct requires a reviewed annotation')
    if audit['layer1_input_kind'] == 'synthetic_fixture' and audit['annotation_status'] != 'test_fixture_only':
        raise ValueError('comparison.audit: synthetic fixtures must remain test_fixture_only')


def _messages(packet, prompt_revision='1.2'):
    instructions = {'1.0': REQUIREMENT_INSTRUCTIONS_V1,
                    '1.1': REQUIREMENT_INSTRUCTIONS_V11,
                    '1.2': layer2_instructions(packet)}[prompt_revision]
    return [{'role': 'system', 'content': instructions},
            {'role': 'user', 'content': _json(packet)}]


def _generation_scope(bundle):
    if bundle['binding']['task_mode'] == 'model_existing':
        return 'retrieval_only_fixed_model_generation_disallowed'
    return 'new_protocol_only_not_runtime_authorization'


def _request_hash(record, model, budget):
    return canonical_sha256({'messages': record['messages'], 'response_schema': record['input']['operation_contract'],
                             'model_config': model, 'budget': budget})


def prepare_abc_comparison(*, case_id, model_input, model_config, budget, audit,
                           trusted_catalog, benchmark_policy=None,
                           layer1_query_revision='1.6', prompt_revision='1.2',
                           query_analysis_revision='1.0', document_analysis_revision='1.0'):
    """Use one complete input and one explicit host catalog for all strategies.

No reference output is accepted as a packet field. Caller-owned labels may be
archived in audit, but this function neither checks their semantic truth nor
promotes them. An empty catalog is an explicit atomic-only development run.
"""
    if not isinstance(case_id, str) or not case_id.strip() or len(case_id) > 256:
        raise ValueError('comparison.case: bounded case ID required')
    if not isinstance(trusted_catalog, (list, tuple)):
        raise ValueError('comparison.catalog: an explicit public snapshot, including [] for atomic-only, is required')
    if prompt_revision not in {'1.0', '1.1', '1.2'}:
        raise ValueError('comparison.prompt: supported revision required')
    _settings(model_config, budget, audit)
    bundle = validate_layer2_input(model_input)
    if audit['layer1_input_kind'] == 'reviewed_correct':
        from sylph_tr.requirements.layer1_gaps import require_reviewed_task_scope
        require_reviewed_task_scope(bundle, audit)
    source = next(d['text'] for d in bundle['source_documents'] if d['id'] == 'original')
    candidate = model_input['candidate_context']
    advisory_environment = deepcopy(model_input.get('environment_public'))
    if advisory_environment is not None:
        # The packet deliberately lacks private goals. Build only the same
        # goal-free advisory view used by the production retrieval boundary;
        # a bounded full-goal profile cannot be evaluated on that view.
        advisory_environment['security_goals'] = []
        advisory_environment.pop('translation_profile', None)
    records = {}
    for arm in ARMS:
        context = prepare_retrieval_search_context(natural_language=source, candidate_id=case_id,
            phase='repair' if candidate else 'initial', rag_enabled=True,
            requirement_environment=advisory_environment,
            plan=candidate['candidate'] if candidate else None,
            failed_step_id=candidate['modification_scope'].get('step_id') if candidate else None,
            trusted_catalog=trusted_catalog, benchmark_policy=benchmark_policy,
            layer1_output=bundle, layer1_query_strategy=arm,
            layer1_query_revision=layer1_query_revision,
            query_analysis_revision=query_analysis_revision,
            document_analysis_revision=document_analysis_revision,
            relation_review=audit.get('relation_review') if audit['layer1_input_kind'] == 'reviewed_correct' else None)
        packet = build_layer2_input(bundle, operation_contract=model_input['operation_contract'],
            retrieval_context=context['prompt_context'], candidate_context=candidate,
            environment_public=model_input.get('environment_public'),
            task_context=model_input.get('task_context'))
        record = {'input': packet, 'retrieval': context, 'messages': _messages(packet, prompt_revision)}
        record['message_chars'] = len(_json(record['messages']))
        if record['message_chars'] > budget['max_message_chars']:
            raise ValueError('comparison.message budget: whole input exceeds the common limit; source modules were not truncated')
        record['request_sha256'] = _request_hash(record, model_config, budget)
        records[arm] = record
    first = records['A']['retrieval']
    body = {'schema_version': {'1.0': LEGACY_VERSION, '1.1': PRIOR_VERSION,
                              '1.2': VERSION}[prompt_revision],
        'case_id': case_id, 'arms': records,
        'model_config': deepcopy(model_config), 'budget': deepcopy(budget), 'audit': deepcopy(audit),
        'nonretrieval_input_sha256': canonical_sha256(_nonretrieval(records['A']['input'])),
        'configured_catalog_sha256': canonical_sha256(trusted_catalog),
        'configured_document_count': len(trusted_catalog),
        'public_document_count': sum(first['ranking']['collections'][c]['candidate_count'] for c in ('units', 'operators')),
        'catalog_binding': {k: first['retrieval'].get(k) for k in (
            'catalog_sha256', 'operator_catalog_sha256', 'atomic_operator_catalog_sha256', 'policy_sha256')},
        'query_budget': deepcopy(first['query_context']['layer1']['budget']),
        'knowledge_scope': 'host_configured_public_snapshot_and_atomic' if trusted_catalog else 'atomic_only',
        'generation_scope': _generation_scope(bundle), 'runtime_admission_granted': False,
        'semantic_fidelity_verified': False,
        'limitations': ['audit_annotations_are_not_authenticated_review_evidence',
            'message_character_limit_is_not_provider_token_accounting',
            'model_revision_is_caller_declared_not_execution_identity',
            'no_quality_or_security_conclusion_from_request_preparation']
            + ([] if trusted_catalog else ['public_knowledge_not_loaded'])}
    if prompt_revision != '1.0':
        body['prompt_revision'] = prompt_revision
    if layer1_query_revision in {'1.6', '1.7', '1.8'}:
        body['query_projection_version'] = first['query_context']['layer1']['schema_version']
    if query_analysis_revision != '1.0':
        body['query_analysis_revision'] = query_analysis_revision
    if document_analysis_revision != '1.0':
        body['document_analysis_revision'] = document_analysis_revision
    result = {**body, 'comparison_sha256': canonical_sha256(body)}
    validate_abc_comparison(result, benchmark_policy=benchmark_policy)
    return result


def validate_abc_comparison(comparison, *, benchmark_policy=None):
    """Verify pairing and exact delivered evidence; does not grant admission."""
    if (not isinstance(comparison, dict) or comparison.get('schema_version') not in {VERSION, PRIOR_VERSION, LEGACY_VERSION}
            or comparison.get('comparison_sha256') != canonical_sha256({k:v for k,v in comparison.items() if k!='comparison_sha256'})
            or not isinstance(comparison.get('arms'), dict) or set(comparison['arms']) != set(ARMS)):
        raise ValueError('comparison.integrity: complete bound A/B/C artifact required')
    prompt_revision = '1.0' if comparison['schema_version'] == LEGACY_VERSION else comparison.get('prompt_revision')
    if (prompt_revision not in {'1.0', '1.1', '1.2'}
            or (comparison['schema_version'] == LEGACY_VERSION and 'prompt_revision' in comparison)
            or (comparison['schema_version'] == PRIOR_VERSION and prompt_revision != '1.1')
            or (comparison['schema_version'] == VERSION and prompt_revision != '1.2')):
        raise ValueError('comparison.prompt: revision differs from comparison schema')
    count = comparison.get('configured_document_count')
    if (type(count) is not int or count < 0
            or comparison.get('knowledge_scope') != (
                'host_configured_public_snapshot_and_atomic' if count else 'atomic_only')):
        raise ValueError('comparison.knowledge_scope: catalog presence does not certify review')
    if ((count == 0 and comparison_has_public_knowledge(comparison))
            or count > 0 and comparison.get('configured_catalog_sha256') == canonical_sha256([])):
        raise ValueError('comparison.catalog: claimed scope differs from configured or delivered public knowledge')
    model, budget = comparison['model_config'], comparison['budget']
    _settings(model, budget, comparison['audit'])
    projection_version = comparison.get('query_projection_version')
    bound_projection_versions = {'sylph-tr.layer1-query-plan/1.6',
                                 'sylph-tr.layer1-query-plan/1.7',
                                 'sylph-tr.layer1-query-plan/1.8'}
    if projection_version is not None and projection_version not in bound_projection_versions:
        raise ValueError('comparison.pairing: unsupported query projection version')
    expected_projection_version = comparison['arms']['A']['retrieval']['query_context']['layer1']['schema_version']
    if (projection_version is None and expected_projection_version in bound_projection_versions
            or projection_version is not None and expected_projection_version != projection_version):
        raise ValueError('comparison.pairing: unbound query projection version')
    analysis_revision = comparison.get('query_analysis_revision', '1.0')
    if (analysis_revision not in {'1.0', '1.1'}
            or comparison['arms']['A']['retrieval']['binding'].get('query_analysis_revision', '1.0') != analysis_revision):
        raise ValueError('comparison.pairing: query analysis revision differs')
    document_revision = comparison.get('document_analysis_revision', '1.0')
    if (document_revision not in {'1.0', '1.1', '1.2'}
            or comparison['arms']['A']['retrieval']['binding'].get(
                'document_analysis_revision', '1.0') != document_revision):
        raise ValueError('comparison.pairing: document analysis revision differs')
    for arm, record in comparison['arms'].items():
        if set(record) != {'input', 'retrieval', 'messages', 'message_chars', 'request_sha256'}:
            raise ValueError('comparison.arm: unsupported per-arm overrides')
        packet, context = record['input'], record['retrieval']
        bundle = validate_layer2_input(packet)
        if comparison['audit']['layer1_input_kind'] == 'reviewed_correct':
            from sylph_tr.requirements.layer1_gaps import require_reviewed_task_scope
            require_reviewed_task_scope(bundle, comparison['audit'])
            expected_review = comparison['audit'].get('relation_review')
            if context['binding'].get('relation_review_sha256') != (
                    expected_review['review_sha256'] if expected_review is not None else None):
                raise ValueError('comparison.pairing: relation review differs from delivered gap view')
        validate_retrieval_search_context(context, benchmark_policy=benchmark_policy)
        actual_projection_version = context['query_context']['layer1']['schema_version']
        projection_mismatch = actual_projection_version != expected_projection_version
        evidence_limits = {'units': 'max_units', 'operators': 'max_operators',
                           'atomic_operators': 'max_atomic_operators'}
        collections = context['ranking']['collections']
        evidence_budget_mismatch = any(
            collections[name].get('selection_limit') != comparison['query_budget'].get(budget_key)
            or len(collections[name].get('selected_ids', [])) > comparison['query_budget'].get(budget_key, 0)
            for name, budget_key in evidence_limits.items())
        if (context['binding']['candidate_id'] != comparison['case_id']
                or context['binding']['layer1_query_strategy'] != arm
                or context['binding'].get('query_analysis_revision', '1.0') != analysis_revision
                or context['binding'].get('document_analysis_revision', '1.0') != document_revision
                or projection_mismatch
                or evidence_budget_mismatch
                or context['binding']['layer1_output_sha256'] != bundle['content_sha256']
                or canonical_sha256(_nonretrieval(packet)) != comparison['nonretrieval_input_sha256']
                or context['query_context']['layer1']['budget'] != comparison['query_budget']
                or any(context['retrieval'].get(k) != v for k,v in comparison['catalog_binding'].items())
                or packet['retrieval_context'] != context['prompt_context']):
            raise ValueError('comparison.pairing: source, catalog, strategy, contract or delivered evidence differs')
        if (record['messages'] != _messages(packet, prompt_revision)
                or record['message_chars'] != len(_json(record['messages']))
                or record['message_chars'] > budget['max_message_chars']
                or record['request_sha256'] != _request_hash(record, model, budget)):
            raise ValueError('comparison.request: messages or common model budget differs')
        if (comparison['generation_scope'] != _generation_scope(bundle)
                or comparison['runtime_admission_granted'] is not False
                or comparison['semantic_fidelity_verified'] is not False):
            raise ValueError('comparison.authority: offline preparation cannot grant runtime or fidelity approval')
    return deepcopy(comparison)
