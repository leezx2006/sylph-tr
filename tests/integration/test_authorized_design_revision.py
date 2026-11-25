"""An explicit design revision needs fresh candidate proofs and its own review.

Fixed external proof responses test the host chain, not real model performance.
The separate real-verifier artifacts check the public secure/leaking models.
Their secrecy goal is outside the first canonical kernel profile, so neither
version can become strictly accepted merely by completing proof and review.
"""
from copy import deepcopy
import json
from pathlib import Path
import threading
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from integration.test_semantic_action_server_adapter import _runtime
from integration.test_semantic_action_pipeline import adapter
from current_requirements import current_import_fixture
from tools.evaluation.verify_semantic_chain import public_fixture, document_for
from sylph_tr.acceptance.strict_verdict import strict_review_binding
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.workflow.semantic_action_pipeline import make_semantic_action_fidelity_evidence, REQUIRED_SEMANTIC_FIDELITY_CHECKS


def test_unsafe_parent_revision_gets_new_proofs_and_cannot_inherit_old_review(tmp_path, monkeypatch):
    monkeypatch.setattr('sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint',
        lambda _: {'verified_identity': True, 'runtime': {'tamarin_version': '1.12.0', 'maude_version': '3.2.1'}})
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    private = Ed25519PrivateKey.generate()
    runtime._semantic_fidelity_trust = {'revision-reviewer': private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}
    snapshots = []
    try:
        for leak in (True, False):
            env, plan, source = public_fixture(leak)
            # Preserve the same three targets in both contracts. Only the fixed
            # external prover response changes when the revised model is proved.
            env['security_goals'][-1]['id'] = 'SylphTR_PublishedValueNotKnown'
            env['source_semantics']['secrecy_contexts'][0]['goal_id']='SylphTR_PublishedValueNotKnown'
            source = ('Model the specified existing protocol. ' if leak else
                'Design an explicitly authorized revision which no longer transmits the private nonce. ') + source
            env = current_import_fixture(env, source)
            env['provenance']['natural_language_sha256']=canonical_sha256(source.strip())
            mode = 'model_existing' if leak else 'synthesize_new'
            env['source_semantics']['task_mode']=mode
            document = document_for(env, plan, source)
            document['task_mode'] = mode
            projection = compile_semantic_action_plan(plan, env)
            task_id = 'original' if leak else 'revision'
            task = {'task_mode': mode, 'document_contract': document, 'natural_language': source,
                'requirement_environment': env, 'threat_model': {'network': 'hostile', 'compromise': 'none'},
                'property_ast': projection['compiled_protocol']['property_ast'], 'interpretation_status': 'needs_review', 'review_scope': ['source', 'goals']}
            if not leak:
                task['authorized_revision'] = {'parent_workflow_id': parent.workflow_id,
                    'parent_contract_sha256': canonical_sha256(parent_contract)}
                # Substitute only the external lemma execution response. The
                # current model, static checker, queue and review stay real.
                from unit.test_resumable_proofs import _result
                monkeypatch.setattr('sylph_tr.verification.resumable_proofs.run_proof',
                    lambda path, lemma, quantifier, config: _result(lemma, quantifier, 'verified', path, config))
            runtime._contract_store.registry['tasks'][task_id] = task
            request = {'host_task_id': task_id, 'natural_language': source,
                'text_rag_enabled': False, 'executable_operator_mode': False, 'operator_cegis_enabled': False}
            if leak:
                request['fixed_semantic_action_plan'] = plan
            with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
                job = runtime.start_semantic_action_workflow(request)
            with patch.object(runtime, '_call_generation_chat', return_value=deepcopy(plan)):
                runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
            assert job.state == 'awaiting_fidelity', (job.error, job.result.get('diagnostic'))
            contract = runtime._contract_store.load(job.workflow_id)
            assert job.result['proof_execution_counts']['new_proof_calls'] == 3
            assert job.result['proof_execution_counts']['cache_reuses'] == 0
            if not leak:
                assert contract['authorized_revision']['parent_workflow_id'] == parent.workflow_id
                assert job.result['model_sha256'] != parent.result['model_sha256']
                assert contract['requirement_environment']['security_goals'] == parent_contract['requirement_environment']['security_goals']
                candidate_before = canonical_sha256(job.result)
                import pytest
                with pytest.raises(ValueError):
                    runtime.submit_semantic_action_fidelity(job.workflow_id, {'review': parent_review, 'evidence': parent_evidence})
                assert canonical_sha256(job.result) == candidate_before
                assert job.public_dict()['accepted'] is False
            review = strict_review_binding(contract, job.result)
            binding = {key: job.result['typed_action_ir'][key] for key in ('requirement_sha256', 'semantic_action_plan_sha256', 'typed_action_ir_sha256')}
            binding.update(model_sha256=job.result['model_sha256'], **{key: job.result['document_contract_check'][key] for key in ('document_contract_sha256', 'source_sha256')})
            evidence = make_semantic_action_fidelity_evidence(binding,
                checks={key: True for key in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator='revision-reviewer',
                signing_private_key=private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                evaluation_report_sha256=canonical_sha256(review))
            runtime.submit_semantic_action_fidelity(job.workflow_id, {'review': review, 'evidence': evidence})
            public = job.public_dict()
            assert public['accepted'] is False and public['modeling_accepted'] is False
            # Modeling acceptance applies only to a host-frozen existing task;
            # the authorized synthesis task keeps that separate boundary too.
            assert public['unified_verdict']['modeling_status'] == ('unsupported' if leak else 'needs_revalidation'), public['unified_verdict']
            if not leak:
                assert public['unified_verdict']['modeling_reason'] == 'model_existing was not frozen by the host'
            assert public['semantic_fidelity_passed'] is True
            assert public['analysis_complete'] is True and public['attack_found'] is leak
            assert public['unified_verdict']['proof_status'] == ('falsified' if leak else 'verified')
            assert job.state == 'rejected'
            assert job.result['canonical_kernel_check']['status'] == 'unsupported'
            assert job.result['canonical_kernel_check']['diagnostics'][0]['code'] == 'profile.construct'
            assert 'canonical_kernel.unsupported_profile' in job.result['certification_blockers']
            # The explicit revision changes the protocol, not its three targets
            # or the supported kernel fragment. Completed external proof replies
            # and a valid independent review cannot discharge an open profile.
            import pytest
            with pytest.raises(ValueError, match='strictly accepted'):
                runtime.download_generation_model(job.workflow_id)
            snapshots.append(public)
            if leak:
                parent, parent_contract, parent_review, parent_evidence = job, contract, review, evidence
        assert runtime._contract_store.load(parent.workflow_id) == parent_contract
        (tmp_path / 'revision-interface.json').write_text(json.dumps({'boundary': 'fixed external prover; no LLM', 'versions': snapshots}, ensure_ascii=False, indent=2), encoding='utf-8')
    finally:
        runtime.close()
