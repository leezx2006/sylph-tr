"""Prepare auditable A/B/C requests; never dispatch model/prover calls."""
from pathlib import Path
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.evaluation.layer1_rag_comparison import prepare_abc_comparison
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.knowledge_release import load_reviewed_public_release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec', type=Path, required=True, help='local host-owned experiment specification')
    parser.add_argument('--output', type=Path, required=True, help='new output directory; existing runs are never overwritten')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output directory already exists; choose a new run directory')
    spec = json.loads(args.spec.read_text(encoding='utf8'))
    common = {'case_id', 'model_input', 'model_config', 'budget', 'audit', 'task_id'}
    legacy_fields = common | {'trusted_catalog', 'host_manifest'}
    release_fields = common | {'public_release'}
    supplied_fields = set(spec) if isinstance(spec, dict) else set()
    optional_fields = {'layer1_query_revision', 'prompt_revision', 'query_analysis_revision',
                       'document_analysis_revision'}
    if supplied_fields - optional_fields not in (legacy_fields, release_fields):
        parser.error('spec requires the legacy catalog/manifest pair or one pinned public_release')
    release_binding = None
    if supplied_fields - optional_fields == release_fields:
        release_spec = spec.pop('public_release')
        if (not isinstance(release_spec, dict)
                or set(release_spec) not in ({'path', 'expected_release_sha256'},
                                             {'path', 'expected_release_sha256', 'revoked_release_sha256'})):
            parser.error('public_release needs path and expected_release_sha256 from the host registry')
        release = load_reviewed_public_release(
            release_spec['path'],
            expected_release_sha256=release_spec['expected_release_sha256'],
            revoked_release_sha256=release_spec.get('revoked_release_sha256', []))
        manifest = release.manifest
        spec['trusted_catalog'] = release.documents
        release_binding = {
            'schema_version': 'sylph-tr.abc-release-binding/1.0',
            'release_sha256': release.release_sha256,
            'manifest_sha256': canonical_sha256(manifest),
            'catalog_sha256': canonical_sha256(release.documents),
            'document_count': len(release.documents),
            'review_count': release.review_count,
            'task_id': spec['task_id'],
        }
    else:
        manifest = spec.pop('host_manifest')
    task = spec.pop('task_id')
    if (manifest is None) != (task is None):
        parser.error('host_manifest and task_id must be supplied together, or both null for atomic-only')
    policy = resolve_benchmark_rag_policy(task, host_manifest=manifest) if manifest is not None else None
    comparison = prepare_abc_comparison(**spec, benchmark_policy=policy)
    if release_binding is not None:
        if comparison['configured_catalog_sha256'] != release_binding['catalog_sha256']:
            raise ValueError('public release differs from comparison catalog')
        release_binding['comparison_sha256'] = comparison['comparison_sha256']
    args.output.mkdir(parents=True, exist_ok=False)

    def save(name, value):
        (args.output / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf8')

    save('comparison.json', comparison)
    if release_binding is not None:
        save('release-binding.json', release_binding)
    if comparison['generation_scope'] == 'new_protocol_only_not_runtime_authorization':
        for arm, record in comparison['arms'].items():
            # These are transport arguments, not authorization to bypass the
            # stored-review and task-mode admission of the production runtime.
            save(arm + '-request.json', {'messages': record['messages'],
                'response_schema': record['input']['operation_contract'],
                'model': comparison['model_config']['model'],
                'temperature': comparison['model_config']['temperature'],
                'max_tokens': comparison['budget']['max_output_tokens']})
    print(json.dumps({'comparison_sha256': comparison['comparison_sha256'],
        'knowledge_scope': comparison['knowledge_scope'], 'generation_scope': comparison['generation_scope'],
        'prompt_revision': comparison.get('prompt_revision', '1.0'),
        'query_projection_version': comparison['arms']['A']['retrieval']['query_context']['layer1']['schema_version'],
        'query_analysis_revision': comparison.get('query_analysis_revision', '1.0'),
        'document_analysis_revision': comparison.get('document_analysis_revision', '1.0'),
        'model_calls': 0, 'prover_calls': 0, 'runtime_admission_granted': False}))


if __name__ == '__main__':
    main()
