"""Read bounded live failure candidates from fresh runtime instances, without model calls."""

import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.benchmark.server import BenchmarkApiRuntime
from sylph_tr.hashing import canonical_sha256


def main():
    base = ROOT / 'artifacts/layer1-backend-repair-20260925'
    cases = []
    for case in ('totp', 'dpop'):
        artifacts = base / f'live-{case}-post-english-20260926/runtime'
        runtime = BenchmarkApiRuntime(repository_root=ROOT,
            cases_path=ROOT / 'benchmarks/sylph_tr_legacy/cases/smoke_executable',
            artifacts_root=artifacts, max_model_calls_per_workflow=7,
            host_task_registry={'schema_version': 'sylph-tr.host-task-registry/1.0',
                                'tasks': {}},
            benchmark_rag_manifest={}, public_rag_manifest={}, trusted_public_rag_catalog=[])
        try:
            folders = [path for path in (artifacts / 'host-trust-v1/clarifications').iterdir()
                       if path.is_dir() and (path / 'extraction-0.json').exists()]
            if len(folders) != 1:
                raise ValueError(f'{case}: expected one original extraction')
            candidate = runtime.get_requirement_clarification(folders[0].name)
            accounting = candidate['provider_call_accounting']
            if candidate['status'] != 'working_candidate' or candidate.get('draft_sha256') is not None:
                raise ValueError(f'{case}: failed candidate was promoted unexpectedly')
            cases.append({'case': case, 'candidate_id': folders[0].name,
                'status': candidate['status'], 'failure_stage': candidate['failure_stage'],
                'draft_present': False,
                'observed_provider_attempts': accounting['observed_provider_attempts'],
                'provider_calls_by_stage': accounting['by_stage'],
                'accounting_sha256': accounting['accounting_sha256']})
        finally:
            runtime.close()
    body = {'schema_version': 'sylph-tr.layer1-live-failure-recovery/1.0',
        'scope': 'fresh runtime readback only; no new provider calls',
        'cases': cases, 'new_provider_calls': 0,
        'semantic_fidelity_passed': False, 'security_verified': False}
    output = base / 'live-post-english-recovery-20260926.json'
    if output.exists():
        raise ValueError('recovery record exists; do not overwrite')
    output.write_text(json.dumps({**body, 'record_sha256': canonical_sha256(body)},
        ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(output)


if __name__ == '__main__':
    main()
