"""Inventory every evaluation script without importing or executing it."""
import ast
from pathlib import Path
import hashlib


CURRENT = {'run_current_experiments.py', 'prepare_competition.py',
           'check_requirement_support.py', 'verify_bounded_signature_profile.py'}
MODEL = {'run_autosm18_generation.py', 'run_autosm18_full_chain_comparison.py',
         'run_signature_operator_llm_baseline.py', 'run_llm_generation_uplift_small.py',
         'run_codex_app_full_security_chain.py', 'run_codex_app_direct_probe.py',
         'compare_key_consistency_adapter_baseline.py', 'run_live_device_authorization.py',
         'run_structure_utility.py', 'run_compiler_v4_experiments.py'}


def inventory(root):
    root = Path(root)
    rows = []
    for path in sorted((root/'tools/evaluation').glob('*.py')):
        text = path.read_text(encoding='utf-8-sig')
        try:
            tree = ast.parse(text)
            description = ast.get_docstring(tree) or ''
            parse_error = None
        except SyntaxError as error:
            description, parse_error = '', str(error)
        if path.name in CURRENT:
            kind = 'current_public_entry'
        elif path.name in MODEL:
            kind = 'resource_dependent_model_entry'
        elif any(word in path.name for word in ('paper_b', 'phase5', 'phase4', 'semantic_v3', 'repair_ablation_60')):
            kind = 'historical_manifest_or_retired_contract_entry'
        elif path.name.startswith(('analyze_', 'render_', 'collect_', 'report_', 'summarize_', 'compile_', 'review_')):
            kind = 'reporting_existing_observations'
        else:
            kind = 'development_or_specialized_entry_requires_individual_admission'
        rows.append({'path': path.relative_to(root).as_posix(),
            'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'classification': kind,
            'docstring': description, 'syntax_error': parse_error, 'automatically_executable': False,
            'classification_basis': 'explicit entry registry or filename role; not evidence of resource availability',
            'resource_note': ('--no-model-calls still permits protocol proofs; not an offline-only command'
                if path.name == 'run_compiler_v4_experiments.py' else
                'default execution includes paid/provider model calls; excluded from this authorization'
                if path.name in {'run_structure_utility.py','run_autosm18_generation.py'} else None)})
    groups = root/'tools/testing/test-groups.json'
    return {'schema_version': 'sylph-tr.experiment-entry-inventory/1', 'entries': rows,
            'formal_entry': 'tools/reproducibility/reproduce.py formal',
            'engineering_groups': ['core', 'api', 'search'],
            'test_manifest_sha256': hashlib.sha256(groups.read_bytes()).hexdigest(),
            'historical_resources_check': 'tools/testing/check_historical_resources.py',
            'scope': 'all evaluation CLI files inventoried; only the closed current plan is batch scheduled',
            'historical_results_inherited': False}
