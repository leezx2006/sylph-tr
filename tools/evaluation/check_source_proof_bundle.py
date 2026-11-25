"""Reconstruct and recompile a V6 bundle; no Tamarin, models or final acceptance."""
import argparse
import json
from pathlib import Path

from sylph_tr.verification.proof_input_json import load_proof_inputs
from sylph_tr.verification.source_proof_bundle import check_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path, help='Actual independently retained environment/plan/projection')
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout', type=float, default=120)
    parser.add_argument('--require-authentication', action='store_true',
                        help='Require complete scoped authentication theorems for every actual goal')
    parser.add_argument('--require-input-contract', action='store_true',
                        help='Require complete decoded contract/run, authentication and nonempty execution proofs')
    parser.add_argument('--require-surface-syntax', action='store_true',
                        help='Require raw rule/term restricted grammar proofs; not official full syntax')
    parser.add_argument('--require-rule-core', action='store_true',
                        help='Require decoded rule interpretation and actual core component proofs')
    parser.add_argument('--require-full-theory', action='store_true',
                        help='Require complete restricted text grammar and actual formula connections')
    parser.add_argument('--require-reference-syntax', action='store_true',
                        help='Require fixed reference grammar embedding and scoped signing algebra, not official runs')
    parser.add_argument('--require-intruder-reference', action='store_true',
                        help='Require signing reference deduction and qualified custom-run coverage, not official MSR')
    args = parser.parse_args()
    inputs = load_proof_inputs(args.inputs)
    value = inputs.value
    result = check_bundle(args.bundle, value['environment'], value['plan'], value['projection'],
                          output=args.output, timeout=args.timeout,
                          require_authentication=args.require_authentication,
                          require_input_contract=args.require_input_contract,
                          require_surface_syntax=args.require_surface_syntax,
                          require_rule_core=args.require_rule_core,
                          require_full_theory=args.require_full_theory,
                          require_reference_syntax=args.require_reference_syntax,
                          require_intruder_reference=args.require_intruder_reference)
    print(json.dumps({k: result[k] for k in ('status', 'kernel_checked', 'custom_core_authentication_proved',
        'decoded_contract_correspondence_proved', 'named_contract_executability_proved',
        'complete_restricted_theory_proved', 'projected_rule_runs_proved',
        'reference_grammar_embedding_proved', 'signing_reference_algebra_proved',
        'reference_intruder_coverage_proved', 'reference_input_runs_proved', 'accepted', 'seconds')}))
    return 0 if result['kernel_checked'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
