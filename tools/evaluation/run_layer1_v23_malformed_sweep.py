"""Exercise 2.3 inspection and shape-context construction across JSON shapes.

Run with PYTHONPATH=src;tests. The Sigfox projection is hand-authored and
partial; this sweep measures host robustness, not extraction correctness.
"""

import argparse
from copy import deepcopy
from itertools import combinations
import json
from pathlib import Path

from unit.test_layer1_sigfox_repair_boundary import sigfox_signing_case
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_shape_repair import (
    build_shape_repair_context, shape_repairable,
)
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from tools.evaluation.run_layer1_v24_malformed_sweep import representative_paths


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    request, candidate = sigfox_signing_case()
    source = request['natural_language']
    counts = {'container_paths': 0, 'container_runs': 0,
              'scalar_paths': 0, 'scalar_runs': 0,
              'independent_pair_runs': 0,
              'repairable': 0, 'contexts': 0, 'unsupported': 0}
    errors = []
    paths = [((), True), *representative_paths(candidate)]
    for path, container in paths:
        key = 'container_runs' if container else 'scalar_runs'
        counts['container_paths' if container else 'scalar_paths'] += 1
        modes = (('null', None), ('list', []), ('object', {}),
                 ('number', 0), ('string', 'x')) if container else (
                     ('null', None), ('missing', None))
        for mode, value in modes:
            counts[key] += 1
            changed = deepcopy(candidate)
            if not path:
                changed = value
            else:
                owner = changed
                for part in path[:-1]:
                    owner = owner[part]
                if mode == 'missing':
                    if isinstance(owner, list):
                        owner.pop(path[-1])
                    else:
                        del owner[path[-1]]
                else:
                    owner[path[-1]] = value
            try:
                inspection = inspect_candidate(changed, source_text=source)
                if shape_repairable(changed, inspection):
                    counts['repairable'] += 1
                    try:
                        context = build_shape_repair_context(request,
                            {'frozen_response': True}, changed, inspection,
                            round_index=1, parent_attempt_sha256='a' * 64)
                        if not context['allowed_shape_paths']:
                            raise AssertionError('empty allowed shape scope')
                        counts['contexts'] += 1
                    except ValueError as exc:
                        if '.unsupported:' in str(exc):
                            counts['unsupported'] += 1
                        else:
                            raise
            except Exception as exc:
                errors.append({'path': '/' + '/'.join(map(str, path)) if path else '$',
                               'mode': mode, 'type': type(exc).__name__,
                               'message': str(exc)})
    container_paths = [path for path, container in representative_paths(candidate)
                       if container]
    for left, right in combinations(container_paths, 2):
        if left == right[:len(left)] or right == left[:len(right)]:
            continue
        counts['independent_pair_runs'] += 1
        changed = deepcopy(candidate)
        for path in (left, right):
            owner = changed
            for part in path[:-1]:
                owner = owner[part]
            owner[path[-1]] = None
        try:
            inspection = inspect_candidate(changed, source_text=source)
            if shape_repairable(changed, inspection):
                counts['repairable'] += 1
                try:
                    context = build_shape_repair_context(request,
                        {'frozen_response': True}, changed, inspection,
                        round_index=1, parent_attempt_sha256='a' * 64)
                    if not context['allowed_shape_paths']:
                        raise AssertionError('empty allowed shape scope')
                    counts['contexts'] += 1
                except ValueError as exc:
                    if '.unsupported:' in str(exc):
                        counts['unsupported'] += 1
                    else:
                        raise
        except Exception as exc:
            errors.append({'path': ['/' + '/'.join(map(str, path)) for path in
                                    (left, right)], 'mode': 'pairwise_null',
                           'type': type(exc).__name__, 'message': str(exc)})
    report = {'schema_version': 'sylph-tr.layer1-v23-malformed-sweep/1.0',
              'candidate_sha256': canonical_sha256(candidate),
              'source_sha256': text_sha256(source),
              'fixture_authority': 'partial_analyst_projection_not_gold_model',
              'counts': counts, 'errors': errors,
              'interpretation': 'JSON structure and repair-context robustness only'}
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding='utf-8')
    else:
        print(rendered, end='')
    return bool(errors)


if __name__ == '__main__':
    raise SystemExit(main())
