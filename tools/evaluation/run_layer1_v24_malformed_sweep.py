"""Reproduce the protocol-independent 2.4 JSON shape and context sweep.

Run with PYTHONPATH=src;tests. The fixture is a valid, source-versioned 2.4
candidate; the sweep checks robustness only, not semantic extraction quality.
"""

import argparse
from copy import deepcopy
import json
from pathlib import Path

from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_multidocument_repair import (
    inspect_multidocument_candidate,
)
from sylph_tr.requirements.layer1_multidocument_shape_repair import (
    build_multidocument_shape_repair_context,
    multidocument_shape_repairable,
)


def representative_paths(candidate):
    paths = []

    def visit(value, path=()):
        if isinstance(value, dict):
            children = value.items()
        elif isinstance(value, list):
            children = enumerate(value)
        else:
            return
        for key, child in children:
            child_path = path + (key,)
            paths.append((child_path, isinstance(child, (dict, list))))
            visit(child, child_path)

    visit(candidate)
    chosen = {}
    for path, container in paths:
        shape = tuple('*' if isinstance(part, int) else part for part in path)
        chosen.setdefault((shape, container), (path, container))
    return list(chosen.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    candidate, source_version = _case()
    counts = {'container_paths': 0, 'container_runs': 0,
              'scalar_paths': 0, 'scalar_runs': 0,
              'repairable': 0, 'contexts': 0, 'unsupported': 0}
    errors = []
    for path, container in representative_paths(candidate):
        if container:
            counts['container_paths'] += 1
            modes = (('null', None), ('list', []), ('object', {}),
                     ('number', 0), ('string', 'x'))
        else:
            counts['scalar_paths'] += 1
            modes = (('null', None), ('missing', None))
        for mode, value in modes:
            key = 'container_runs' if container else 'scalar_runs'
            counts[key] += 1
            changed = deepcopy(candidate)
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
                inspection = inspect_multidocument_candidate(changed,
                                                              source_version)
                if multidocument_shape_repairable(changed, inspection):
                    counts['repairable'] += 1
                    try:
                        context = build_multidocument_shape_repair_context(
                            changed, source_version, {'frozen_response': True},
                            inspection, round_index=1,
                            parent_attempt_sha256='a' * 64)
                        if not context['allowed_shape_paths']:
                            raise AssertionError('empty allowed shape scope')
                        counts['contexts'] += 1
                    except ValueError as exc:
                        if '.unsupported:' in str(exc):
                            counts['unsupported'] += 1
                        else:
                            raise
            except Exception as exc:
                errors.append({'path': '/' + '/'.join(map(str, path)),
                               'mode': mode, 'type': type(exc).__name__,
                               'message': str(exc)})
    report = {'schema_version': 'sylph-tr.layer1-v24-malformed-sweep/1.0',
              'candidate_sha256': canonical_sha256(candidate),
              'source_version_sha256': source_version['source_version_sha256'],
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
