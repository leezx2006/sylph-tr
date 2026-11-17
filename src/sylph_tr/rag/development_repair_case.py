"""Pinned local diagnostic evidence for pending public repair-case cards.

These checks establish artifact consistency. They neither authenticate an
execution author nor admit a card, prove a target protocol, or certify a review.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any

from sylph_tr.hashing import canonical_sha256


EVIDENCE_SCHEMA = 'sylph-tr.development-repair-case-evidence/1.0'
RUN_SPEC_SCHEMA = 'sylph-tr.development-repair-case-run-spec/1.0'
_DIGEST = re.compile(r'[0-9a-f]{64}\Z')
_DIAGNOSTICS = (
    ('Fact arity issues', 'fact_arity'),
    ('Fact capitalization issues', 'fact_capitalization'),
    ('Fact multiplicity issues', 'fact_multiplicity'),
    ('Unbound variables', 'unbound_variables'),
    ('Inexistent lemma actions', 'undefined_action'),
)
_RESULT = re.compile(r'^\s{2}([A-Za-z][A-Za-z0-9_]*) \((exists-trace|all-traces)\): '
    r'(verified|falsified - found trace|falsified - no trace found|analysis incomplete) \((\d+) steps\)\s*$', re.M)
_EVIDENCE_FIELDS = {'schema_version', 'namespace', 'run_origin', 'source_revision',
    'run_spec_path', 'run_spec_sha256', 'toolchain_before', 'toolchain_after', 'recorded_at_utc', 'runs'}
_SPEC_RUN_FIELDS = {'run_id', 'source_path', 'source_sha256', 'input_path', 'variant', 'repair', 'command', 'limits'}
_RUN_EXTRA = {'input_sha256', 'cwd', 'execution_command', 'runtime_identity', 'started_at_utc',
    'duration_seconds', 'return_code', 'stop_reason', 'stdout_path', 'stdout_sha256',
    'stderr_path', 'stderr_sha256', 'observation'}


def analyze_case_output(*, stdout: str, stderr: str, return_code: int | None,
                        stop_reason: str | None) -> dict[str, Any]:
    """Distinguish tool health, diagnostic warnings, and individual verdicts."""
    if not isinstance(stdout, str) or not isinstance(stderr, str):
        raise ValueError('repair_case.output: captured text required')
    if return_code is not None and type(return_code) is not int:
        raise ValueError('repair_case.output: integer terminal code required')
    result = {'status': 'unknown', 'diagnostics': [], 'lemmas': {}, 'proof_authority': 'none'}
    if stop_reason is not None or return_code != 0:
        result['status'] = 'tool_error'
        return result
    text = stdout + '\n' + stderr
    warning = 'WARNING: the following wellformedness checks failed!' in text
    if warning:
        result['diagnostics'] = [kind for heading, kind in _DIAGNOSTICS
            if re.search(r'^\s*' + re.escape(heading) + r'\s*$', text, re.M)]
        if not result['diagnostics']:
            result['diagnostics'] = ['unclassified_wellformedness_warning']
    if 'summary of summaries:' in stdout:
        summary = stdout.rsplit('summary of summaries:', 1)[1]
        for name, quantifier, verdict, steps in _RESULT.findall(summary):
            if name in result['lemmas']:
                raise ValueError('repair_case.output: duplicate lemma verdict')
            result['lemmas'][name] = {'quantifier': quantifier,
                'result': {'verified': 'verified', 'falsified - found trace': 'falsified',
                           'falsified - no trace found': 'falsified',
                           'analysis incomplete': 'unknown'}[verdict], 'steps': int(steps)}
    if warning:
        result['status'] = 'wellformedness_warning'
    elif result['lemmas']:
        result['status'] = 'proof_summary'
    elif re.search(r'^theory\s+\w+\s*$', stdout, re.M) and re.search(r'^end\s*$', stdout, re.M):
        result['status'] = 'loaded_no_proof'
    return result


def _bytes(root: Path, relative: object, expected_sha256: object, label: str) -> bytes:
    if (not isinstance(relative, str) or not relative or Path(relative).is_absolute()
            or not isinstance(expected_sha256, str) or not _DIGEST.fullmatch(expected_sha256)):
        raise ValueError(f'repair_case.{label}: relative path and SHA-256 required')
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f'repair_case.{label}: file path is missing or outside repository')
    value = path.read_bytes()
    if hashlib.sha256(value).hexdigest() != expected_sha256:
        raise ValueError(f'repair_case.{label}: file hash differs')
    return value


def _json_bytes(value: bytes) -> dict[str, Any]:
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError('repair_case.json: duplicate key')
            result[key] = item
        return result
    def invalid(value):
        raise ValueError('repair_case.json: nonfinite number')
    result = json.loads(value.decode('utf-8'), object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(result, dict):
        raise ValueError('repair_case.json: object required')
    return result


def validate_case_evidence(evidence_path: str | Path, *, repository_root: str | Path,
                          expected_evidence_sha256: str, expected_toolchain_sha256: str,
                          require_actual_run: bool = False) -> dict[str, Any]:
    """Re-read pinned inputs, declared repairs, output text, and run identities.

    Synthetic fixtures are separately labeled and cannot satisfy an actual-run
    construction request. Even actual records grant no proof or release rights.
    """
    root = Path(repository_root).resolve(strict=True)
    path = Path(evidence_path).resolve()
    if not path.is_relative_to(root):
        raise ValueError('repair_case.evidence: file path must stay inside repository')
    evidence = _json_bytes(_bytes(root, str(path.relative_to(root)), expected_evidence_sha256, 'evidence'))
    if (set(evidence) != _EVIDENCE_FIELDS or evidence['schema_version'] != EVIDENCE_SCHEMA
            or evidence['namespace'] != 'development' or type(require_actual_run) is not bool):
        raise ValueError('repair_case.evidence: closed development schema required')
    origin = evidence['run_origin']
    if origin not in {'actual_local_run', 'synthetic_contract_fixture'}:
        raise ValueError('repair_case.evidence: explicit execution origin required')
    if require_actual_run and origin != 'actual_local_run':
        raise ValueError('repair_case.evidence: actual local execution required')
    before, after = evidence['toolchain_before'], evidence['toolchain_after']
    if (not isinstance(before, dict) or before.get('verified_identity') is not True
            or before.get('schema_version') != 'sylph-tr.proof-toolchain-fingerprint/1.0'
            or before != after or canonical_sha256(before) != expected_toolchain_sha256):
        raise ValueError('repair_case.toolchain: identity changed or differs from host pin')
    if origin == 'actual_local_run' and before.get('adapter') not in {'direct', 'wsl-ubuntu-24.04'}:
        raise ValueError('repair_case.toolchain: recognized actual runtime required')
    spec = _json_bytes(_bytes(root, evidence['run_spec_path'], evidence['run_spec_sha256'], 'run_spec'))
    if (spec.get('schema_version') != RUN_SPEC_SCHEMA
            or spec.get('source_revision') != evidence['source_revision']
            or not isinstance(spec.get('runs'), list) or not spec['runs']):
        raise ValueError('repair_case.run_spec: fixed source revision and nonempty runs required')
    runs = evidence['runs']
    if not isinstance(runs, list) or len(runs) != len(spec['runs']):
        raise ValueError('repair_case.runs: every frozen run needs a terminal record')
    seen = set()
    for run, expected in zip(runs, spec['runs']):
        if (not isinstance(run, dict) or not isinstance(expected, dict)
                or set(expected) - (_SPEC_RUN_FIELDS | {'mode', 'expected_observation'})
                or not _SPEC_RUN_FIELDS <= set(expected)
                or set(run) != set(expected) | _RUN_EXTRA
                or any(run[key] != expected[key] for key in expected)):
            raise ValueError('repair_case.runs: command, input, repair or limit differs from frozen run')
        identifier = run['run_id']
        if not isinstance(identifier, str) or not identifier.strip() or identifier in seen:
            raise ValueError('repair_case.runs: unique run IDs required')
        seen.add(identifier)
        source = _bytes(root, run['source_path'], run['source_sha256'], 'source')
        actual_input = _bytes(root, run['input_path'], run['input_sha256'], 'input')
        if run['variant'] == 'original':
            if run['repair'] is not None or actual_input != source:
                raise ValueError('repair_case.input: original differs from fixed source')
        elif run['variant'] == 'repaired':
            repair = run['repair']
            if (not isinstance(repair, dict) or set(repair) != {'before', 'after'}
                    or any(not isinstance(repair[key], str) or not repair[key] for key in repair)
                    or repair['before'] == repair['after']):
                raise ValueError('repair_case.input: explicit single repair required')
            source_text = source.decode('utf-8')
            if source_text.count(repair['before']) != 1:
                raise ValueError('repair_case.input: repair must match exactly once')
            if actual_input != source_text.replace(repair['before'], repair['after'], 1).encode('utf-8'):
                raise ValueError('repair_case.input: undeclared input changes')
        else:
            raise ValueError('repair_case.input: unsupported variant')
        limits = run['limits']
        if (not isinstance(limits, dict) or set(limits) != {'timeout_seconds', 'max_output_bytes', 'max_memory_bytes'}
                or type(limits['timeout_seconds']) not in {int, float}
                or not math.isfinite(limits['timeout_seconds']) or limits['timeout_seconds'] <= 0
                or any(type(limits[k]) is not int or limits[k] <= 0 for k in ('max_output_bytes', 'max_memory_bytes'))
                or type(run['duration_seconds']) not in {int, float}
                or not math.isfinite(run['duration_seconds']) or run['duration_seconds'] < 0):
            raise ValueError('repair_case.runs: finite bounded execution required')
        datetime.fromisoformat(run['started_at_utc'])
        if (Path(run['cwd']).resolve() != root or not isinstance(run['command'], list) or not run['command']
                or any(not isinstance(arg, str) or not arg for arg in run['command'])
                or not isinstance(run['execution_command'], list) or not run['execution_command']
                or not isinstance(run['runtime_identity'], dict)):
            raise ValueError('repair_case.runs: exact execution command and runtime required')
        if origin == 'actual_local_run':
            from sylph_tr.verification.bounded_process import execution_command_for
            reconstructed = execution_command_for(run['command'], cwd=root, runtime=run['runtime_identity'],
                timeout_seconds=limits['timeout_seconds'], max_memory_bytes=limits['max_memory_bytes'])
            if reconstructed != run['execution_command']:
                raise ValueError('repair_case.runs: supervisor command differs')
        stdout = _bytes(root, run['stdout_path'], run['stdout_sha256'], 'stdout').decode('utf-8')
        stderr = _bytes(root, run['stderr_path'], run['stderr_sha256'], 'stderr').decode('utf-8')
        observation = analyze_case_output(stdout=stdout, stderr=stderr,
            return_code=run['return_code'], stop_reason=run['stop_reason'])
        if observation != run['observation']:
            raise ValueError('repair_case.observation: recorded verdict differs from captured output')
    return {'evidence_sha256': expected_evidence_sha256, 'run_count': len(runs),
        'run_origin': origin, 'binding_checked': True, 'formal_admission_granted': False,
        'proof_authority': 'none', 'scope': 'artifact_consistency_not_execution_authentication_or_target_proof'}


def validate_card_case_bindings(cards: list[dict], *, repository_root: str | Path) -> dict[str, Any]:
    """Check optional case provenance before returning or indexing public cards.

    A source-described diagnostic must actually occur in the selected frozen
    case group. Missing warnings and failed runs cannot borrow another group's
    evidence. Content interpretation and task applicability remain separate.
    """
    root = Path(repository_root).resolve(strict=True)
    checked = {}
    count = 0
    for card in cards:
        metadata = card.get('knowledge', {})
        provenance = metadata.get('provenance', {})
        if 'local_case' not in provenance:
            continue
        marker = provenance['local_case']
        if (metadata.get('kind') != 'repair_case' or card.get('proof_authority') != 'none'):
            raise ValueError('repair_case.card: local evidence requires an advisory repair_case')
        if (not isinstance(marker, dict) or set(marker) != {
                'evidence_path', 'evidence_sha256', 'toolchain_sha256', 'case_group'}
                or any(not isinstance(value, str) or not value for value in marker.values())):
            raise ValueError('repair_case.card: closed local_case binding required')
        key = (marker['evidence_path'], marker['evidence_sha256'], marker['toolchain_sha256'])
        if key not in checked:
            path = root / marker['evidence_path']
            validate_case_evidence(path, repository_root=root,
                expected_evidence_sha256=marker['evidence_sha256'],
                expected_toolchain_sha256=marker['toolchain_sha256'], require_actual_run=True)
            evidence = _json_bytes(_bytes(root, marker['evidence_path'], marker['evidence_sha256'], 'evidence'))
            spec = _json_bytes(_bytes(root, evidence['run_spec_path'], evidence['run_spec_sha256'], 'run_spec'))
            checked[key] = (evidence, spec)
        evidence, spec = checked[key]
        group = marker['case_group']
        identifiers = spec.get('case_groups', {}).get(group)
        rows = {row['run_id']: row for row in evidence['runs']}
        if (not isinstance(identifiers, list) or not identifiers
                or any(not isinstance(identifier, str) or identifier not in rows for identifier in identifiers)
                or len(set(identifiers)) != len(identifiers)):
            raise ValueError('repair_case.group: fixed case group is missing or incomplete')
        variants = {rows[identifier]['variant'] for identifier in identifiers}
        if variants != {'original', 'repaired'}:
            raise ValueError('repair_case.group: source input and declared repair are both required')
        negative_observed = False
        for identifier in identifiers:
            row = rows[identifier]
            wanted = row.get('expected_observation')
            got = row['observation']
            if (not isinstance(wanted, dict) or not isinstance(wanted.get('diagnostics'), list)
                    or type(wanted.get('wellformedness_warning_expected')) is not bool):
                raise ValueError('repair_case.group: frozen diagnostic expectations required')
            if (row['return_code'] != 0 or row['stop_reason'] is not None
                    or got['status'] in {'tool_error', 'unknown'}
                    or got['diagnostics'] != wanted['diagnostics']
                    or (got['status'] == 'wellformedness_warning') != wanted['wellformedness_warning_expected']):
                raise ValueError('repair_case.group: source-described case not reproduced')
            if 'lemmas' in wanted:
                actual = {name: {field: value[field] for field in ('quantifier', 'result')}
                          for name, value in got['lemmas'].items()}
                if not wanted['lemmas'] or actual != wanted['lemmas']:
                    raise ValueError('repair_case.group: source-described case not reproduced')
            negative_observed |= bool(got['diagnostics']) or any(
                item['result'] == 'falsified' for item in got['lemmas'].values())
        if not negative_observed:
            raise ValueError('repair_case.group: reproduced diagnostic or failed property required')
        count += 1
    return {'case_card_count': count, 'validated_evidence_records': len(checked),
            'formal_admission_granted': False, 'proof_authority': 'none'}
