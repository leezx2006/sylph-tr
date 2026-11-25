"""Closed current experiment manifest. Plans authorize no external execution."""
from __future__ import annotations

from pathlib import Path
import hashlib
from importlib.metadata import PackageNotFoundError, version
import json
import math
import platform
import sys
import sysconfig

from sylph_tr.hashing import canonical_sha256
from .competition_readiness import case_inputs, source_identity as public_source_identity

VERSION = 'sylph-tr.current-experiments/2'
PROFILE_LIMITS = {
    'offline': {'max_wall_seconds': 180, 'max_model_calls': 0, 'max_tamarin_calls': 0},
    'lean': {'max_wall_seconds': 180, 'max_model_calls': 0, 'max_tamarin_calls': 0},
    'tamarin': {'max_wall_seconds': 600, 'max_model_calls': 0, 'max_tamarin_calls': 12},
}


def host_runtime_identity():
    """Actual Python binaries and declared core versions; no model imports.

    The account, OS, standard library and installed package contents remain
    trusted. Version metadata is not a publisher signature or a wheel audit.
    """
    binaries = {Path(sys.executable).resolve(), Path(getattr(sys, '_base_executable', sys.executable)).resolve()}
    windows_library = Path(sys.base_prefix)/f'python{sys.version_info.major}{sys.version_info.minor}.dll'
    if windows_library.is_file():
        binaries.add(windows_library.resolve())
    library_dir, library_name = sysconfig.get_config_var('LIBDIR'), sysconfig.get_config_var('LDLIBRARY')
    if library_dir and library_name:
        library = Path(library_dir)/library_name
        if library.is_file():
            binaries.add(library.resolve())
    packages = {}
    for name in ('cryptography', 'langgraph', 'PyYAML', 'psutil'):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    return {'python_version':sys.version, 'implementation':platform.python_implementation(),
            'system':platform.system(), 'release':platform.release(), 'machine':platform.machine(),
            'binaries':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(binaries)},
            'declared_core_and_sampler_package_versions':packages,
            'scope':'host interpreter/shared library bytes and package version metadata; OS/stdlib/package contents are trusted'}


def current_source_identity(root):
    root = Path(root).resolve()
    files = dict(public_source_identity(root)['files'])
    for folder in ('tools/environment', 'tools/evaluation', 'tools/reproducibility'):
        for p in (root/folder).rglob('*'):
            if p.is_file() and p.suffix in {'.py', '.ps1', '.cmd', '.sh'}:
                files[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    for relative in ('pyproject.toml', 'constraints/core.txt', 'constraints/test.txt'):
        files[relative] = hashlib.sha256((root/relative).read_bytes()).hexdigest()
    runtime = host_runtime_identity()
    return {'sha256': canonical_sha256({'files':files, 'host_runtime':runtime}),
            'files': files, 'host_runtime':runtime,
            'scope': 'package/formal/public inputs/executors, dependency contracts and actual host Python/core version identity'}


def build_plan(root):
    manifest, cases = case_inputs(root)
    rows = []
    def add(identity, case, mechanism, arm, profile, expected):
        rows.append({'trial_id': identity, 'case_id': case, 'family': 'SignedChallenge',
                     'mechanism': mechanism, 'arm': arm, 'profile': profile,
                     'expected': expected, 'limits': dict(PROFILE_LIMITS[profile])})
    for declaration, _ in cases:
        add('offline-'+declaration['case_id'], declaration['case_id'], 'canonical', 'unchanged',
            'offline', {'layer': declaration['expect_layer'], 'status': declaration['expect_status'],
                        'diagnostic': declaration['expect_diagnostic']})
    for fault in ('valid', 'transcript-omission'):
        for arm in ('off', 'on'):
            add('repair-'+fault+'-'+arm, 'signed-challenge', 'transcript-repair', arm, 'offline',
                {'input': fault, 'status': 'rejected' if fault != 'valid' and arm == 'off' else 'passed'})
    for fault in ('valid', 'sealed-unbound', 'draft-unbound'):
        for arm in ('off', 'on'):
            add('certificate-'+fault+'-'+arm, 'signed-challenge', 'certificate-search', arm, 'lean',
                {'input': fault, 'static_good': fault != 'sealed-unbound',
                 'pruned': fault == 'sealed-unbound' and arm == 'on'})
    for case, expected in (('signed-challenge', 'verified'), ('unsigned-challenge', 'falsified')):
        add('proof-'+case, case, 'target-model-analysis', 'unchanged', 'tamarin',
            {'executability': 'verified', 'security': expected})
    body = {'schema_version': VERSION, 'source_identity': current_source_identity(root),
            'inputs': {d['case_id']: {'declaration': d, 'request': req,
                                     'request_sha256': canonical_sha256(req)} for d, req in cases},
            'trials': rows, 'protocol_families': ['SignedChallenge'],
            'global_limits': {'max_wall_seconds': 3600, 'max_model_calls': 0, 'max_tamarin_calls': 24},
            'tool_policy': {'tamarin_version': '1.12.0', 'maude_version': '3.2.1',
                            'timeout_seconds': 120, 'max_memory_bytes': 4294967296,
                            'concurrency': 1, 'automatic_retries': 0},
            'model_experiments': {'status': 'deferred_server_and_authorization',
                'identity_reference': manifest['model_identity'],
                'conditions': ['direct_code_proposal', 'canonical_candidate_checks'],
                'phase': 'same code proposal input; transcript repair is tested separately at action-plan phase',
                'runtime_enabled': False},
            'denominator': 'all registered trials, filtered profiles remain not_selected; no exclusions',
            'user_confirmed': False, 'accepted': False, 'proof_authority': 'none',
            'scope': 'public development model/mechanism analysis; not a confirmed production workflow'}
    return {**body, 'plan_sha256': canonical_sha256(body)}


def validate_plan(plan, root):
    if not isinstance(plan, dict) or plan.get('schema_version') != VERSION:
        raise ValueError('experiment.invalid_plan')
    digest = canonical_sha256({k: v for k, v in plan.items() if k != 'plan_sha256'})
    if digest != plan.get('plan_sha256'):
        raise ValueError('experiment.plan_digest')
    # Closed recipes and their expectations cannot be rewritten and rehashed to
    # turn a failure into success. New input/arms require a reviewed new version.
    expected = build_plan(root)
    if plan.get('source_identity') != expected['source_identity']:
        raise ValueError('experiment.stale_source_identity')
    if plan != expected:
        raise ValueError('experiment.unregistered_plan_or_limits')
    return plan


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('experiment.duplicate_json_key')
            result[key] = value
        return result
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError('experiment.invalid_json_file')
    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError('experiment.nonfinite_json')))
