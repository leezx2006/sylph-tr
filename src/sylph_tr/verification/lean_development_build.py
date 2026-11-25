"""Reuse only same-session, byte-checked development dependency builds.

This is not a proof-result cache and is never consulted by strict acceptance.
Each candidate and negative control is still compiled in its own directory.
"""
import hashlib
import json
from pathlib import Path
import shutil


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def input_identity(root):
    paths = list((root/'formal/experimental').glob('*.lean'))
    paths += [root/'formal/lean-toolchain', root/'tools/evaluation/run_lean_block_bridge.py',
              root/'tools/environment/lake-wsl.cmd', root/'tools/environment/lake-wsl.ps1',
              root/'tools/environment/lean_process_supervisor.py']
    paths += [root/'src/sylph_tr/verification'/name for name in
              ('lean_development.py','lean_development_batch.py','lean_development_build.py','lean_transport.py','lean_wsl_transport.py','lean_kernel_client.py',
               'lean_block_export.py','surface_state_bridge_export.py','tamarin_surface_parser.py')]
    return {p.relative_to(root).as_posix(): digest(p) for p in paths}


def seal_build(root, output, summary, tool):
    manifest = {'schema_version':'sylph-tr.development-dependencies/1.0', 'inputs':input_identity(root),
                'tool_path':str(tool.path), 'tool_sha256':digest(tool.path),
                'summary_sha256':digest(output/'summary.json'),
                'files':{p.name:digest(p) for p in (output/'build').iterdir() if p.is_file()}}
    (output/'prepared-build.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')


def restore_build(root, prepared, output, tool):
    prepared = Path(prepared).resolve()
    manifest = json.loads((prepared/'prepared-build.json').read_text(encoding='utf-8'))
    if (manifest.get('schema_version') != 'sylph-tr.development-dependencies/1.0'
            or manifest['inputs'] != input_identity(root)
            or manifest['tool_path'] != str(tool.path) or manifest['tool_sha256'] != digest(tool.path)
            or manifest['summary_sha256'] != digest(prepared/'summary.json')):
        raise ValueError('stale or mismatched development dependency build')
    summary = json.loads((prepared/'summary.json').read_text(encoding='utf-8'))
    if summary.get('cases') or not summary.get('builds') or any(row['return_code'] for row in summary['builds']):
        raise ValueError('dependency preparation was not successful')
    checks = [row for key,row in summary.items() if key.endswith('_tests')]
    if not checks or any(not isinstance(row,dict) or row.get('return_code') != 0 for row in checks):
        raise ValueError('common development theorem checks were not successful')
    if summary.get('lean_version', {}).get('stdout') != tool.version_result.stdout:
        raise ValueError('actual development compiler identity differs')
    for name, sha in manifest['files'].items():
        if Path(name).name != name or digest(prepared/'build'/name) != sha:
            raise ValueError('modified development dependency artifact')
        shutil.copyfile(prepared/'build'/name, output/'build'/name)
    summary['dependency_reuse'] = {'prepared_build':str(prepared), 'manifest_sha256':digest(prepared/'prepared-build.json'),
                                 'scope':'same-session common dependency/theorem preparation; candidates always recompiled'}
    return summary
