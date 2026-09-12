"""Oracle-blocked, independently logged checks; never calls an LLM itself.

--baseline-overlay executes ONLY the saved pre-change modules, with remaining
sources unchanged. It is a regression comparison, not a standalone release or
proof identity. Every effective source override is recorded explicitly.
"""
import argparse
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import importlib.abc
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'src'))
sys.dont_write_bytecode = True


def forbid_oracle(event, args):
    if event == 'open' and args and isinstance(args[0], (str, bytes, os.PathLike)):
        path = Path(os.fsdecode(args[0]))
        if any('oracle' in p.name.lower() for p in (path, path.resolve())):
            raise PermissionError('sketch guidance checks forbid oracle reads')


class Overlay(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, folder):
        self.folder, self.loaded = folder, {}

    def find_spec(self, fullname, path=None, target=None):
        source = self.folder / 'src' / (fullname.replace('.', '/') + '.py')
        if source.is_file():
            return importlib.util.spec_from_loader(fullname, self, origin=str(source))

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        source = Path(module.__spec__.origin)
        raw = source.read_bytes()
        relative = source.relative_to(self.folder)
        # Preserve location-based resource lookup, not an assertion that disk
        # bytes at __file__ equal executed bytes. loaded records the true source.
        original = ROOT / relative
        module.__file__ = str(original)
        self.loaded[module.__name__] = {'executed_source': str(source),
            'resource_location': str(original), 'sha256': hashlib.sha256(raw).hexdigest()}
        exec(compile(raw, str(original), 'exec'), module.__dict__)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline-overlay', type=Path)
    parser.add_argument('tests', nargs='+')
    args = parser.parse_args()
    sys.addaudithook(forbid_oracle)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    os.chdir(ROOT)
    overlay = Overlay(args.baseline_overlay.resolve()) if args.baseline_overlay else None
    if overlay:
        sys.meta_path.insert(0, overlay)
    import pytest
    rows = []

    class Reports:
        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_makereport(self, item, call):
            result = (yield).get_result()
            if result.when == 'call' or result.failed:
                row = {'nodeid': result.nodeid, 'phase': result.when, 'outcome': result.outcome,
                       'duration': result.duration}
                if result.failed:
                    row['failure'] = str(result.longrepr)
                    if call.excinfo:
                        for frame in call.excinfo.traceback:
                            for name in ('finished', 'done'):
                                candidate = frame.frame.f_locals.get(name)
                                if getattr(candidate, 'error', None):
                                    row['workflow_error'] = candidate.error
                rows.append(row)

    before = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in sorted((ROOT / 'src/sylph_tr').rglob('*.py'))}
    # Source-only list: no knowledge catalogs, models, caches or frozen artifacts.
    options = ['-q', '--tb=short', '-p', 'no:cacheprovider', '--basetemp', str(output / 'tmp'), *args.tests]
    buffer = io.StringIO()
    started = time.monotonic()
    with redirect_stdout(buffer), redirect_stderr(buffer):
        code = int(pytest.main(options, plugins=[Reports()]))
    (output / 'pytest-output.txt').write_text(buffer.getvalue(), encoding='utf-8')
    git = {key: subprocess.run(['git', *cmd], capture_output=True, text=True, encoding='utf-8', cwd=ROOT).stdout
           for key, cmd in [('head', ['rev-parse', 'HEAD']), ('status', ['status', '--porcelain'])]}
    after = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in before}
    report = {'command': [sys.executable, *sys.argv], 'pytest_args': options, 'exit_code': code,
        'duration': time.monotonic() - started, 'results': rows, 'git': git,
        'source_before': before, 'source_after': after, 'source_changed_during_run': before != after,
        'baseline_overrides': overlay.loaded if overlay else {}, 'oracle_reads': 'blocked_by_process_audit_hook',
        'scope': 'local checks; transport fixtures are not LLM calls or Tamarin proofs'}
    (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({'output': str(output), 'exit_code': code, 'outcomes': {state: sum(r['outcome'] == state for r in rows)
                    for state in ('passed', 'failed', 'skipped')}, 'source_stable': before == after}))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
