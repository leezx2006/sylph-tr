"""Content-bound local import closure for the canonical checker's TCB.

Includes static imports (also inside functions), literal dynamic module names,
parent package initializers, and the actual Lean import closure. Host-selected
executables/packages have separate execution identities. New nonliteral import
mechanisms or file-based semantic inputs require an explicit root here and a
dependency regression test; this is a reviewed source manifest, not a proof of
Python's dynamic import semantics.
"""
import ast
from functools import lru_cache
import hashlib
from importlib.util import resolve_name
from pathlib import Path
import re

PYTHON_ROOTS = (
    'sylph_tr.verification.canonical_kernel_bridge',
    'sylph_tr.verification.event_compilation',
    'sylph_tr.acceptance.host_contracts',
    # Source-side elaboration is part of the claimed admission boundary even
    # when the independent target checker no longer imports its facade. Hash
    # its closure without executing it or asking it for an expected answer.
    'sylph_tr.compiler.semantic_action_compilation',
)
LEAN_ROOTS = ('SylphTRFormal.CanonicalBridgeV1', 'SylphTRFormal.SurfaceAlphaV1', 'SylphTRFormal.CanonicalRefinementV2',
              'SylphTRFormal.CanonicalTraceV3', 'SylphTRFormal.PropertySemanticsV4',
              'SylphTRFormal.RuleSchedulingV4', 'SylphTRFormal.RegistrationPolicyV4',
              'SylphTRFormal.SharedRegistrationV4')
FILE_ROOTS = ('formal/lean-toolchain', 'formal/lakefile.toml',
              'tools/environment/lake-wsl.cmd', 'tools/environment/lake-wsl.ps1',
              'tools/environment/lean_process_supervisor.py')


@lru_cache(maxsize=2048)
def _imports(module, package, data):
    found = set()
    tree = ast.parse(data.decode('utf-8-sig'))
    # Resolve literal relative import_module calls as well as absolute strings.
    # Alias discovery deliberately overapproximates scopes; it does not execute
    # imports. Computed module/package expressions still require manual review.
    loaders, importlibs = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            importlibs.update(item.asname or item.name for item in node.names if item.name == 'importlib')
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == 'importlib':
            loaders.update(item.asname or item.name for item in node.names if item.name == 'import_module')
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(item.name for item in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = resolve_name('.' * node.level + (node.module or ''), package) if node.level else node.module
            if base:
                found.add(base)
                found.update(base + '.' + item.name for item in node.names if item.name != '*')
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
              and re.fullmatch(r'sylph_tr(?:\.[A-Za-z_]\w*)+', node.value)):
            found.add(node.value)
        elif isinstance(node, ast.Call):
            func = node.func
            is_loader = (isinstance(func, ast.Name) and func.id in loaders or
                         isinstance(func, ast.Attribute) and func.attr == 'import_module'
                         and isinstance(func.value, ast.Name) and func.value.id in importlibs)
            name = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == 'name'), None)
            context = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == 'package'), None)
            if is_loader and isinstance(name, ast.Constant) and isinstance(name.value, str) and name.value.startswith('.'):
                base = context.value if isinstance(context, ast.Constant) and isinstance(context.value, str) else (
                    package if isinstance(context, ast.Name) and context.id == '__package__' else
                    module if isinstance(context, ast.Name) and context.id == '__name__' else None)
                if base:
                    found.add(resolve_name(name.value, base))
    return tuple(sorted(name for name in found if name == 'sylph_tr' or name.startswith('sylph_tr.')))


def source_manifest(root: Path):
    files, visited = {}, set()
    pending = list(PYTHON_ROOTS)
    while pending:
        module = pending.pop()
        if module in visited:
            continue
        visited.add(module)
        stem = root / 'src' / Path(*module.split('.'))
        path = stem.with_suffix('.py')
        package = module.rpartition('.')[0]
        if not path.is_file():
            path = stem / '__init__.py'
            package = module
        if not path.is_file():  # imported attribute, not a module
            continue
        raw = path.read_bytes()
        files[path.relative_to(root).as_posix()] = hashlib.sha256(raw).hexdigest()
        pending.extend(_imports(module, package, raw))
        pending.extend('.'.join(module.split('.')[:i]) for i in range(1, len(module.split('.'))))
    pending = list(LEAN_ROOTS)
    while pending:
        module = pending.pop()
        path = root / 'formal' / Path(*module.split('.')).with_suffix('.lean')
        rel = path.relative_to(root).as_posix()
        if rel in files:
            continue
        raw = path.read_bytes()
        files[rel] = hashlib.sha256(raw).hexdigest()
        pending.extend(re.findall(r'^import\s+(SylphTRFormal[.\w]*)\s*$', raw.decode('utf-8-sig'), re.MULTILINE))
    for name in FILE_ROOTS:
        files[name] = hashlib.sha256((root / name).read_bytes()).hexdigest()
    return dict(sorted(files.items()))
