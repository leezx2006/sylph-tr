"""Separate ordinary offline adapter tests from mandatory real Lean checks.

The test-only transport replaces canonical discovery and its strict execution
authority boundary, not compiler/witness checks or the other acceptance gates.
Boundary and real_lean tests leave both seams intact.
No production configuration/environment variable can select this object.
"""
import pytest
import os


@pytest.fixture(scope='session', autouse=True)
def offline_class_setup_environment():
    """Protect unittest setUpClass, which runs before function fixtures."""
    from pathlib import Path
    from sylph_tr.runtime.api import server
    root=Path(__file__).resolve().parents[1]
    original=server._load_env_file
    baseline=dict(os.environ)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv('SYLPH_TR_PAPER_RAG_ENABLED', '0')
        for key in ('SYLPH_TR_RAG_RELEASE','SYLPH_TR_PUBLIC_RAG_CATALOG','SYLPH_TR_PUBLIC_RAG_MANIFEST','SYLPH_TR_ENV_FILE'):
            patch.setenv(key,'')
        def load(path):
            if path.resolve() not in {(root/'.env').resolve(),(root/'.env.local').resolve()}:
                original(path)
        patch.setattr(server,'_load_env_file',load)
        yield
    os.environ.clear()
    os.environ.update(baseline)


@pytest.fixture(autouse=True)
def isolated_deployment_environment(monkeypatch):
    """Offline fixtures do not inherit personal deployment files or mutations.

    Tests of deployment loading can explicitly invoke the saved loader with
    their temporary files. Neural resource paths remain available to the
    separately selected vector group; no engine/proof result is replaced here.
    """
    from sylph_tr.runtime.api import server
    baseline = dict(os.environ)
    monkeypatch.setenv('SYLPH_TR_PAPER_RAG_ENABLED', '0')
    original_loader = server._load_env_file
    root = server.Path(__file__).resolve().parents[1]
    for key in ('SYLPH_TR_RAG_RELEASE', 'SYLPH_TR_PUBLIC_RAG_CATALOG', 'SYLPH_TR_PUBLIC_RAG_MANIFEST', 'SYLPH_TR_ENV_FILE'):
        monkeypatch.setenv(key, '')
    def isolated_loader(path):
        if path.resolve() not in {(root / '.env').resolve(), (root / '.env.local').resolve()}:
            original_loader(path)
    monkeypatch.setattr(server, '_load_env_file', isolated_loader)
    monkeypatch.setenv('PYTHONUTF8', '1')
    monkeypatch.setenv('PYTHONIOENCODING', 'utf-8')
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(baseline)


@pytest.fixture(scope='session')
def prepared_development_lean(tmp_path_factory):
    """Compile common real dependencies once, outside per-candidate deadlines."""
    import os
    from pathlib import Path
    import subprocess
    import sys
    root = Path(__file__).resolve().parents[1]
    output = tmp_path_factory.mktemp('lean-preparation')
    # 13 dependency modules + 12 fixed theorem suites, each still bounded at
    # 60 s. This setup budget is separate from unchanged candidate deadlines.
    result = subprocess.run([sys.executable, str(root/'tools/evaluation/run_lean_block_bridge.py'),
        '--prepare-only', '--output-root', str(output)], cwd=root, capture_output=True,
        text=True, encoding='utf-8', timeout=25*60,
        env={**os.environ, 'PYTHONPATH':str(root/'src'), 'PYTHONIOENCODING':'utf-8'})
    (output/'preparation.stdout').write_text(result.stdout,encoding='utf-8')
    (output/'preparation.stderr').write_text(result.stderr,encoding='utf-8')
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.strip().splitlines()[-1]


@pytest.fixture(autouse=True)
def real_development_dependencies(request, monkeypatch):
    modules = {'test_encrypted_state_bridge', 'test_encrypted_surface_trace', 'test_lean_block_export',
               'test_lean_machine_segments', 'test_lean_state_routes', 'test_lean_transcript_blocks'}
    if request.node.get_closest_marker('real_lean') and request.module.__name__.rsplit('.',1)[-1] in modules:
        monkeypatch.setenv('SYLPH_TR_LEAN_DEVELOPMENT_BUILD', request.getfixturevalue('prepared_development_lean'))


@pytest.fixture(autouse=True)
def synthetic_canonical_transport(request, monkeypatch):
    if any(request.node.get_closest_marker(name) is not None for name in ("real_lean", "kernel_transport_boundary")):
        return
    from kernel_double import SyntheticKernel
    from sylph_tr.verification import canonical_kernel_bridge
    from sylph_tr.acceptance import strict_verdict
    from sylph_tr.generation import online_constraint_engine
    monkeypatch.setattr(canonical_kernel_bridge, "discover_canonical_kernel", lambda: SyntheticKernel())
    actual_authority_check = strict_verdict._require_real_kernel_authority

    def synthetic_authority_boundary(report):
        if report.get("kernel_authority") != "test_double":
            return actual_authority_check(report)
        assert report["kernel_execution"]["execution"]["kernel_process_calls"] == 0

    monkeypatch.setattr(strict_verdict, "_require_real_kernel_authority", synthetic_authority_boundary)
    # Stable-certificate contents are still independently rechecked. This
    # replaces only the external Lean execution authority for offline branch
    # control-flow tests; dedicated boundary tests leave it intact.
    monkeypatch.setattr(online_constraint_engine, "_require_real_certificate_authority", lambda *_: True)
