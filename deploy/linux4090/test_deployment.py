"""Small deployment boundary tests; no services, model calls or credentials."""
import importlib.util
import gzip
import io
import json
import hashlib
from pathlib import Path
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT))


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DeploymentTests(unittest.TestCase):
    def paper_fixture(self, root):
        from tests.fixtures.paper_mechanisms import CHALLENGE, licensed
        from sylph_tr.rag.paper_mechanisms import build_paper_mechanisms
        licensed(root, {'challenge.spthy': CHALLENGE})
        build_paper_mechanisms(root=root, collection=root / 'collection', output=root / 'mechanisms')
        seed = {'schema_version': 'sylph-tr.deployment-paper-seed/1'}
        for key, directory in [('collection', 'collection'), ('mechanisms', 'mechanisms')]:
            seed[key] = {'index': directory,
                         'manifest_sha256': hashlib.sha256((root / directory / 'manifest.json').read_bytes()).hexdigest()}
        target = root / '.local/deployment-rag/paper-seed.json'
        target.parent.mkdir(parents=True)
        target.write_text(json.dumps(seed))

    def test_paper_default_runs_real_sparse_query_without_native_encoder(self):
        service = load('prepare_paper_rag')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.paper_fixture(root)
            with patch('sylph_tr.rag.paper_neural.build_paper_neural', side_effect=AssertionError('unexpected encoding')):
                result = service.prepare(root)
            self.assertEqual(result['retrieval_mode'], 'bm25_only')
            self.assertGreater(result['packed'], 0)
            config = json.loads((root / result['config']).read_text())
            self.assertNotIn('neural', config)
            manager = load('manage')
            self.assertEqual(manager.selected_paper_config(root, root / '.local/server-deployment'), root / result['config'])
            with (root / result['config']).open('ab') as stream:
                stream.write(b' ')
            with self.assertRaisesRegex(ValueError, 'identity mismatch'):
                manager.selected_paper_config(root, root / '.local/server-deployment')

    def test_mechanism_profile_uses_real_dependency_closure(self):
        service = load('prepare_paper_rag')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.paper_fixture(root)
            # Diagnostics may rank unresolved candidates too. Deployment probes
            # must exercise eligible complete closures, as the host path does.
            with patch('sylph_tr.rag.paper_reference_runtime.PaperReferenceIndex.diagnostic',
                       side_effect=AssertionError('unfiltered diagnostic is not a readiness probe')):
                result = service.prepare(root, context_unit='mechanism')
            self.assertEqual(result['context_unit'], 'mechanism')
            self.assertGreater(result['packed'], 0)
            self.assertEqual(result['authority'], 'explanation_only')

    def test_failed_paper_probe_keeps_previous_pointer(self):
        service = load('prepare_paper_rag')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.paper_fixture(root)
            service.prepare(root)
            pointer = root / '.local/server-deployment/paper-rag-pointer.json'
            before = pointer.read_bytes()
            with patch.object(service, 'probe', side_effect=ValueError('deliberate probe failure')):
                with self.assertRaisesRegex(ValueError, 'probe failure'):
                    service.prepare(root, context_unit='mechanism')
            self.assertEqual(pointer.read_bytes(), before)

    def test_changed_paper_seed_is_rejected_before_publishing(self):
        service = load('prepare_paper_rag')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.paper_fixture(root)
            service.prepare(root)
            pointer = root / '.local/server-deployment/paper-rag-pointer.json'
            before = pointer.read_bytes()
            with (root / 'collection/manifest.json').open('ab') as stream:
                stream.write(b' ')
            with self.assertRaisesRegex(ValueError, 'manifest mismatch'):
                service.prepare(root)
            self.assertEqual(pointer.read_bytes(), before)

    def test_paper_neural_plan_neither_encodes_nor_publishes(self):
        service = load('prepare_paper_rag')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.paper_fixture(root)
            result = service.prepare(root, mode='hybrid', plan=True)
            self.assertTrue(result['native_paper_encoding_required'])
            self.assertFalse((root / '.local/server-deployment').exists())
            with self.assertRaises(FileNotFoundError):
                service.prepare(root, mode='hybrid')
            self.assertFalse((root / '.local/server-deployment/paper-rag-pointer.json').exists())

    def test_paper_config_rejects_escaping_and_absolute_paths(self):
        service = load('prepare_paper_rag')
        manager = load('manage')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / '.local/server-deployment'
            state.mkdir(parents=True)
            for path in ('../outside', '/tmp/outside', 'C:/outside', 'a\\b', '.local//bad'):
                with self.subTest(path=path):
                    with self.assertRaises(ValueError):
                        service.confined(root, path)
                    (state / 'paper-rag-pointer.json').write_text(json.dumps({'config': path, 'sha256': '0' * 64}))
                    with self.assertRaises(ValueError):
                        manager.selected_paper_config(root, state)

    def test_native_rag_cohort_keeps_encoder_under_its_own_data_root(self):
        service = load('prepare_rag')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'seed'
            source.mkdir()
            data = b'immutable static input'
            (source / 'input').write_bytes(data)
            (root / 'public').write_bytes(b'public')
            manifest = {'release_sha256': 'old', 'paths': {'data_root': 'seed', 'model_cache': 'seed/encoder-cache'},
                        'artifacts': {'input': {'path': 'seed/input', 'sha256': hashlib.sha256(data).hexdigest()},
                                      'public': {'path': 'public', 'sha256': hashlib.sha256(b'public').hexdigest()}}}
            body = service.relocate_data(root, manifest, source, root / 'native/data')
            self.assertEqual(body['paths']['model_cache'], body['paths']['data_root'] + '/encoder-cache')
            self.assertEqual((root / body['artifacts']['input']['path']).read_bytes(), data)
            self.assertEqual(body['artifacts']['public']['path'], 'public')
            self.assertEqual(manifest['paths']['data_root'], 'seed')
            (source / 'input').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'changed while copying'):
                service.relocate_data(root, manifest, source, root / 'native2/data')

    def test_parallel_gzip_is_a_readable_standard_tar_archive(self):
        path = Path(__file__).resolve().parents[2] / 'tools/deployment/build_linux_bundle.py'
        spec = importlib.util.spec_from_file_location('bundle_builder', path)
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        output = io.BytesIO()
        writer = builder.ParallelGzipWriter(output, block_size=1024)
        payload = bytes(range(256)) * 25
        with tarfile.open(fileobj=writer, mode='w|') as archive:
            entry = tarfile.TarInfo('bundle/data')
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
        writer.close()
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(output.getvalue())), mode='r:') as archive:
            self.assertEqual(archive.extractfile('bundle/data').read(), payload)

    def test_configuration_is_portable_and_does_not_replace_secrets(self):
        service = load('manage')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(service, 'ROOT', root), patch.object(service, 'STATE', root / '.local/server-deployment'):
                service.configure()
                token = (root / '.local/console-auth/browser-session-token.txt').read_text()
                service.configure()
                self.assertEqual(token, (root / '.local/console-auth/browser-session-token.txt').read_text())
                runtime = json.loads((root / '.local/lora/runtime.json').read_text())
                self.assertEqual(runtime['execution_profile'], 'cuda_nf4_bf16')
                self.assertEqual(runtime['python_executable'], str(root / '.venv-lora/bin/python'))
                self.assertIn('DEEPSEEK_API_KEY=\n', (root / '.local/server-deployment/provider.env').read_text())

    def test_reused_or_missing_pid_cannot_be_owned(self):
        service = load('manage')
        with patch.object(service, 'process_identity', return_value='new-start'):
            self.assertFalse(service.owned({'pid': 123, 'start_ticks': 'old-start'}))
        with patch.object(service, 'process_identity', return_value=None):
            self.assertFalse(service.owned({'pid': 123, 'start_ticks': None}))

    def test_modified_and_escaping_bundle_entries_are_rejected(self):
        verifier = load('verify_bundle')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / 'BUNDLE-MANIFEST.json'
            manifest.write_text(json.dumps({'files': [{'path': '../outside', 'bytes': 0, 'sha256': '0' * 64}]}))
            with self.assertRaises(ValueError):
                verifier.verify(root)
            (root / 'data').write_bytes(b'changed')
            manifest.write_text(json.dumps({'files': [{'path': 'data', 'bytes': 7, 'sha256': '0' * 64}]}))
            with self.assertRaisesRegex(ValueError, 'hash mismatch'):
                verifier.verify(root)


if __name__ == '__main__':
    unittest.main()
