"""Production generation function with lightweight library substitutes only."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from contextlib import nullcontext
import pytest

from sylph_tr.training import local_lora_worker
from sylph_tr.runtime.providers import local_lora_provider


def test_production_generate_reuses_only_weights_and_starts_fresh_dynamic_cache(tmp_path, monkeypatch):
    (tmp_path / 'adapter_model.safetensors').write_bytes(b'not-model-weights')
    (tmp_path / 'config.json').write_text('{"max_position_embeddings":16384}')
    calls, loads, tokenizations = [], [], []
    class Tensor:
        shape = (1, 2)
        def to(self, _): return self
    class Tokens:
        def __getitem__(self, _): return [1, 2, 3]
    tokenizer = SimpleNamespace(eos_token_id=0,
        apply_chat_template=lambda messages, **kw: (tokenizations.append(messages) or Tensor()),
        decode=lambda tokens, **kw: 'fixture-candidate')
    class Model:
        config = SimpleNamespace(use_cache=False)
        def eval(self): pass
        def generate(self, **kw):
            calls.append(kw)
            return Tokens()
    model = Model()
    def load(*args, **kw): loads.append(kw); return model
    monkeypatch.setitem(sys.modules, 'torch', SimpleNamespace(float32='float32',
        bfloat16='bfloat16', set_num_threads=lambda _: None, inference_mode=nullcontext,
        ones_like=lambda ids: ids))
    monkeypatch.setitem(sys.modules, 'transformers', SimpleNamespace(
        AutoModelForCausalLM=SimpleNamespace(from_pretrained=load),
        AutoTokenizer=SimpleNamespace(from_pretrained=lambda *a, **kw: tokenizer),
        BitsAndBytesConfig=lambda **kw: kw, set_seed=lambda _: None))
    monkeypatch.setitem(sys.modules, 'peft', SimpleNamespace(
        PeftModel=SimpleNamespace(from_pretrained=lambda value, *a, **kw: value)))
    packet = {'base_model': str(tmp_path), 'adapter': str(tmp_path), 'messages': ['first'],
              'max_new_tokens': 4, 'execution_profile': 'cpu_nf4', 'cpu_threads': 2}
    one, loaded = local_lora_worker.generate(packet)
    packet = {**packet, 'messages': ['second']}
    two, loaded_again = local_lora_worker.generate(packet, loaded)
    assert len(loads) == 1 and loaded_again == loaded
    assert tokenizations == [['first'], ['second']]
    assert calls[0]['input_ids'] is not calls[1]['input_ids']
    assert all(row['past_key_values'] is None and row['cache_implementation'] == 'dynamic' for row in calls)
    assert two['load_seconds'] == 0 and two['adapter_loaded']
    assert one['usage']['output_tokens'] == two['usage']['output_tokens'] == 3


@pytest.mark.parametrize('profile,limits,error', [
    ('cuda_nf4_bf16', {'memory_limit_mb': 4096, 'idle_seconds': 60, 'max_pending': 1, 'max_requests': 16}, 'cuda_memory'),
    ('cpu_nf4', {'memory_limit_mb': True, 'idle_seconds': 60, 'max_pending': 1, 'max_requests': 16}, 'limits'),
    ('cpu_nf4', {'memory_limit_mb': 4096, 'idle_seconds': 0, 'max_pending': 1, 'max_requests': 16}, 'limits'),
    ('cpu_nf4', {}, 'limits')])
def test_invalid_resident_configuration_is_rejected_without_loading(tmp_path, monkeypatch, profile, limits, error):
    config = {'schema_version': 'sylph-tr.local-lora-runtime/1', 'enabled': True,
        'python_executable': sys.executable, 'base_model': str(tmp_path), 'base_manifest': str(tmp_path),
        'artifacts': str(tmp_path), 'execution_profile': profile,
        'worker_mode': 'resident', 'resident_worker': limits}
    path = tmp_path / 'config.json'
    path.write_text(json.dumps(config))
    monkeypatch.setenv('SYLPH_TR_LORA_CONFIG', str(path))
    with pytest.raises(ValueError, match=error): local_lora_provider.load_runtime_config(tmp_path)


@pytest.mark.parametrize('mode', [[], {}, True, 4])
def test_invalid_worker_mode_types_have_explicit_configuration_diagnostic(tmp_path, monkeypatch, mode):
    config = {'schema_version': 'sylph-tr.local-lora-runtime/1', 'enabled': True,
        'python_executable': sys.executable, 'base_model': str(tmp_path), 'base_manifest': str(tmp_path),
        'artifacts': str(tmp_path), 'execution_profile': 'cpu_nf4', 'worker_mode': mode}
    path = tmp_path / 'config.json'
    path.write_text(json.dumps(config))
    monkeypatch.setenv('SYLPH_TR_LORA_CONFIG', str(path))
    with pytest.raises(ValueError, match='invalid_worker_mode'):
        local_lora_provider.load_runtime_config(tmp_path)
