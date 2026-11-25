"""Owned offline inference worker; CPU deployment is distinct from V7 CUDA."""
import json
import os
from pathlib import Path
import sys
import time


def generate(packet, loaded=None):
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", HF_DATASETS_OFFLINE="1")
    base, adapter = Path(packet["base_model"]), Path(packet["adapter"])
    if not base.is_dir() or not (adapter / "adapter_model.safetensors").is_file():
        raise ValueError("Only installed local safetensors artifacts may be loaded")
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, set_seed
    from peft import PeftModel
    profile = packet.get("execution_profile", "cuda_nf4_bf16")
    if profile not in {"cuda_nf4_bf16", "cpu_nf4"}:
        raise ValueError("Unknown local inference profile")
    cpu = profile == "cpu_nf4"
    if not cpu and (not torch.cuda.is_available() or not torch.cuda.is_bf16_supported()):
        raise RuntimeError("V7 historical inference requires a validated CUDA/BF16 runtime")
    if cpu:
        threads = packet.get("cpu_threads", 8)
        if type(threads) is not int or not 1 <= threads <= 32:
            raise ValueError("Invalid CPU thread budget")
        torch.set_num_threads(threads)
    device = "cpu" if cpu else "cuda"
    compute_dtype = torch.float32 if cpu else torch.bfloat16
    set_seed(42)
    tokenizer = (loaded[0] if loaded is not None else
        AutoTokenizer.from_pretrained(str(base), local_files_only=True, trust_remote_code=False))
    budget = packet["max_new_tokens"]
    context = json.loads((base / "config.json").read_text(encoding="utf-8"))["max_position_embeddings"]
    # The worker is launched with -I; load the adjacent stdlib-only helper explicitly.
    import importlib.util
    spec = importlib.util.spec_from_file_location('sylph_code_prompt_worker', Path(__file__).with_name('code_prompt.py'))
    helper = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = helper
    spec.loader.exec_module(helper)
    actual_messages = packet['messages']
    delivery = None
    if packet.get('prompt_contract') == helper.VERSION:
        actual_messages, delivery = helper.fit_prompt(packet['messages'], tokenizer,
            output_budget=budget, context_limit=context)
    ids = tokenizer.apply_chat_template(actual_messages, tokenize=True,
        add_generation_prompt=True, return_tensors="pt")
    if ids.shape[1] + budget > min(16384, context):
        raise ValueError("Input plus output exceeds the V7 context budget; truncation is forbidden")
    print(json.dumps({"stage": "reusing_base" if loaded is not None else "loading_base", "execution_profile": profile,
                      "input_tokens": ids.shape[1], "max_new_tokens": budget}), file=sys.stderr, flush=True)
    quantization = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=compute_dtype)
    load_started = time.monotonic()
    if loaded is None:
        model = AutoModelForCausalLM.from_pretrained(str(base), local_files_only=True, trust_remote_code=False,
            use_safetensors=True, quantization_config=quantization, device_map={"": "cpu" if cpu else 0}, dtype=compute_dtype,
            attn_implementation="sdpa")
        model = PeftModel.from_pretrained(model, str(adapter), local_files_only=True,
                                         is_trainable=False, use_safetensors=True)
    else:
        model = loaded[1]
    model.eval()
    model.config.use_cache = True
    ids = ids.to(device)
    load_seconds = time.monotonic() - load_started if loaded is None else 0.0
    print(json.dumps({"stage": "adapter_loaded", "execution_profile": profile,
                      "device": device, "load_seconds": load_seconds}), file=sys.stderr, flush=True)
    started = time.monotonic()
    with torch.inference_mode():
        result = model.generate(input_ids=ids, attention_mask=torch.ones_like(ids), do_sample=False,
                                max_new_tokens=budget, pad_token_id=tokenizer.eos_token_id,
                                past_key_values=None, cache_implementation='dynamic')
    generated = result[0, ids.shape[1]:]
    text = tokenizer.decode(generated, skip_special_tokens=True)
    reply = {"candidate": text, "execution_profile": profile, "adapter_loaded": True,
        "actual_messages": actual_messages, "prompt_delivery": delivery,
        "device": device, "compute_dtype": str(compute_dtype), "load_seconds": load_seconds,
        "historical_execution_profile": not cpu, "usage": {"input_tokens": ids.shape[1],
        "output_tokens": len(generated), "hit_token_limit": len(generated) >= budget,
        "generation_seconds": time.monotonic() - started, "token_counter": "local_tokenizer"}}
    return reply, (tokenizer, model)


def main():
    if sys.argv[1:] != ['--serve']:
        reply, _ = generate(json.load(sys.stdin))
        print(json.dumps(reply))
        return
    loaded = identity = resource_key = None
    while True:
        raw = sys.stdin.buffer.readline(2_000_001)
        if not raw:
            return
        if len(raw) > 2_000_000 or not raw.endswith(b'\n'):
            raise ValueError('Invalid resident request framing')
        envelope = json.loads(raw)
        if set(envelope) != {'request_id', 'identity', 'packet'}:
            raise ValueError('Invalid resident request envelope')
        if identity is not None and identity != envelope['identity']:
            raise ValueError('Resource identity changed without process replacement')
        packet_key = tuple(envelope['packet'].get(name) for name in
                           ('base_model', 'adapter', 'execution_profile', 'cpu_threads'))
        if resource_key is not None and resource_key != packet_key:
            raise ValueError('Worker resources changed under an unchanged identity')
        resource_key = packet_key
        identity = envelope['identity']
        reply, loaded = generate(envelope['packet'], loaded)
        print(json.dumps({'request_id': envelope['request_id'], 'identity': identity,
                          'result': reply}), flush=True)
        # Retain only weights/tokenizer across requests, never prompt/KV/output.
        del raw, envelope, reply


if __name__ == "__main__":
    main()
