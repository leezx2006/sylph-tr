"""Package plans and local RAG references, then run the step-450 V8 adapter."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KEYS = ("requirement_semantic_plan", "semantic_action_plan", "rag_context")
CONTEXT_LIMIT = 16384
# The four manual fragments used by the step-450 AutoSM development runs.
MANUAL_DIR = "knowledge_base/protocol_census/sources/tamarin-prover-official/manual/code"
MANUAL = (
    ("public network input/output", "ChannelExample.spthy", "rule I_1:",
     r"receive|send|return|reply|forward|push|network"),
    ("local linear state", "FirstTimeUser.spthy", "rule I_1:",
     r"state|retain|stored|pending|match|install|session"),
    ("long-term public-key registration", "auth-signing-simple.spthy", "rule Register_pk:",
     r"signat|public[ _]key|private[ _]key|pub\(|pks|certificate|encrypt_registered"),
    ("symmetric encryption syntax", "FirstTimeUser.spthy", "builtins: symmetric-encryption",
     r"\bsymmetric\b|senc|ticket|master[ _]key"),
)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_result(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(text.encode("utf-8"))
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def check_plans(requirements, actions):
    if not isinstance(requirements, dict) or not isinstance(actions, dict):
        raise ValueError("both plans must be JSON objects")
    protocol = requirements.get("protocol_id")
    if not isinstance(protocol, str) or not protocol.strip() or protocol != actions.get("protocol_id"):
        raise ValueError("the two protocol_id fields must identify the same protocol")
    steps = actions.get("steps")
    if not isinstance(steps, list) or not steps or not all(isinstance(s, dict) for s in steps):
        raise ValueError("semantic_action_plan.steps must contain action objects")


def retrieve(index: Path, actions: dict):
    if not index.is_file():
        raise ValueError("RAG index missing; materialize knowledge_base/active with git lfs pull")
    steps = json.dumps(actions["steps"], ensure_ascii=False)
    references = []
    with closing(sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        for task, filename, title, pattern in MANUAL:
            if not re.search(pattern, steps, re.I):
                continue
            row = db.execute(
                "SELECT chunk_id, text FROM chunks WHERE source_path=? AND title=? ORDER BY chunk_id LIMIT 1",
                (f"{MANUAL_DIR}/{filename}", title),
            ).fetchone()
            if row is None:
                raise ValueError(f"RAG index lacks the registered fragment {filename} / {title}")
            excerpt = re.split(r"//|/\*", row[1], maxsplit=1)[0].strip()
            references.append({"kind": "tamarin_reference", "reference": {
                "description": task, "code": excerpt, "chunk_id": row[0]}})
    return {"schema_version": "sylph-tr.rag-code-generation/1.0",
            "authority": "untrusted_reference_only", "references": references}


def validate_request(request):
    if not isinstance(request, dict) or set(request).difference({"max_new_tokens"}) != set(KEYS):
        raise ValueError("the request must contain both plans and rag_context")
    check_plans(request[KEYS[0]], request[KEYS[1]])
    context = request[KEYS[2]]
    if not isinstance(context, dict) or context.get("authority") != "untrusted_reference_only":
        raise ValueError("rag_context.authority must be untrusted_reference_only")
    if not isinstance(context.get("references"), list):
        raise ValueError("rag_context.references must be an array")
    if "max_new_tokens" in request and (type(request["max_new_tokens"]) is not int
                                        or not 1 <= request["max_new_tokens"] <= 8192):
        raise ValueError("max_new_tokens must be an integer in the range 1..8192")


def _file_identity(path: Path, record: dict):
    if not path.is_file() or path.stat().st_size != record["bytes"]:
        raise ValueError(f"missing or incorrect file length: {path.name}")
    h = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    if h.hexdigest() != record["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {path.name}")


def verify_files(base: Path, adapter: Path):
    manifest = read_json(HERE / "model_manifest.json")
    record = manifest["adapter_config"]
    config = read_json(adapter / record["path"])
    raw = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if hashlib.sha256(raw).hexdigest() != record["canonical_sha256"]:
        raise ValueError("adapter_config.json differs from the release configuration")
    weight = manifest["adapter_weights"]
    _file_identity(adapter / weight["path"], weight)
    for file in manifest["base_files"]:
        _file_identity(base / file["path"], file)


def gpu_dependencies():
    import torch
    import accelerate
    import bitsandbytes
    import peft
    import transformers

    if not torch.cuda.is_available():
        raise ValueError("V8 NF4 inference requires a CUDA-enabled PyTorch runtime and GPU")
    return {"gpu": torch.cuda.get_device_name(0), "torch": torch.__version__,
            "transformers": transformers.__version__, "peft": peft.__version__,
            "accelerate": accelerate.__version__, "bitsandbytes": bitsandbytes.__version__}


def generate(request: dict, base: Path, adapter: Path, budget: int | None):
    validate_request(request)
    if budget is None:
        budget = request.get("max_new_tokens", 5120)
    if not 1 <= budget <= 8192:
        raise ValueError("max-new-tokens must be in the range 1..8192")
    gpu_dependencies()
    verify_files(base, adapter)
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    tokenizer = AutoTokenizer.from_pretrained(base, local_files_only=True)
    # Preserve the field order and JSON serialization of the recorded GPU entry point.
    payload = json.dumps({key: request[key] for key in KEYS}, ensure_ascii=False, separators=(",", ":"))
    messages = [{"role": "system", "content": (HERE / "system.txt").read_text(encoding="utf-8")},
                {"role": "user", "content": payload}]
    ids = tokenizer.apply_chat_template(messages, tokenize=True, add_generation_prompt=True,
                                        return_tensors="pt").to("cuda")
    size = ids.shape[1]
    if size + budget > CONTEXT_LIMIT:
        raise ValueError(f"{size} input plus {budget} output tokens exceed the {CONTEXT_LIMIT}-token limit")
    quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                               bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.float16)
    base_model = AutoModelForCausalLM.from_pretrained(
        base, local_files_only=True, device_map={"": 0}, dtype=torch.float16,
        attn_implementation="sdpa", quantization_config=quant)
    model = PeftModel.from_pretrained(base_model, str(adapter), adapter_name="v8_step450",
                                      local_files_only=True).eval()
    with torch.inference_mode():
        output = model.generate(
            input_ids=ids, attention_mask=torch.ones_like(ids), do_sample=False, num_beams=1,
            use_cache=True, max_new_tokens=budget, logits_to_keep=1,
            pad_token_id=tokenizer.eos_token_id, eos_token_id=tokenizer.eos_token_id)[0, size:]
    reason = "stop" if len(output) and output[-1].item() == tokenizer.eos_token_id else "length"
    return tokenizer.decode(output, skip_special_tokens=True), {
        "model": "sylph-v8-step450", "input_tokens": size, "output_tokens": len(output), "finish_reason": reason}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    pack = commands.add_parser("pack", help="assemble a three-input request on a machine with the plans")
    pack.add_argument("--requirements", required=True, type=Path)
    pack.add_argument("--actions", required=True, type=Path)
    source = pack.add_mutually_exclusive_group(required=True)
    source.add_argument("--index", type=Path, help="local Tamarin RAG SQLite index")
    source.add_argument("--rag", type=Path, help="previously prepared, advisory rag_context JSON")
    pack.add_argument("--out", required=True, type=Path)
    check = commands.add_parser("check", help="hash the base, tokenizer and V8 adapter")
    check.add_argument("--cuda", action="store_true", help="also require CUDA and import inference dependencies")
    run = commands.add_parser("generate", help="perform local GPU generation")
    run.add_argument("--request", type=Path, required=True)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--max-new-tokens", type=int, help="override the request budget (default 5120)")
    for cmd in [check, run]:
        cmd.add_argument("--base", type=Path, required=True)
        cmd.add_argument("--adapter", type=Path, default=ROOT / ".local/models/v8")
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            requirements, actions = read_json(args.requirements), read_json(args.actions)
            check_plans(requirements, actions)
            rag = retrieve(args.index, actions) if args.index else read_json(args.rag)
            request = dict(zip(KEYS, [requirements, actions, rag]))
            validate_request(request)
            write_result(args.out, json.dumps(request, ensure_ascii=False, indent=2) + "\n")
            print(json.dumps({"protocol": requirements["protocol_id"], "references": len(rag["references"])}))
        elif args.command == "check":
            verify_files(args.base, args.adapter)
            status = {"files_verified": True}
            if args.cuda:
                status.update(gpu_dependencies())
            print(json.dumps(status))
        else:
            source, stats = generate(read_json(args.request), args.base, args.adapter, args.max_new_tokens)
            write_result(args.out, source)
            print(json.dumps(stats))
            if stats["finish_reason"] == "length":
                return 3
        return 0
    except (OSError, ImportError, ValueError, sqlite3.Error, RuntimeError) as exc:
        print(f"V8: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
