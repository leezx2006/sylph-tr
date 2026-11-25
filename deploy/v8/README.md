# V8 LoRA generation

The step-450 adapter generates a candidate Tamarin theory from one reviewed requirement plan, its action plan, and a local retrieval context. Run `pack` where the RAG index lives and `generate` on the CUDA machine. The same two commands also work on a single GPU machine. The web console's `v7_lora` setting selects the separate V7 provider.

## 1. Assemble an input on any machine

Run from the repository root. The example contains the two plans from the project's synthetic subscriber-identity concealment example. The adapter receives their full JSON content, including the ordered actions. For custom inputs, pass the two matching plan files in their place.

```sh
git lfs pull --include="knowledge_base/active/tamarin_rag.sqlite3"
python deploy/v8/run.py pack --requirements examples/lora-v8/requirement_semantic_plan.json --actions examples/lora-v8/semantic_action_plan.json --index knowledge_base/active/tamarin_rag.sqlite3 --out v8-request.json
```

The release bundle already contains the retrieved index file. In that bundle, start with the Python command. Packaging uses Python's standard library and reads the SQLite index in read-only mode. It selects applicable Tamarin manual fragments from four task categories used in the V8 development runs (network I/O, linear state, public-key registration, symmetric encryption). Each included fragment carries its index chunk ID and `untrusted_reference_only` authority. The example selects three fragments. A plan with no matching category produces an empty reference list.

To reproduce the exact references from an earlier run, replace `--index ...` with `--rag my-rag-context.json`. The file is a JSON object containing `"authority": "untrusted_reference_only"` and a `references` array. This also accepts contexts produced on a different machine. Packaging checks input shape and matching protocol IDs. The project's plan review and consistency checks establish separate judgments. The release example retrieves fresh references, so its prompt may differ from historical runs.

## 2. Install the checkpoint and the base model

The single-file project bundle places the adapter at `.local/models/v8/`. For a normal Git checkout, run the following commands from the repository root in a Linux shell. The download contains only the 161,533,192-byte adapter. Its SHA-256 is `4170290029551915bc5e6b3a35b5bc4e7655de8d70ea9107dd2e81d2ac616b18`. [Project release](https://github.com/leezx2006/sylph-tr/releases/tag/v2026.11.25)

```sh
mkdir -p .local/models/v8
gh release download v2026.11.25 --pattern adapter_model.safetensors --dir .local/models/v8
cp deploy/v8/adapter_config.json .local/models/v8/adapter_config.json
```

On a CUDA Linux machine with Python 3.10 or 3.11, create an inference environment. The commands below use the CUDA 12.6 PyTorch build and the library versions recorded for the step-450 training environment. CUDA memory use depends on both input length and output budget.

```sh
python -m venv .venv-v8
. .venv-v8/bin/activate
python -m pip install torch==2.8.0 --index-url https://download.pytorch.org/whl/cu126
python -m pip install -r deploy/v8/requirements.txt
hf download Qwen/Qwen2.5-Coder-7B-Instruct --revision c03e6d358207e414f1eca0bb1891e29f1db0e242 --local-dir .local/models/qwen-coder-7b
python deploy/v8/run.py check --base .local/models/qwen-coder-7b --cuda
```

The separate upstream download supplies the base model and tokenizer. `check` streams and verifies 11 base/tokenizer files totaling 15,242,788,143 bytes against the release manifest, plus the adapter and its normalized PEFT configuration. `--cuda` also checks CUDA visibility and imports the inference libraries. An existing base can be supplied with `--base PATH` and an existing adapter directory with `--adapter PATH`. The deployment revision identifies the downloadable base. The historical trainer's config records that revision as operator supplied. The release preserves the trained adapter tensors and replaces the training machine's absolute base path in its PEFT configuration with the upstream model ID. Qwen publishes the base under Apache-2.0. [Upstream license](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct/blob/c03e6d358207e414f1eca0bb1891e29f1db0e242/LICENSE) · [Project and third-party notices](../../THIRD_PARTY.md)

## 3. Generate and check a candidate

Transfer `v8-request.json` to the GPU host if the input was packaged elsewhere. Generation loads local files, uses the archived task instruction, NF4 with double quantization, FP16 computation and greedy decoding. It processes the JSON fields in requirement-plan, action-plan, then RAG-context order.

```sh
python deploy/v8/run.py generate --base .local/models/qwen-coder-7b --request v8-request.json --max-new-tokens 2048 --out candidate.spthy
tamarin-prover --parse-only candidate.spthy
```

The runner prints input and output token counts and the stopping reason. A 16,384-token context accommodates the prompt and requested output together. Exit status 2 reports a failed input, dependency, checkpoint or runtime check. Exit status 3 preserves a length-limited candidate and reports truncation. The generated file is the model's decoded text. Parsing, plan-fidelity checks and Tamarin property judgments measure separate outcomes. Use the repository workflow for semantic review and proof results.
