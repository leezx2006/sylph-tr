#!/usr/bin/env bash
set -euo pipefail
task_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$task_root"
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Requires Linux x86_64 (recommended Ubuntu 24.04).' >&2; exit 2; }
command -v nvidia-smi >/dev/null || { echo 'The rented instance must expose an NVIDIA GPU and a working host driver.' >&2; exit 2; }
nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv
if [[ "${EUID}" -eq 0 ]]; then task_sudo=(); else task_sudo=(sudo); fi
"${task_sudo[@]}" apt-get update
"${task_sudo[@]}" apt-get install -y python3.12 python3.12-venv ca-certificates curl xz-utils zstd unzip graphviz libgmp10 libtinfo6 libgomp1 libstdc++6
python3.12 deploy/linux4090/verify_bundle.py
task_state="$task_root/.local/server-deployment"
mkdir -p "$task_state/tools" "$task_state/logs"
chmod 700 "$task_state"
export TMPDIR="$(mktemp -d /tmp/sylph-tr-install.XXXXXXXX)"
export TEMP="$TMPDIR" TMP="$TMPDIR"
export OPENBLAS_NUM_THREADS=2 OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 NUMEXPR_NUM_THREADS=2
export TOKENIZERS_PARALLELISM=false
task_node_version=24.19.0
task_node_archive="node-v${task_node_version}-linux-x64.tar.xz"
task_node_root="$task_state/tools/node-v${task_node_version}-linux-x64"
if [[ ! -f "$task_node_root/.complete" || ! -x "$task_node_root/bin/node" ]]; then
  curl --fail --location --retry 5 "https://nodejs.org/dist/v${task_node_version}/${task_node_archive}" -o "$TMPDIR/$task_node_archive"
  curl --fail --location --retry 5 "https://nodejs.org/dist/v${task_node_version}/SHASUMS256.txt" -o "$TMPDIR/SHASUMS256.txt"
  (cd "$TMPDIR"; awk -v target="$task_node_archive" '$2 == target {print; found=1} END {if (!found) exit 1}' SHASUMS256.txt | sha256sum --check -)
  tar -xJf "$TMPDIR/$task_node_archive" -C "$task_state/tools"
  "$task_node_root/bin/node" --version
  touch "$task_node_root/.complete"
fi
export PATH="$task_node_root/bin:$task_state/tools/pnpm/bin:$task_state/tools/toolchains/bin:$PATH"
if [[ ! -x "$task_state/tools/pnpm/bin/pnpm" ]]; then
  npm install --global --prefix "$task_state/tools/pnpm" --ignore-scripts --no-audit --no-fund pnpm@11.19.0
fi
python3.12 deploy/linux4090/install_toolchains.py
if [[ ! -x .venv-vector/bin/python ]]; then python3.12 -m venv .venv-vector; fi
if [[ ! -x .venv-lora/bin/python ]]; then python3.12 -m venv .venv-lora; fi
.venv-vector/bin/python -m pip install -c constraints/core.txt -c constraints/vector.txt -e '.[vector]'
.venv-vector/bin/python -m pip check
.venv-lora/bin/python -m pip install torch==2.9.1 --index-url https://download.pytorch.org/whl/cu126
.venv-lora/bin/python -m pip install -c constraints/core.txt -r constraints/lora-v7.txt -e .
.venv-lora/bin/python -m pip check
.venv-lora/bin/python -c 'import torch; assert torch.cuda.is_available(), "CUDA is unavailable"; assert torch.cuda.is_bf16_supported(), "BF16 is unavailable"; a=torch.ones((16,16),device="cuda",dtype=torch.bfloat16); assert (a@a).shape==(16,16); print("CUDA/BF16 matrix check passed:",torch.cuda.get_device_name(0))'
(cd formal; lake build)
(cd apps/benchmark-web; pnpm install --frozen-lockfile; SYLPH_TR_DEPLOY_TARGET=node NODE_OPTIONS=--max-old-space-size=6144 pnpm run build)
HF_HUB_OFFLINE=1 .venv-vector/bin/python deploy/linux4090/prepare_rag.py
.venv-vector/bin/python deploy/linux4090/prepare_paper_rag.py
.venv-vector/bin/python deploy/linux4090/manage.py configure
.venv-vector/bin/python deploy/linux4090/manage.py check --offline
echo 'Installation complete. Start: bash deploy/linux4090/deploy.sh start'
