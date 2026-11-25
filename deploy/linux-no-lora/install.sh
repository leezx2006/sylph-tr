#!/usr/bin/env bash
set -euo pipefail
umask 077
task_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$task_root"
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Requires Linux x86_64.' >&2; exit 2; }
source /etc/os-release
[[ "$ID" == ubuntu && ( "$VERSION_ID" == 22.04 || "$VERSION_ID" == 24.04 ) ]] || {
  echo 'This installer supports Ubuntu 22.04/24.04. Other hosts require a reviewed environment.' >&2; exit 2;
}
# Verify before package installation or configuration changes, including on Python 3.10.
python3 deploy/linux-no-lora/verify_bundle.py
task_state="$task_root/.local/server-deployment"
mkdir -p "$task_state/logs" "$task_state/tools"
exec 9>"$task_state/install.lock"
flock -n 9 || { echo 'Another installation is running.' >&2; exit 2; }
task_log="$task_state/logs/install-$(date +%Y%m%d-%H%M%S)-$$.log"
exec > >(tee -a "$task_log") 2>&1
trap 'echo "Installation stopped at line $LINENO; see the install log. Existing data is retained." >&2' ERR
if [[ "$EUID" -eq 0 ]]; then task_sudo=(); else task_sudo=(sudo); fi
"${task_sudo[@]}" apt-get update
"${task_sudo[@]}" apt-get install -y python3-venv ca-certificates curl xz-utils zstd unzip graphviz libgmp10 libtinfo6 libgomp1 libstdc++6
# Use an existing 3.12, or install it in this deployment without replacing system Python.
if command -v python3.12 >/dev/null; then
  task_python="$(command -v python3.12)"
else
  if [[ ! -x "$task_state/tools/bootstrap/bin/python" ]]; then
    python3 -m venv "$task_state/tools/bootstrap"
  fi
  "$task_state/tools/bootstrap/bin/python" -m pip install 'uv==0.9.5'
  export UV_PYTHON_INSTALL_DIR="$task_state/tools/python" UV_CACHE_DIR="$task_state/tools/uv-cache"
  "$task_state/tools/bootstrap/bin/uv" python install 3.12.12
  task_python="$("$task_state/tools/bootstrap/bin/uv" python find --managed-python 3.12.12)"
fi
"$task_python" -c 'import sys; assert sys.version_info[:2] == (3, 12), "Python 3.12 required"'
export TMPDIR="$(mktemp -d /tmp/sylph-tr-install.XXXXXXXX)"
export TEMP="$TMPDIR" TMP="$TMPDIR"
export OPENBLAS_NUM_THREADS=2 OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 NUMEXPR_NUM_THREADS=2 TOKENIZERS_PARALLELISM=false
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
"$task_python" deploy/linux4090/install_toolchains.py
if [[ ! -x .venv-vector/bin/python ]]; then "$task_python" -m venv .venv-vector; fi
.venv-vector/bin/python -c 'import sys; assert sys.version_info[:2] == (3, 12)'
.venv-vector/bin/python -m pip install -c constraints/core.txt -c constraints/vector.txt -e '.[vector]'
.venv-vector/bin/python -m pip check
(cd formal; lake build)
(cd apps/benchmark-web; pnpm install --frozen-lockfile; SYLPH_TR_DEPLOY_TARGET=node NODE_OPTIONS=--max-old-space-size=6144 pnpm run build)
# Existing Windows indices remain immutable. Publish a new Linux encoding cohort.
HF_HUB_OFFLINE=1 .venv-vector/bin/python deploy/linux4090/prepare_rag.py
.venv-vector/bin/python deploy/linux4090/prepare_paper_rag.py
.venv-vector/bin/python deploy/linux-no-lora/manage.py configure
.venv-vector/bin/python deploy/linux-no-lora/manage.py check --offline
echo 'Installed without LoRA, torch, CUDA inference, or paid provider calls.'
echo 'Start: bash deploy/linux-no-lora/deploy.sh start'
