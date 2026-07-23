#!/usr/bin/env bash
set -euo pipefail

version="1.12.0"
archive="tamarin-prover-${version}-linux64-ubuntu.tar.gz"
download_url="https://github.com/tamarin-prover/tamarin-prover/releases/download/${version}/${archive}"
expected_sha256="201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6"
download_dir="/tmp/tamarin-setup"
install_dir="${HOME}/.local/opt/tamarin-${version}"

for required_command in curl sha256sum tar find dot; do
  if ! command -v "${required_command}" >/dev/null 2>&1; then
    echo "Missing required command: ${required_command}" >&2
    exit 1
  fi
done

mkdir -p "${download_dir}" "${install_dir}" "${HOME}/.local/bin"
cd "${download_dir}"

echo "[1/5] Downloading official Tamarin ${version} archive"
curl -fL \
  --retry 10 \
  --retry-delay 3 \
  --retry-all-errors \
  --continue-at - \
  "${download_url}" \
  --output "${archive}"

echo "[2/5] Verifying SHA-256"
printf '%s  %s\n' "${expected_sha256}" "${archive}" | sha256sum --check -

echo "[3/5] Extracting"
tar -xzf "${archive}" -C "${install_dir}"

echo "[4/5] Creating user-local command"
tamarin_binary="$(find "${install_dir}" -type f -name tamarin-prover -print -quit)"
if [[ -z "${tamarin_binary}" ]]; then
  echo "tamarin-prover executable was not found after extraction" >&2
  exit 1
fi
chmod u+x "${tamarin_binary}"
ln -sfn "${tamarin_binary}" "${HOME}/.local/bin/tamarin-prover"

path_line='export PATH="$HOME/.local/bin:$PATH"'
grep -qxF "${path_line}" "${HOME}/.profile" || printf '\n%s\n' "${path_line}" >> "${HOME}/.profile"

echo "[5/5] Verifying executables"
"${HOME}/.local/bin/tamarin-prover" --version
maude --version 2>&1 | head -5 || true
dot -V
echo "TAMARIN_INSTALL_COMPLETE"
