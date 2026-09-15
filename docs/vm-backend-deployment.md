# VM Backend Deployment

Run the production Sylph-TR API on the Linux VM that owns Tamarin, Maude,
Graphviz, the vector runtime, and the pinned encoder cache. Windows remains the
development and frontend host; it does not need a second Tamarin installation.

Install the system packages first (package names shown for Debian/Ubuntu):

```bash
sudo apt-get update
sudo apt-get install -y python3-venv maude graphviz
```

```bash
cd "$HOME/sylph-tr-runner"
python3 -m venv ~/.venvs/sylph-tr
~/.venvs/sylph-tr/bin/pip install -c constraints/core.txt -c constraints/vector.txt -e '.[vector]'
mkdir -p ~/.config/sylph-tr ~/.local/state/sylph-tr/benchmark-api
cp deploy/systemd/user/backend.env.example ~/.config/sylph-tr/backend.env
# Replace USER in backend.env and set the VM-local Tamarin path, exact Windows
# frontend Origin, and a long random SYLPH_TR_CONSOLE_TOKEN. Keep the committed
# pinned model cache path. A 0.0.0.0 listener fails closed without this token.
cp deploy/systemd/user/sylph-tr-benchmark-api.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now sylph-tr-benchmark-api.service
systemctl --user status sylph-tr-benchmark-api.service
journalctl --user -u sylph-tr-benchmark-api.service -n 100 --no-pager
```

The non-destructive preflight does not call DeepSeek or prove a theory:

```bash
~/.venvs/sylph-tr/bin/python -m sylph_tr benchmark doctor --json \
  --repository-root "$HOME/sylph-tr-runner" \
  --artifacts-dir "$HOME/.local/state/sylph-tr/benchmark-api" \
  --host 0.0.0.0 --port 8788
```

After startup, exercise real HTTP retrieval and a small real-Tamarin check:

```bash
set -a
. ~/.config/sylph-tr/backend.env
set +a
~/.venvs/sylph-tr/bin/python tools/environment/verify_vm_backend.py \
  --base-url http://127.0.0.1:8788 \
  --repository-root "$HOME/sylph-tr-runner"
```

To verify restart recovery, retain the printed `run_id`, restart the service,
and rerun with `--restored-run-id RUN_ID`.

Expose port 8788 only on a trusted network. Set `SYLPH_TR_ALLOWED_ORIGINS` to
the exact Windows frontend origin. Configure the same console token only in
the frontend server process so `/api/sylph` can authenticate to the VM; never
use a `NEXT_PUBLIC_` variable for the token. Public deployments should use an
HTTPS reverse proxy and an authenticated Sites access policy. The proxy rejects
anonymous visitors by default; `SYLPH_TR_PROXY_ALLOW_ANONYMOUS=1` is only for
loopback-only local development. Secrets stay only in the two server environments.

`/api/health` distinguishes `installed`, `configured`, `ready`, and `disabled`.
Legacy capability booleans now represent actual runtime readiness, while the
new `capabilities.readiness` object lists blockers.
