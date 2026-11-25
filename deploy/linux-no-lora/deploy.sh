#!/usr/bin/env bash
set -euo pipefail
task_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$task_root"
action="${1:-deploy}"
if (($#)); then shift; fi
case "$action" in
  deploy) bash deploy/linux-no-lora/install.sh; exec .venv-vector/bin/python deploy/linux-no-lora/manage.py start "$@" ;;
  install) exec bash deploy/linux-no-lora/install.sh "$@" ;;
  start|stop|status|check|configure) exec .venv-vector/bin/python deploy/linux-no-lora/manage.py "$action" "$@" ;;
  verify) exec python3 deploy/linux-no-lora/verify_bundle.py ;;
  rag-plan) exec .venv-vector/bin/python deploy/linux4090/prepare_rag.py --plan ;;
  paper-rag) exec .venv-vector/bin/python deploy/linux4090/prepare_paper_rag.py "$@" ;;
  *) echo 'Usage: bash deploy/linux-no-lora/deploy.sh [deploy|install|start|stop|status|check|configure|verify|rag-plan|paper-rag]' >&2; exit 2 ;;
esac
