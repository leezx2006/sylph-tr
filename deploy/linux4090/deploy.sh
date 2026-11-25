#!/usr/bin/env bash
set -euo pipefail
task_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$task_root"
action="${1:-deploy}"
if (($#)); then shift; fi
case "$action" in
  deploy) bash deploy/linux4090/install.sh; exec .venv-vector/bin/python deploy/linux4090/manage.py start "$@" ;;
  install) exec bash deploy/linux4090/install.sh "$@" ;;
  start|stop|status|check|configure|smoke) exec .venv-vector/bin/python deploy/linux4090/manage.py "$action" "$@" ;;
  verify) exec python3 deploy/linux4090/verify_bundle.py ;;
  rag) exec .venv-vector/bin/python deploy/linux4090/prepare_paper_rag.py "$@" ;;
  *) echo 'Usage: bash deploy/linux4090/deploy.sh [deploy|install|start|stop|status|check|configure|smoke|verify|rag]' >&2; exit 2 ;;
esac
