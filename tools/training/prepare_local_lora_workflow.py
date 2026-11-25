"""Prepare a public local-LoRA workflow; HTTP execution is explicit and local."""
import argparse
import json
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def workflow_request(request, *, task_mode, max_new_tokens=2048, max_repairs=1):
    if task_mode not in {"synthesize_new", "model_existing"}:
        raise ValueError("Choose the task mode explicitly")
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.runtime.api.server import _make_semantic_action_checkpoint
    from sylph_tr.runtime.providers.local_lora_provider import candidate_options
    from sylph_tr.training.v7 import prepare_candidate_input
    source = request["source_text"].strip()
    material = {**request, "source_text": source}
    prepare_candidate_input(material)
    env = elaborate_requirement_semantic_plan(material["requirement_semantic_plan"], source_text=source)["requirement_environment"]
    return {"workflow_kind": "semantic_action", "natural_language": source,
        "requirement_environment": env, "candidate_requirement_plan": material["requirement_semantic_plan"],
        "semantic_action_checkpoint": _make_semantic_action_checkpoint(material["semantic_action_plan"], env, source_text=source),
        "candidate_generation": candidate_options({"provider": "v7_lora", "max_new_tokens": max_new_tokens,
                                                    "timeout_seconds": 900, "max_repairs": max_repairs}),
        "provider": "codex_app_cli", "model": "planning_not_called_with_checked_checkpoint",
        "task_mode": task_mode, "executable_operator_mode": False,
        "operator_cegis_enabled": False, "text_rag_enabled": True, "retrieval_scope": "public_and_atomic",
        "model_timeout_seconds": 900, "proof_timeout_seconds": 180}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--task-mode", choices=["synthesize_new", "model_existing"], required=True)
    parser.add_argument("--max-new-tokens", type=int, default=2048)
    parser.add_argument("--max-repairs", type=int, default=1)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--api", default="http://127.0.0.1:8788")
    parser.add_argument("--token-file", type=Path, default=ROOT / ".local/console-auth/backend-token.txt")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Use a new output directory; existing evidence is never overwritten")
    url = urlsplit(args.api)
    if url.scheme != "http" or url.hostname not in {"127.0.0.1", "localhost", "::1"} or url.username or url.password:
        parser.error("Only the explicitly authorized local HTTP runtime is supported")
    payload = workflow_request(json.loads(args.request.read_text(encoding="utf-8")),
        task_mode=args.task_mode, max_new_tokens=args.max_new_tokens, max_repairs=args.max_repairs)
    args.output.mkdir(parents=True)
    (args.output / "workflow-request.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    report = {"status": "prepared_not_confirmed", "accepted": False, "user_confirmed": False,
        "preparation_provider_calls": 0, "http_calls": 0, "source_normalization": "trim_outer_whitespace",
        "workflow_execution_usage": "not_observed; inspect the submitted workflow model_call_records",
        "independent_fidelity_and_frozen_host_contract_required": True}
    code = 0
    if args.run:
        token = args.token_file.read_text(encoding="utf-8").strip()
        req = Request(args.api.rstrip("/")+"/api/generation-workflows", method="POST",
            data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json",
            "Authorization": "Bearer "+token, "X-Sylph-TR-Client": "benchmark-console"})
        report["http_calls"] = 1
        try:
            with urlopen(req, timeout=60) as response:
                report.update(status="submitted_not_accepted", http_status=response.status, response=json.load(response))
        except HTTPError as exc:
            report.update(status="http_admission_rejected", http_status=exc.code, response=json.load(exc))
            code = 2
        except OSError as exc:
            report.update(status="transport_error", error=type(exc).__name__)
            code = 2
    (args.output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
