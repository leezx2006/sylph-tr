"""Bind an explicitly supplied base snapshot or generate one unaccepted candidate."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.training.local_candidate import bind_local_base, run_local_candidate, runtime_packages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    environment = commands.add_parser("environment")
    environment.add_argument("--profile", choices=["cuda_nf4_bf16", "cpu_nf4"], default="cuda_nf4_bf16")
    bind = commands.add_parser("bind-base")
    bind.add_argument("--base-model", required=True, type=Path)
    bind.add_argument("--revision", required=True)
    bind.add_argument("--output", required=True, type=Path)
    generate = commands.add_parser("generate")
    generate.add_argument("--request", required=True, type=Path)
    generate.add_argument("--base-model", required=True, type=Path)
    generate.add_argument("--base-manifest", required=True, type=Path)
    generate.add_argument("--artifacts", type=Path, default=ROOT / ".local/lora/v7")
    generate.add_argument("--output", required=True, type=Path)
    generate.add_argument("--max-new-tokens", type=int, default=8192)
    generate.add_argument("--timeout", type=int, default=300)
    generate.add_argument("--lean", action="store_true")
    generate.add_argument("--profile", choices=["cuda_nf4_bf16", "cpu_nf4"], default="cuda_nf4_bf16")
    generate.add_argument("--cpu-threads", type=int, default=8)
    args = parser.parse_args()
    try:
        if args.command == "environment":
            result = runtime_packages(execution_profile=args.profile)
        elif args.command == "bind-base":
            if args.output.exists() or args.output.resolve().is_relative_to(args.base_model.resolve()):
                raise ValueError("Use a new manifest path outside the base model directory")
            result = bind_local_base(args.base_model, args.revision)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        else:
            result = run_local_candidate(json.loads(args.request.read_text(encoding="utf-8")),
                artifacts=args.artifacts, base_model=args.base_model,
                base_manifest=json.loads(args.base_manifest.read_text(encoding="utf-8")),
                output=args.output, max_new_tokens=args.max_new_tokens, timeout=args.timeout, run_lean=args.lean,
                execution_profile=args.profile, cpu_threads=args.cpu_threads)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if args.command != "generate" or result["status"] == "candidate_generated_not_accepted" else 2
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc), "accepted": False}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
