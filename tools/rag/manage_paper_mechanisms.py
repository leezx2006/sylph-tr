"""Build, inspect and stage explanatory mechanisms; never activate a service."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.paper_collection import digest, json_bytes
from sylph_tr.rag.paper_mechanisms import build_paper_mechanisms
from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex


def stage(index, base_config, output):
    if output.exists():
        raise ValueError("staged review directory already exists")
    config = json.loads(base_config.read_bytes())
    pinned = {"index": index.relative_to(ROOT).as_posix(),
        "manifest_sha256": digest((index / "manifest.json").read_bytes())}
    output.mkdir(parents=True)
    files, probes = {}, {}
    try:
        for unit in ("file", "mechanism"):
            for mode in ("bm25_only", "neural_only", "hybrid"):
                if mode != "bm25_only" and not config.get("neural"):
                    continue
                payload = {**config, "context_unit": unit, "retrieval_mode": mode}
                if unit == "mechanism":
                    payload["mechanisms"] = pinned
                else:
                    payload.pop("mechanisms", None)
                path = output / f"{unit}-{mode}.json"
                path.write_bytes(json_bytes(payload))
                files[path.relative_to(ROOT).as_posix()] = digest(path.read_bytes())
                if unit == "mechanism" and mode in {"bm25_only", "hybrid"}:
                    path = output / f"mechanism-summary-{mode}.json"
                    path.write_bytes(json_bytes({**payload, "mechanism_bm25_projection": "summary"}))
                    files[path.relative_to(ROOT).as_posix()] = digest(path.read_bytes())
        # Exercise actual mechanisms and an actual query encoder when configured.
        path = output / ("mechanism-hybrid.json" if config.get("neural") else "mechanism-bm25_only.json")
        runtime = PaperReferenceIndex(ROOT, config_path=path)
        try:
            result = runtime.diagnostic("signature verification state Commit", top_k=5)
            if not result["ranking"]["hits"]:
                raise ValueError("mechanism readiness probe returned no supported candidates")
            probes["mechanism"] = {"ranking": result["ranking"], "packed_count": len(result["hits"]),
                "omissions": result["omissions"], "adoption_allowed": False}
            files.update({p.relative_to(ROOT).as_posix(): digest(p.read_bytes()) for p in runtime._paths})
        finally:
            runtime.close()
        result = {"schema_version": "sylph-tr.paper-mechanism-release-group/1", "files": files,
            "base_config_sha256": digest(base_config.read_bytes()), "probes": probes,
            "activation": "not_performed", "authority": "explanation_only", "proof_authority": "none"}
        (output / "release-group.json").write_bytes(json_bytes(result))
        return result
    except BaseException as error:
        (output / "release-group.json").unlink(missing_ok=True)
        (output / "failure.json").write_bytes(json_bytes({"error": str(error), "activation": "not_performed"}))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "build"):
        p = sub.add_parser(name)
        p.add_argument("--collection", type=Path, default=ROOT / "knowledge_base/paper_artifacts/20261019-v4/index")
        p.add_argument("--output", required=True, type=Path)
        p.add_argument("--resume", action="store_true")
    p = sub.add_parser("stage")
    p.add_argument("--index", required=True, type=Path)
    p.add_argument("--base-config", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p = sub.add_parser("query")
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--query", required=True)
    p.add_argument("--top-k", type=int, default=5)
    p.add_argument("--max-chars", type=int, default=12000)
    p.add_argument("--token-budget", type=int, default=6000)
    p.add_argument("--mode", choices=("bm25_only", "neural_only", "hybrid"))
    args = parser.parse_args()
    if args.command in {"plan", "build"}:
        result = build_paper_mechanisms(root=ROOT, collection=args.collection, output=args.output,
            resume=args.resume, plan_only=args.command == "plan")
    elif args.command == "stage":
        result = stage(args.index.resolve(), args.base_config.resolve(), args.output.resolve())
    else:
        index = PaperReferenceIndex(ROOT, config_path=args.config.resolve())
        try:
            result = index.diagnostic(args.query, mode=args.mode, top_k=args.top_k,
                max_chars=args.max_chars, token_budget=args.token_budget)
        finally:
            index.close()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
