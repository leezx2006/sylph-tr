"""Build/verify/query paper neural references; never activate a host pointer."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.paper_neural import build_paper_neural
from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
from sylph_tr.rag.paper_collection import digest, json_bytes


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("plan", "build"):
        b = sub.add_parser(name)
        b.add_argument("--collection", type=Path, default=ROOT / "knowledge_base/paper_artifacts/20261019-v4/index")
        b.add_argument("--output", type=Path, required=True)
        b.add_argument("--model-cache", type=Path, default=ROOT / "knowledge_base/vector_store/model_cache")
        b.add_argument("--batch-size", type=int, default=64)
        b.add_argument("--threads", type=int, default=2)
        b.add_argument("--document-limit", type=int)
        b.add_argument("--resume", action="store_true")
    q = sub.add_parser("query")
    q.add_argument("--config", type=Path, required=True)
    q.add_argument("--mode", choices=("bm25_only", "neural_only", "hybrid"))
    q.add_argument("--query", required=True)
    q.add_argument("--max-chars", type=int, default=12000)
    q.add_argument("--top-k", type=int, default=5)
    s = sub.add_parser("stage")
    s.add_argument("--index", type=Path, required=True)
    s.add_argument("--output", type=Path, required=True)
    s.add_argument("--collection", type=Path, default=ROOT / "knowledge_base/paper_artifacts/20261019-v4/index")
    s.add_argument("--model-cache", type=Path, default=ROOT / "knowledge_base/vector_store/model_cache")
    a = p.parse_args()
    if a.command in {"plan", "build"}:
        result = build_paper_neural(root=ROOT, collection=a.collection, output=a.output,
            model_cache=a.model_cache, batch_size=a.batch_size, threads=a.threads,
            document_limit=a.document_limit, resume=a.resume, plan_only=a.command == "plan")
    elif a.command == "stage":
        from sylph_tr.rag.paper_neural import PaperNeuralStore
        directory, collection = a.index.resolve(), a.collection.resolve()
        neural_sha = digest((directory / "manifest.json").read_bytes())
        store = PaperNeuralStore(root=ROOT, collection=collection, directory=directory,
            model_cache=a.model_cache.resolve(), manifest_sha256=neural_sha)
        # Exercise the actual query encoder, not just manifest inspection.
        probe = store.search("authentication signature session", set(store.manifest["document_ids"]), top_k=1)
        store.close()
        if not probe:
            raise ValueError("paper neural readiness probe returned no candidates")
        a.output.mkdir(parents=True, exist_ok=False)
        files = {}
        for mode in ("bm25_only", "neural_only", "hybrid"):
            config = {"schema_version": "sylph-tr.paper-reference-runtime/1", "authority": "explanation_only",
                "index": collection.relative_to(ROOT).as_posix(), "retrieval_mode": mode,
                "index_manifest_sha256": digest((collection / "manifest.json").read_bytes()),
                "neural": {"index": directory.relative_to(ROOT).as_posix(), "manifest_sha256": neural_sha,
                    "model_cache": str(a.model_cache.resolve())}}
            target = a.output / (mode + ".json")
            target.write_bytes(json_bytes(config))
            files[target.resolve().relative_to(ROOT).as_posix()] = digest(target.read_bytes())
        for base, names in ((directory, ("manifest.json", "vectors.faiss", "metadata.sqlite3", "build.json")),
                            (collection, ("manifest.json", "papers.sqlite3", "sources.json"))):
            files.update({(base / name).relative_to(ROOT).as_posix():digest((base / name).read_bytes()) for name in names})
        result = {"schema_version": "sylph-tr.paper-neural-release-group/1", "files": files,
            "authority": "explanation_only", "activation": "not_performed", "real_query_probe": probe,
            "model_contract": store.contract, "source_manifest_sha256": store.manifest["source_manifest_sha256"]}
        (a.output / "release-group.json").write_bytes(json_bytes(result))
    else:
        index = PaperReferenceIndex(ROOT, config_path=a.config.resolve())
        try:
            result = index.diagnostic(a.query, max_chars=a.max_chars, top_k=a.top_k, mode=a.mode)
        finally:
            index.close()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
