"""Build a new, immutable windowed release with the existing pinned encoder."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.windowed_vector import build_windowed_store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path, required=True)
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--workers", type=int, default=3)
    args = parser.parse_args()
    manifest = build_windowed_store(repository=ROOT, output=args.output.resolve(), model_cache=args.model_cache.resolve(),
                                    batch_size=args.batch_size, threads=args.threads, workers=args.workers)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
