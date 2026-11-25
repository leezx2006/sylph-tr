"""Build a bounded public reference snapshot from existing host governance."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.public_snapshot import build_public_snapshot, validate_public_snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-per-source", type=int, default=8)
    parser.add_argument("--recovered-manifest", type=Path)
    parser.add_argument("--validate", action="store_true", help="Read and source-check an existing output without rebuilding")
    args = parser.parse_args()
    result = (validate_public_snapshot(ROOT, args.output.resolve()) if args.validate else
              build_public_snapshot(ROOT, args.output.resolve(), max_per_source=args.max_per_source,
                  recovered_manifest=args.recovered_manifest))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
