"""Build and validate the deterministic production knowledge-governance layer."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sylph_tr.rag.governance import BUILD_PROFILES, build_governance


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--build-profile", choices=BUILD_PROFILES, default="distributed_projection_v1")
    args = parser.parse_args()
    manifest = build_governance(args.repository_root, args.output, build_profile=args.build_profile)
    print(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if not manifest["violations"] and manifest["benchmark_generation_leakage_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
