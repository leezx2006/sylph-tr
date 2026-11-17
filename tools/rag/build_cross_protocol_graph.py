from __future__ import annotations

import argparse
import json
from pathlib import Path

from sylph_tr.rag.cross_protocol_graph import build_cross_protocol_graph


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--governance-root", type=Path)
    args = parser.parse_args()
    governance_root = args.governance_root or args.repository_root.resolve() / "knowledge_base/governance"
    manifest = build_cross_protocol_graph(governance_root.resolve())
    print(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if manifest["sqlite_integrity"] == "ok" and not manifest["isolated_nodes"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
