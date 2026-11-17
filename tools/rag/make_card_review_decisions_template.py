#!/usr/bin/env python3
"""Create a blank decision form from a pinned independent-review packet."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.reviewed_release_assembly import (  # noqa: E402
    card_review_decisions_template,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--expected-packet-sha256", required=True)
    parser.add_argument("--template", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.template.exists():
            raise ValueError("decision template path already exists")
        raw = args.packet.read_bytes()
        if hashlib.sha256(raw).hexdigest() != args.expected_packet_sha256:
            raise ValueError("review packet differs from externally supplied SHA-256")
        packet = json.loads(raw.decode("utf-8"))
        template = card_review_decisions_template(packet)
        if hashlib.sha256(args.packet.read_bytes()).hexdigest() != args.expected_packet_sha256:
            raise ValueError("review packet changed during template creation")
        args.template.parent.mkdir(parents=True, exist_ok=True)
        with args.template.open("x", encoding="utf-8") as stream:
            json.dump(template, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({"template": str(args.template),
                          "sha256": hashlib.sha256(args.template.read_bytes()).hexdigest(),
                          "card_count": len(template["cards"]),
                          "review_status": "all_unassessed_no_release_authority"},
                         ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
        print(f"card review decision template rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
