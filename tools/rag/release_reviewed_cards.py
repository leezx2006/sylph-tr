#!/usr/bin/env python3
"""Preflight, activate, or roll back a host-pinned reviewed-card configuration.

Activation and rollback require independently supplied acceptance records and
complete evidence files. The operator must restart the service after a switch.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.release_switch import activate_config, rollback_config  # noqa: E402
from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preflight", "activate", "rollback"))
    parser.add_argument("--candidate-config", type=Path)
    parser.add_argument("--active-config", type=Path)
    parser.add_argument("--previous-config", type=Path)
    parser.add_argument("--retired-config", type=Path)
    parser.add_argument("--acceptance", type=Path)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        if args.report and args.report.exists():
            raise ValueError("release operation report path already exists")
        def preflight(path: Path):
            loaded = load_reviewed_card_runtime(path, repository_root=args.repository_root)
            try:
                loaded.revalidate()
                return loaded
            except BaseException:
                loaded.close()
                raise

        if args.action == "preflight":
            if args.candidate_config is None:
                raise ValueError("preflight requires --candidate-config")
            runtime = preflight(args.candidate_config)
            try:
                result = {"action": "preflight", "ok": True,
                          "release_sha256": runtime.config["expected_release_sha256"],
                          "source_ledger_sha256": runtime.config["expected_source_ledger_sha256"],
                          "index_manifest_sha256": runtime.config["expected_index_manifest_sha256"],
                          "encoder_fingerprint_sha256": runtime.config["expected_encoder_fingerprint_sha256"],
                          "backend": runtime.backend,
                          "host_config_sha256": canonical_sha256(runtime.config)}
            finally:
                runtime.close()
        elif args.action == "activate":
            if any(value is None for value in (args.candidate_config, args.active_config,
                                               args.previous_config, args.acceptance)):
                raise ValueError("activate requires candidate, active, previous and acceptance paths")
            acceptance = json.loads(args.acceptance.read_text(encoding="utf-8"))
            result = activate_config(args.candidate_config, active_path=args.active_config,
                previous_path=args.previous_config, acceptance=acceptance, preflight=preflight)
        else:
            if any(value is None for value in (args.previous_config, args.active_config,
                                               args.retired_config, args.acceptance)):
                raise ValueError("rollback requires previous, active, retired and acceptance paths")
            acceptance = json.loads(args.acceptance.read_text(encoding="utf-8"))
            result = rollback_config(args.previous_config, active_path=args.active_config,
                retired_path=args.retired_config, acceptance=acceptance, preflight=preflight)
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"reviewed-card release operation rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
