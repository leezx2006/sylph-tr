"""Hash the current Paper-B draft without claiming a completed provider matrix."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper" / "paper-b-tacas"
EXPERIMENT = ROOT / "benchmarks" / "paper-b" / "full-experiment-v6-security-proof.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    experiment = json.loads(EXPERIMENT.read_text(encoding="utf-8"))
    files = sorted(
        path
        for path in PAPER.rglob("*")
        if path.is_file() and path.name != "MANIFEST.json"
    )
    manifest = {
        "schema_version": "sylph-tr.paper-package/2.0",
        "package_status": "draft_v6_security_endpoint_matrix_incomplete",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "experiment_sha256": experiment["experiment_sha256"],
        "primary_endpoint": experiment["primary_endpoint"],
        "provider_completed_workflows": None,
        "files": [
            {
                "path": path.relative_to(PAPER).as_posix(),
                "sha256": sha256(path),
                "bytes": path.stat().st_size,
            }
            for path in files
        ],
    }
    manifest["package_sha256"] = hashlib.sha256(
        json.dumps(
            manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    (PAPER / "MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"manifest": str(PAPER / "MANIFEST.json"), "package_sha256": manifest["package_sha256"], "files": len(files)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
