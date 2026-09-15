from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "knowledge_base" / "semantic_sketches-v3"
TRUSTED = ROOT / "knowledge_base" / "verified_sketches-v2" / "trusted-release-keys.json"
OUTPUT = BASE / "migration-certificate.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _patch_set_hash() -> tuple[str, int]:
    rows = [
        {"path": str(path.relative_to(ROOT)).replace("\\", "/"), "sha256": _sha(path)}
        for path in sorted((BASE / "repair-patches").rglob("*.json"))
    ]
    return hashlib.sha256(_canonical({"patches": rows})).hexdigest(), len(rows)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--signing-key",
        type=Path,
        default=Path.home() / ".sylph-tr" / "release-keys" / "verified-sketches-v2-ed25519.pem",
    )
    args = parser.parse_args()
    if not args.signing_key.is_file():
        raise SystemExit("existing v2 release signing key is required; refusing to create a new trust root")
    key = serialization.load_pem_private_key(args.signing_key.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("release signing key is not Ed25519")
    public_raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = base64.b64encode(public_raw).decode("ascii")
    trusted = json.loads(TRUSTED.read_text(encoding="utf-8"))["keys"]
    key_ids = [key_id for key_id, value in trusted.items() if value == public_b64]
    if len(key_ids) != 1:
        raise SystemExit("signing key does not match exactly one trusted v2 release key")
    audit = json.loads((BASE / "AUDIT.json").read_text(encoding="utf-8"))
    if audit.get("template_migration_passed") is not True or audit.get("violations"):
        raise SystemExit("semantic v3 audit is not clean; refusing to sign")
    patch_set_sha, patch_count = _patch_set_hash()
    unsigned = {
        "schema_version": "sylph-tr.semantic-v3-migration-certificate/1.0",
        "status": "signed_template_migration",
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "issuer": "sylph-tr-local-release-pipeline",
        "coverage": {
            "signed_family_count": audit["signed_family_count"],
            "semantic_family_count": audit["semantic_family_count"],
            "decision_count": audit["decision_count"],
            "evidence_backed_diagnostic_count": audit["evidence_backed_diagnostic_count"],
            "leave_one_family_out_task_count": audit["leave_one_family_out_task_count"],
            "repair_patch_count": patch_count,
        },
        "bindings": {
            "catalog_sha256": _sha(BASE / "catalog.json"),
            "profiles_sha256": _sha(BASE / "profiles.json"),
            "audit_sha256": _sha(BASE / "AUDIT.json"),
            "blind_splits_sha256": _sha(BASE / "blind-splits.json"),
            "blind_oracle_sha256": _sha(BASE / "blind-oracle.json"),
            "rag_governance_sha256": _sha(BASE / "rag-governance.json"),
            "repair_patch_set_sha256": patch_set_sha,
            "semantic_compiler_sha256": _sha(ROOT / "src" / "sylph_tr" / "generation" / "semantic_protocol_sketch.py"),
            "repair_replayer_sha256": _sha(ROOT / "src" / "sylph_tr" / "verification" / "repair_patch.py"),
            "catalog_builder_sha256": _sha(ROOT / "tools" / "generation" / "build_semantic_sketch_v3_catalog.py"),
            "audit_tool_sha256": _sha(ROOT / "tools" / "generation" / "audit_semantic_sketches_v3.py"),
        },
        "claim_boundary": (
            "The signature authenticates the 15-family v3 template migration, decision metadata, blind splits, "
            "repair patches, and audit code. It does not grant fresh Tamarin proof authority to generated instances."
        ),
    }
    certificate = {
        **unsigned,
        "signature": {
            "algorithm": "ed25519",
            "key_id": key_ids[0],
            "value": base64.b64encode(key.sign(_canonical(unsigned))).decode("ascii"),
        },
    }
    OUTPUT.write_text(json.dumps(certificate, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"status": certificate["status"], "key_id": key_ids[0], "families": audit["semantic_family_count"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
