"""Separate source paraphrases from modeling advice in pending RFC cards."""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION, signature_atomic_operator_catalog,
)


def _parent_builder(root):
    path = root / "tools/evaluation/prepare_rfc_rag_development_catalog_v3.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_catalog_v3_parent", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_snapshot(root)


def build_snapshot(root=ROOT):
    path = root / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json"
    previous = json.loads(path.read_text(encoding="utf8"))
    if previous != _parent_builder(root):
        raise ValueError("v4 development catalog requires the exact frozen v3 parent")
    result = deepcopy(previous)
    cards = {row["document_id"]: row for row in result["documents"]}

    jws = cards["knowledge-jws-key-trust"]["knowledge"]
    jws["reference_fragment"] = (
        "RFC 7515 Section 6 describes validation-key identification and when key-identifying "
        "header parameters need integrity protection. Section 10.3 requires the technique used "
        "to obtain public keys to authenticate their origin before the signing party can be identified.")
    jws["usage_notes"] = (
        "The actual application trust association must be supplied by the reviewed task requirements; "
        "this card is advisory and must be checked against the current host contract.")

    tamarin = cards["knowledge-tamarin-state-resources"]
    tamarin["semantic_intent"] = (
        "Tamarin linear facts can be consumed; persistent facts remain available after introduction.")
    tamarin_knowledge = tamarin["knowledge"]
    tamarin_knowledge["reference_fragment"] = (
        "The Tamarin manual distinguishes consumable linear facts from persistent facts "
        "that are never removed from the state.")
    tamarin_knowledge["usage_notes"] = (
        "A once-only acceptance ledger needs its scope and initialization choices reviewed. "
        "A linear transition may model consumption, but its syntax alone does not prove "
        "uniqueness, replay resistance, or liveness.")

    hotp = cards["knowledge-hotp-attempt-window"]["knowledge"]
    hotp["reference_fragment"] = (
        "RFC 4226 Section 7.2 describes server counter advancement after successful HOTP "
        "validation, and Section 7.3 requires a delay or lockout scheme to apply across login "
        "sessions. RFC 6238 Section 4.2 defines TOTP using a time-step factor as HOTP input.")

    manifest = result["manifest"]
    manifest["policy_version"] = "rfc-rag-analyst-development-20260924-v4"
    for row in manifest["documents"]:
        card = cards[row["document_id"]]
        row["content_sha256"] = canonical_sha256(card)
    operator_ids = {row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    for card in result["documents"]:
        knowledge_eligibility(card, None, phase="initial", operator_ids=operator_ids)
    for task_id in manifest["tasks"]:
        resolve_benchmark_rag_policy(task_id, host_manifest=manifest)
    result["schema_version"] = "sylph-tr.rfc-rag-development-snapshot/4.0"
    result["previous_snapshot_sha256"] = previous["snapshot_sha256"]
    result["scope"] = "offline_source_claim_review_development_only_not_training_or_generation"
    result.pop("snapshot_sha256")
    return {**result, "snapshot_sha256": canonical_sha256(result)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT /
                        "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v4.json")
    args = parser.parse_args()
    snapshot = build_snapshot()
    content = json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("Existing snapshot differs; choose a new output path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"documents": len(snapshot["documents"]), "status": snapshot["status"],
                      "model_calls": 0, "prover_calls": 0, "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
