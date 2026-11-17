"""Version the three RFC development cards after checking source scope.

This remains an analyst candidate, not an independently reviewed release.
The v2 catalog and every preview tied to it remain byte-for-byte frozen.
"""
from copy import deepcopy
import argparse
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
    path = root / "tools/evaluation/build_rfc_rag_development_catalog.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_development_catalog_v2_builder", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_snapshot()


def build_snapshot(root=ROOT):
    path = root / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v2.json"
    previous = json.loads(path.read_text(encoding="utf8"))
    if previous != _parent_builder(root):
        raise ValueError("v3 development catalog requires the exact frozen v2 parent")
    result = deepcopy(previous)
    cards = {row["document_id"]: row for row in result["documents"]}

    jws = cards["knowledge-jws-key-trust"]
    jws["source_ids"].append("https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3")
    jws["semantic_intent"] = (
        "JWS key identification, cryptographic validation, and authenticated public-key origin "
        "are distinct considerations when attributing a signature to a party.")
    jws_knowledge = jws["knowledge"]
    jws_knowledge["provenance"]["section"] = "6; 10.3"
    jws_knowledge["preconditions"][1] = (
        "Attributing a signature to a party requires authenticated origin of the public key.")
    jws_knowledge["negative_conditions"] = [
        "A JWK supplied with a JWS identifies a candidate key, not by itself the signer identity.",
        "Without authenticated public-key origin, the party that signed remains unknown.",
    ]
    jws_knowledge["reference_fragment"] = (
        "RFC 7515 Section 6 describes key identification and trust decisions; Section 10.3 "
        "requires key-origin authentication before attributing a signature to a party. "
        "The application must supply its actual trust association.")

    tamarin = cards["knowledge-tamarin-state-resources"]
    tamarin["semantic_intent"] = (
        "Tamarin linear facts can be consumed; persistent facts remain available. "
        "A once-only acceptance ledger additionally needs reviewed scope and initialization choices.")
    tamarin["knowledge"]["usage_notes"] = (
        "The manual directly defines linear and persistent fact behavior. The ledger's scope, "
        "unique initialization, and replay claim are analyst modeling inferences pending "
        "independent review; no fact syntax alone proves them.")

    hotp = cards["knowledge-hotp-attempt-window"]
    hotp["source_ids"] = [
        "https://www.rfc-editor.org/rfc/rfc4226.html#section-7.2",
        "https://www.rfc-editor.org/rfc/rfc4226.html#section-7.3",
        "https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2",
    ]
    hotp["semantic_intent"] = (
        "HOTP server validation advances a counter and throttling spans login sessions; "
        "TOTP instead derives its HOTP input from a time-step factor.")
    hotp_knowledge = hotp["knowledge"]
    hotp_knowledge["provenance"]["section"] = "7.2-7.3"
    hotp_knowledge["reference_fragment"] = (
        "RFC 4226 Sections 7.2-7.3 describe HOTP counter validation and server throttling "
        "across login sessions. RFC 6238 Section 4.2 defines TOTP's time-step factor; "
        "counter-advancement rules must not be copied into a TOTP model without a new source contract.")
    hotp_knowledge["usage_notes"] = (
        "The HOTP/TOTP transfer warning is an analyst inference from the two cited RFCs, "
        "not an additional normative statement in either source. Advisory only.")

    manifest = result["manifest"]
    manifest["policy_version"] = "rfc-rag-analyst-development-20260924-v3"
    for row in manifest["documents"]:
        card = cards[row["document_id"]]
        row["source_ids"] = list(card["source_ids"])
        row["content_sha256"] = canonical_sha256(card)
    operator_ids = {row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    for card in result["documents"]:
        knowledge_eligibility(card, None, phase="initial", operator_ids=operator_ids)
    for task_id in manifest["tasks"]:
        resolve_benchmark_rag_policy(task_id, host_manifest=manifest)
    result["schema_version"] = "sylph-tr.rfc-rag-development-snapshot/3.0"
    result["previous_snapshot_sha256"] = previous["snapshot_sha256"]
    result["scope"] = "offline_source_scope_and_retrieval_development_only_not_training_or_generation"
    result.pop("snapshot_sha256")
    return {**result, "snapshot_sha256": canonical_sha256(result)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json")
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
