"""Build a fresh catalog and property census from fetched, pinned GitHub sources."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.model_catalog import build_model_catalog  # noqa: E402
from sylph_tr.rag.paper_aligned import SourceSpec  # noqa: E402
from sylph_tr.rag.protocol_census import build_protocol_census  # noqa: E402


SOURCE_METADATA = {
    "tamarin-prover-official": ("official_verified", "tamarin_prover", "verified_reference"),
    "crypformbench": ("research_benchmark", "crypformbench", "benchmark_reference"),
    "bluetooth-pairing": ("community_verified", "bluetooth_pairing", "community_reference"),
    "wireguard": ("community_verified", "wireguard_verified", "community_reference"),
    "puf-model": ("peer_reviewed_artifact", "puf_protocols", "research_artifact_reference"),
    "diodon-artifact": ("peer_reviewed_artifact", "diodon_refinement", "research_artifact_reference"),
    "anssi-tamarin-parser-models": ("peer_reviewed_artifact", "nonce_misuse_models", "research_artifact_reference"),
    "ikev2-models": ("research_artifact", "ikev2", "community_reference"),
    "v2x-self-revocation": ("peer_reviewed_artifact", "v2x_self_revocation_github", "research_artifact_reference"),
    "cryptographic-domain-validation": ("peer_reviewed_artifact", "cryptographic_domain_validation", "research_artifact_reference"),
    "openid4vci-holder-binding": ("research_artifact", "openid4vci_holder_binding", "paired_attack_fix_reference"),
    "tamrl-case-studies": ("peer_reviewed_artifact", "tamrl_case_studies", "proof_search_variant_reference"),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Build census from locally fetched pinned repositories")
    parser.add_argument("--manifest", type=Path, default=ROOT / "knowledge_base/protocol_census/source_manifest.json")
    parser.add_argument("--sources", type=Path, default=ROOT / "knowledge_base/protocol_census/sources")
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/protocol-census-pinned")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    specs: list[SourceSpec] = []
    source_snapshots: list[dict] = []
    absent: list[str] = []
    for source in manifest["sources"]:
        if source.get("ingestion_status") != "accepted_pinned":
            continue
        path = args.sources / str(source["destination"])
        if not path.is_dir():
            absent.append(str(source["source_id"]))
            continue
        tier, family, quality = SOURCE_METADATA[str(source["source_id"])]
        specs.append(SourceSpec(path, tier, family, str(source["repository"]), str(source["license"]), quality))
        head = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True,
            text=True, encoding="utf-8", errors="replace", check=False,
        ).stdout.strip()
        source_snapshots.append({
            "source_id": source["source_id"],
            "repository": source["repository"],
            "license": source["license"],
            "expected_revision": source["revision"],
            "observed_revision": head,
            "revision_matches": head == source["revision"],
            "path": str(path.resolve()),
        })
    catalog_dir = args.output / "model_catalog"
    catalog_summary = build_model_catalog(ROOT, catalog_dir, source_specs=specs, jobs=max(1, args.jobs))
    census_summary = build_protocol_census(ROOT, catalog_dir / "models.jsonl", args.output)
    report = {
        "schema_version": "sylph-tr.pinned-protocol-census-build/1.0",
        "source_count": len(specs),
        "absent_pinned_sources": absent,
        "source_snapshots": source_snapshots,
        "catalog": catalog_summary,
        "census": census_summary,
    }
    (args.output / "build_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if absent else 0


if __name__ == "__main__":
    raise SystemExit(main())
