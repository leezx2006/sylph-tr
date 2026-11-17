"""Compare A/B/C retrieval queries for unreviewed RFC drafts, without L2 calls."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_queries import preview_layer1_queries
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from build_rfc_model_gate_matrix import build_matrix
from build_rfc_task_readiness_v7 import build_report as build_v12_readiness
from prepare_rfc_rag_development_catalog_v3 import build_snapshot as build_v3_catalog
from prepare_rfc_rag_development_catalog_v4 import build_snapshot as build_v4_catalog
from verify_rfc_v12_sources import build_report as verify_v12_sources


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def build_preview(root=ROOT, *, catalog_name="rfc-rag-development-catalog-v2.json",
                  candidate_revision="v5", query_revision=None,
                  query_analysis_revision="1.0", document_analysis_revision="1.0"):
    if catalog_name not in {"rfc-rag-development-catalog.json",
                            "rfc-rag-development-catalog-v2.json",
                            "rfc-rag-development-catalog-v3.json",
                            "rfc-rag-development-catalog-v4.json"}:
        raise ValueError("unknown RFC development catalog")
    if candidate_revision not in {"v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12"}:
        raise ValueError("unknown RFC source candidate revision")
    if query_revision is not None and (candidate_revision, query_revision) != ("v12", "1.7"):
        raise ValueError("explicit query revision is only supported for the v12 compact preview")
    if (query_analysis_revision not in {"1.0", "1.1"}
            or query_analysis_revision == "1.1" and (candidate_revision, query_revision) != ("v12", "1.7")):
        raise ValueError("clean query analysis requires the v12 compact preview")
    v3_catalog = catalog_name == "rfc-rag-development-catalog-v3.json"
    v4_catalog = catalog_name == "rfc-rag-development-catalog-v4.json"
    if (document_analysis_revision not in {"1.0", "1.1"}
            or document_analysis_revision == "1.1" and
            (not v4_catalog or candidate_revision != "v12" or query_revision != "1.7"
             or query_analysis_revision != "1.1")):
        raise ValueError("document analysis 1.1 requires the v4 clean-query preview")
    if (v3_catalog or v4_catalog) and (
            candidate_revision, query_revision, query_analysis_revision) != ("v12", "1.7", "1.1"):
        raise ValueError("source-scoped development catalog requires the paired v12 clean-analysis preview")
    selected_query_revision = (query_revision or
        ("1.6" if candidate_revision in {"v9", "v10", "v11", "v12"} else
         "1.5" if candidate_revision in {"v7", "v8"} else
         "1.4" if candidate_revision == "v6" else "1.3"))
    if candidate_revision in {"v6", "v7", "v8", "v9", "v10", "v11", "v12"} and not catalog_name.endswith(("-v2.json", "-v3.json", "-v4.json")):
        raise ValueError("v6-v12 preview requires the v2 development catalog")
    phase = root / "artifacts/layer1-handoff-20260923"
    catalog = read(phase / catalog_name)
    if (catalog["snapshot_sha256"] != canonical_sha256({k: v for k, v in catalog.items() if k != "snapshot_sha256"})
            or catalog["reviewed_public_snapshot"] is not False):
        raise ValueError("unreviewed development catalog and content binding required")
    if v3_catalog and catalog != build_v3_catalog(root):
        raise ValueError("v3 development catalog differs from its source-scoped candidate")
    if v4_catalog and catalog != build_v4_catalog(root):
        raise ValueError("v4 development catalog differs from its source-separated candidate")
    matrix = None
    if candidate_revision in {"v10", "v11", "v12"}:
        matrix_version = "v8" if candidate_revision == "v12" else "v7" if candidate_revision == "v11" else "v6"
        matrix = read(phase / f"rfc-model-gate-matrix-{matrix_version}.json")
        if matrix != build_matrix(root, candidate_revision=candidate_revision):
            raise ValueError(f"{candidate_revision} model gate matrix differs from the source candidate")
    source_report = readiness = None
    if candidate_revision == "v12":
        source_report = read(phase / "rfc-v12-source-verification-v1.json")
        readiness = read(phase / "rfc-task-readiness-v7.json")
        if source_report != verify_v12_sources(root) or readiness != build_v12_readiness(root):
            raise ValueError("v12 preview requires exact source and task readiness reports")
    cases = {}
    for identity, task in (("rfc6238_fragment", "totp-development"),
                           ("rfc9449_fragment", "dpop-development")):
        folder = phase / f"real-source-review-{candidate_revision}"
        inputs = {kind: read(folder / f"{identity}-{kind}.json") for kind in ("request", "proposal", "draft", "audit")}
        source = inputs["request"]["natural_language"]
        if (text_sha256(source) != inputs["audit"]["source_sha256"]
                or inputs["audit"]["runtime_admission_granted"] is not False):
            raise ValueError("source or audit binding differs")
        if candidate_revision in {"v6", "v7", "v8", "v9", "v10", "v11", "v12"} and (
                inputs["audit"]["proposal_sha256"] != canonical_sha256(inputs["proposal"])
                or inputs["audit"]["draft_sha256"] != inputs["draft"]["draft_sha256"]
                or inputs["audit"]["normal_generation_eligible"] is not False
                or inputs["audit"]["independent_semantic_review"] is not False):
            raise ValueError("candidate proposal or draft audit binding differs")
        if candidate_revision in {"v8", "v9", "v10", "v11", "v12"}:
            parent_name = "rfc6238.txt" if identity == "rfc6238_fragment" else "rfc9449.txt"
            parent = (root / "artifacts/layer1-handoff-20260922/real-source-pilot" / parent_name).read_text(
                encoding="utf8")
            spans = inputs["audit"]["parent_spans"]
            if (text_sha256(parent) != inputs["audit"]["parent_source_sha256"]
                    or "\n\n".join(span["text"] for span in spans) != source
                    or any(parent[span["start"]:span["end"]] != span["text"] for span in spans)):
                raise ValueError("v8 source differs from its parent RFC positions")
        if candidate_revision in {"v9", "v10", "v11", "v12"}:
            relations = inputs["proposal"]["structure"]["relations"]
            if (inputs["audit"]["revision"] != (12 if candidate_revision == "v12" else
                                                   11 if candidate_revision == "v11" else
                                                   10 if candidate_revision == "v10" else 9)
                    or {row["id"] for row in relations} != set(inputs["audit"]["new_relations"])
                    or any(source[span["start"]:span["end"]] != span["quote"]
                           for row in relations for span in row["source"]["spans"])):
                raise ValueError("v9 relation/source binding differs")
        policy = resolve_benchmark_rag_policy(task, host_manifest=catalog["manifest"])
        arms = {}
        for strategy in ("A", "B", "C"):
            preview = preview_layer1_queries(inputs["request"], inputs["proposal"],
                                             inputs["draft"], strategy=strategy,
                                             query_revision=selected_query_revision)
            plan = preview["query_plan"]
            channels = {query["id"]: query["text"] for query in plan["queries"]}
            ranked = build_ranked_semantic_action_retrieval(
                natural_language=source, query_channels=channels,
                trusted_catalog=catalog["documents"], benchmark_policy=policy,
                ranking_mode="bm25_rrf", phase="initial",
                query_analysis_revision=query_analysis_revision,
                document_analysis_revision=document_analysis_revision,
                max_units=3, max_operators=8, max_atomic_operators=8)
            result = ranked["retrieval"]
            arms[strategy] = {
                "query_preview": preview, "query_chars": sum(len(text) for text in channels.values()),
                "omitted_fact_ids": plan["omitted_fact_ids"],
                **({"omitted_relation_ids": plan["omitted_relation_ids"]}
                   if candidate_revision in {"v9", "v10", "v11", "v12"} else {}),
                "derived_question_fact_ids": [row["fact_id"] for row in plan["derived_questions"]],
                "omitted_question_fact_ids": plan["omitted_question_fact_ids"],
                "selected_document_ids": [row["document_id"] for row in result["retrieved_units"]],
                "excluded_by_topic": sorted(key for key, value in ranked["ranking"]["compatibility"].items()
                                            if value.get("reason") == "retrieval_anchor_absent"),
                "excluded_by_family": result["isolation_audit"]["blocked_document_ids"],
                "retrieval_sha256": result["retrieval_sha256"],
                "ranking_sha256": ranked["ranking"]["ranking_sha256"],
                "retrieved_target_family": result["retrieved_target_family"],
                "retrieval": result, "ranking": ranked["ranking"],
            }
        if arms["B"]["omitted_fact_ids"] != arms["C"]["omitted_fact_ids"]:
            raise ValueError("C displaced source facts under the shared query budget")
        if candidate_revision in {"v9", "v10", "v11", "v12"} and (arms["B"]["omitted_relation_ids"]
                                                           != arms["C"]["omitted_relation_ids"]):
            raise ValueError("C displaced source relations under the shared query budget")
        cases[identity] = {
            "task_id": task, "source_sha256": inputs["audit"]["source_sha256"],
            "source_draft_sha256": inputs["draft"]["draft_sha256"],
            **({"source_proposal_sha256": inputs["audit"]["proposal_sha256"]}
               if candidate_revision in {"v10", "v11", "v12"} else {}),
            "arms": arms,
        }
    body = {
        "schema_version": ("sylph-tr.rfc-rag-abc-preview/16.0" if document_analysis_revision == "1.1"
                           else "sylph-tr.rfc-rag-abc-preview/15.0" if v4_catalog
                           else "sylph-tr.rfc-rag-abc-preview/14.0" if v3_catalog
                           else "sylph-tr.rfc-rag-abc-preview/13.0" if query_analysis_revision == "1.1"
                           else "sylph-tr.rfc-rag-abc-preview/12.0" if query_revision == "1.7"
                           else "sylph-tr.rfc-rag-abc-preview/11.0" if candidate_revision == "v12"
                           else "sylph-tr.rfc-rag-abc-preview/10.0" if candidate_revision == "v11"
                           else "sylph-tr.rfc-rag-abc-preview/9.0" if candidate_revision == "v10"
                           else "sylph-tr.rfc-rag-abc-preview/8.0" if candidate_revision == "v9"
                           else "sylph-tr.rfc-rag-abc-preview/7.0" if candidate_revision == "v8"
                           else "sylph-tr.rfc-rag-abc-preview/6.0" if candidate_revision == "v7"
                           else "sylph-tr.rfc-rag-abc-preview/5.0" if candidate_revision == "v6"
                           else "sylph-tr.rfc-rag-abc-preview/4.0"
                           if catalog_name.endswith("-v2.json") else "sylph-tr.rfc-rag-abc-preview/3.0"),
        "status": "unreviewed_retrieval_preview_not_model_quality_comparison",
        "query_projection_version": "sylph-tr.layer1-query-plan/" + selected_query_revision,
        "catalog_snapshot_sha256": catalog["snapshot_sha256"],
        "shared_budget": {"max_queries": 6, "max_query_chars": 24000,
                          "max_units": 3, "max_operators": 8, "max_atomic_operators": 8},
        "cases": cases, "model_calls": 0, "prover_calls": 0,
        "normal_generation_eligible": False, "runtime_admission_granted": False,
    }
    if matrix is not None:
        body["model_gate_matrix_sha256"] = matrix["matrix_sha256"]
    if candidate_revision == "v12":
        body["source_verification_sha256"] = source_report["report_sha256"]
        body["task_readiness_sha256"] = readiness["report_sha256"]
    if query_revision == "1.7":
        previous_name = ("rfc-rag-abc-preview-v15.json" if document_analysis_revision == "1.1" else
                         "rfc-rag-abc-preview-v14.json" if v4_catalog else
                         "rfc-rag-abc-preview-v13.json" if v3_catalog else
                         "rfc-rag-abc-preview-v12.json" if query_analysis_revision == "1.1"
                         else "rfc-rag-abc-preview-v11.json")
        previous = read(phase / previous_name)
        parent_catalog = (catalog_name if document_analysis_revision == "1.1" else
                          "rfc-rag-development-catalog-v3.json" if v4_catalog else
                          "rfc-rag-development-catalog-v2.json" if v3_catalog else catalog_name)
        if previous != build_preview(root, catalog_name=parent_catalog,
                                     candidate_revision="v12",
                                     query_revision="1.7" if query_analysis_revision == "1.1" else None,
                                     query_analysis_revision="1.1" if (v3_catalog or v4_catalog) else "1.0",
                                     document_analysis_revision="1.0"):
            raise ValueError("v12 compact preview requires the exact prior query baseline")
        body["previous_preview_sha256"] = previous["preview_sha256"]
    if query_analysis_revision == "1.1":
        body["query_analysis_revision"] = query_analysis_revision
    if document_analysis_revision == "1.1":
        body["document_analysis_revision"] = document_analysis_revision
    if v3_catalog or v4_catalog:
        body["parent_catalog_snapshot_sha256"] = catalog["previous_snapshot_sha256"]
    return {**body, "preview_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog-name", choices=("rfc-rag-development-catalog.json",
                        "rfc-rag-development-catalog-v2.json",
                        "rfc-rag-development-catalog-v3.json",
                        "rfc-rag-development-catalog-v4.json"),
                        default="rfc-rag-development-catalog-v2.json")
    parser.add_argument("--candidate-revision", choices=("v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12"), default="v5")
    parser.add_argument("--query-revision", choices=("1.7",))
    parser.add_argument("--query-analysis-revision", choices=("1.1",))
    parser.add_argument("--document-analysis-revision", choices=("1.1",))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    preview = build_preview(catalog_name=args.catalog_name,
                            candidate_revision=args.candidate_revision,
                            query_revision=args.query_revision,
                            query_analysis_revision=args.query_analysis_revision or "1.0",
                            document_analysis_revision=args.document_analysis_revision or "1.0")
    output = args.output or ROOT / "artifacts/layer1-handoff-20260923" / (
        "rfc-rag-abc-preview-v16.json" if args.document_analysis_revision == "1.1"
        else "rfc-rag-abc-preview-v15.json" if args.catalog_name.endswith("-v4.json")
        else "rfc-rag-abc-preview-v14.json" if args.catalog_name.endswith("-v3.json")
        else "rfc-rag-abc-preview-v13.json" if args.query_analysis_revision == "1.1"
        else "rfc-rag-abc-preview-v12.json" if args.query_revision == "1.7"
        else "rfc-rag-abc-preview-v11.json" if args.candidate_revision == "v12"
        else "rfc-rag-abc-preview-v10.json" if args.candidate_revision == "v11"
        else "rfc-rag-abc-preview-v9.json" if args.candidate_revision == "v10"
        else "rfc-rag-abc-preview-v8.json" if args.candidate_revision == "v9"
        else "rfc-rag-abc-preview-v7.json" if args.candidate_revision == "v8"
        else "rfc-rag-abc-preview-v6.json" if args.candidate_revision == "v7"
        else "rfc-rag-abc-preview-v5.json" if args.candidate_revision == "v6"
        else "rfc-rag-abc-preview-v4.json" if args.catalog_name.endswith("-v2.json")
        else "rfc-rag-abc-preview-v3.json")
    content = json.dumps(preview, ensure_ascii=False, indent=2) + "\n"
    if output.exists() and output.read_text(encoding="utf8") != content:
        raise ValueError("Existing preview differs; choose a new output path")
    output.parent.mkdir(parents=True, exist_ok=True)
    if not output.exists():
        output.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(preview["cases"]), "arms": 3,
        "omitted_facts": {key: {arm: len(row["omitted_fact_ids"])
                                 for arm, row in case["arms"].items()}
                          for key, case in preview["cases"].items()},
        "model_calls": 0, "prover_calls": 0,
        "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
