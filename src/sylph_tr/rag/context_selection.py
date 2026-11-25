"""Experimental whole-closure selection for diagnostic retrieval, never authority."""
from collections import Counter
import hashlib

from .retriever import _tokens


POLICIES = {"legacy", "complete_ranked", "complete_cost"}


def select_complete_context(ranked, *, policy, governance, packager, token_budget,
                            limit, model_chunk_cap, source_diversity):
    """Select complete catalog closures; sharing never crosses exact sources.

    complete_cost uses the existing fused score per marginal lexical cost. It
    is an ablation, not a calibrated probability or semantic completeness proof.
    No query text, expected labels, protocol names or benchmark IDs are used.
    """
    if policy not in POLICIES - {"legacy"}:
        raise ValueError("unknown complete context selection policy")
    selected, decisions, prepared = [], [], []
    counters, per_model, per_source = Counter(), Counter(), Counter()
    seen_ids, seen_content, seen_fingerprints, shared = set(), set(), set(), set()
    used = 0

    def reject(hit, reason, **details):
        counters[reason] += 1
        decisions.append({"chunk_id": hit.get("chunk_id"),
            "document_id": hit.get("governance", {}).get("document_id"),
            "decision": "rejected", "reason": reason, **details})

    for hit in ranked:
        governed = governance.govern_hit(hit)
        if governed is None:
            reject(hit, "source_governance")
            continue
        hit = governed
        if hit.get("context_type") == "code_example" and policy == "complete_cost":
            full = packager.catalog_package(hit)
            package = full["context_package"]
            if not package["eligible"]:
                reject(hit, "dependency_or_source_incomplete",
                       package_status=package.get("status"),
                       unresolved_symbols=package.get("unresolved_symbols", []))
                continue
        elif hit.get("context_type") != "code_example":
            full = hit
        else:
            full = None
        prepared.append((hit, full))

    def marginal(pair):
        full = pair[1]
        package = full.get("context_package")
        if package is None:
            return max(1, len(_tokens(full.get("text", ""))))
        return max(1, sum(unit["estimated_tokens"] for unit in package["units"]
                          if unit["unit_id"] not in shared))

    while prepared and len(selected) < limit:
        if policy == "complete_cost":
            index = min(range(len(prepared)), key=lambda i: (
                -float(prepared[i][0].get("score", 0)) / marginal(prepared[i]),
                -float(prepared[i][0].get("score", 0)), str(prepared[i][0].get("chunk_id", ""))))
        else:
            index = 0
        hit, full = prepared.pop(index)
        identifier = str(hit.get("chunk_id", ""))
        content = hashlib.sha256(" ".join(str(hit.get("text", "")).split()).encode()).hexdigest()
        fingerprint = (hit.get("normalized_sha256") or
            (hit.get("governance", {}).get("semantic_fingerprint") if hit.get("context_type") == "property_template" else None)
            or hashlib.sha256(str(hit.get("text", "")).encode()).hexdigest())
        template = hit.get("context_type") == "property_template"
        model = str(hit.get("model_id") or str(hit.get("governance", {}).get("document_id", "")).removeprefix("model:"))
        source = str(hit.get("governance", {}).get("source_repository") or "")
        if identifier in seen_ids or content in seen_content or fingerprint in seen_fingerprints:
            reject(hit, "semantic_duplicate")
            continue
        if not template and model and per_model[model] >= model_chunk_cap:
            reject(hit, "model_chunk_cap")
            continue
        if source_diversity and not template and source and per_source[source] >= 3:
            reject(hit, "source_diversity")
            continue
        if hit.get("context_type") == "code_example":
            if full is None:
                full = packager.catalog_package(hit)
                package = full["context_package"]
                if not package["eligible"]:
                    reject(hit, "dependency_or_source_incomplete", package_status=package.get("status"),
                           unresolved_symbols=package.get("unresolved_symbols", []))
                    continue
            required_cost = marginal((hit, full))
            if required_cost > token_budget-used:
                reject(hit, "whole_mechanism_budget", required_tokens=required_cost,
                       remaining_tokens=token_budget-used)
                continue
            if shared.intersection(full["context_package"]["required_unit_ids"]):
                full = packager.package(hit, token_budget=token_budget-used,
                                        shared_units=shared, require_complete=True)
                if not full["context_package"]["eligible"]:
                    reject(hit, "whole_mechanism_budget", required_tokens=required_cost,
                           remaining_tokens=token_budget-used)
                    continue
        cost = max(1, len(_tokens(full.get("text", ""))))
        if used + cost > token_budget:
            reject(hit, "token_budget", required_tokens=cost, remaining_tokens=token_budget-used)
            continue
        selected.append({**full, "estimated_tokens": cost})
        used += cost
        seen_ids.add(identifier)
        seen_content.add(content)
        seen_fingerprints.add(fingerprint)
        if not template:
            per_model[model] += bool(model)
            per_source[source] += bool(source)
        shared.update(unit["unit_id"] for unit in full.get("context_package", {}).get("units", []))
        decisions.append({"chunk_id": identifier, "document_id": hit.get("governance", {}).get("document_id"),
            "decision": "selected", "reason": policy, "marginal_tokens": cost,
            "shared_dependencies": len(full.get("context_package", {}).get("shared_unit_references", [])),
            "original_fusion_score": hit.get("score")})
    for hit, _ in prepared:
        reject(hit, "hit_limit")
    return selected, used, counters, decisions
