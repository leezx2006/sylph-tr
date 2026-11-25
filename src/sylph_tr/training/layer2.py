"""Mechanical checks for source-bound generation, local repair and clarification.

Passing these gates is not a fidelity label. Audit annotations stay outside the
model prompt; independently reviewed data and real model evaluation remain separate.
"""
from collections import defaultdict
from collections.abc import Mapping
import re
from urllib.parse import urldefrag, urlsplit

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.layer2_input import validate_layer2_input
from sylph_tr.requirements.layer2_outcome import validate_information_result

LAYER2_TASKS = ("SemanticPlanGenerate", "SemanticPlanRepair", "SemanticPlanClarify")


def _source_identity(uri):
    """Treat RFC Editor text, HTML and PDF views as one source document."""
    without_fragment = urldefrag(uri).url
    parts = urlsplit(without_fragment)
    if (parts.hostname or "").lower() in {"rfc-editor.org", "www.rfc-editor.org"}:
        match = re.fullmatch(r"/(?:rfc|info)/(rfc\d+)(?:\.(?:txt|html|pdf))?/?",
                             parts.path.lower())
        if match:
            return "rfc:" + match.group(1)
    return without_fragment


def _check_retrieval_lineage(row, packet):
    """Reject direct source or protocol-family overlap in delivered RAG cards."""
    context = packet["retrieval_context"]
    source_uri = _source_identity(row["source"]["uri"])
    contexts = [context]
    for name in ("retrieval", "prompt_context"):
        if name in context:
            if not isinstance(context[name], Mapping):
                raise ValueError("layer2.retrieval: nested retrieval context must be an object")
            contexts.append(context[name])
    for card_context in contexts:
        for collection in ("retrieved_cross_family_semantics", "retrieved_executable_operators",
                           "retrieved_units", "evidence"):
            documents = card_context.get(collection, [])
            if not isinstance(documents, list):
                raise ValueError("layer2.retrieval: expected a list of public evidence cards")
            for document in documents:
                if not isinstance(document, Mapping):
                    raise ValueError("layer2.retrieval: malformed public evidence card")
                sources = document.get("source_ids")
                if (not isinstance(sources, list) or not sources
                        or any(not isinstance(uri, str) or not uri for uri in sources)):
                    raise ValueError("layer2.retrieval: evidence source IDs are required")
                if (document.get("family_id") == row["protocol_family"]
                        or any(_source_identity(uri) == source_uri for uri in sources)):
                    raise ValueError("layer2.retrieval: evidence overlaps the training case family or source")


def validate_layer2_sample(row):
    if isinstance(row.get('input'), dict) and row['input'].get('schema_version') == 'sylph-tr.native-semantic-input/1.0':
        from sylph_tr.training.native_semantic import validate_native_semantic_sample
        return validate_native_semantic_sample(row)
    packet, output = row.get("input"), row.get("output")
    bundle = validate_layer2_input(packet)
    if row["source"]["sha256"] != bundle["binding"]["source_sha256"]:
        raise ValueError("layer2.source: dataset source differs from reviewed source")
    _check_retrieval_lineage(row, packet)
    lineage = row.get("lineage")
    if (not isinstance(lineage, dict) or set(lineage) != {"source_group", "structure_group", "parent_ids"}
            or any(not isinstance(lineage[key], str) or not lineage[key].strip() for key in ("source_group", "structure_group"))
            or not isinstance(lineage["parent_ids"], list)
            or any(not isinstance(p, str) or not p.strip() or p == row["id"] for p in lineage["parent_ids"])):
        raise ValueError("layer2.lineage: source, structural family and derivation groups required")
    audit = row.get("audit")
    if (not isinstance(audit, dict) or audit.get("layer1_input_kind") not in {"reviewed_correct", "observed_layer1", "synthetic_fixture"}
            or audit.get("annotation_status") not in {"reviewed", "pending_review", "test_fixture_only"}):
        raise ValueError("layer2.audit: label input origin and annotation status outside the prompt")
    if audit["layer1_input_kind"] == "reviewed_correct" and audit["annotation_status"] != "reviewed":
        raise ValueError("layer2.audit: reviewed_correct requires a reviewed annotation")
    if audit["layer1_input_kind"] == "synthetic_fixture" and audit["annotation_status"] != "test_fixture_only":
        raise ValueError("layer2.audit: synthetic fixtures must remain test_fixture_only")
    if audit['layer1_input_kind'] == 'reviewed_correct':
        from sylph_tr.requirements.layer1_gaps import (
            require_reviewed_source_interpretation, require_reviewed_task_scope)
        if row['task'] == 'SemanticPlanClarify':
            require_reviewed_source_interpretation(bundle, audit)
        else:
            require_reviewed_task_scope(bundle, audit)
    if not validate_json_schema(output, packet["operation_contract"])["passed"]:
        raise ValueError("layer2.output: target violates the actual operation contract")
    from sylph_tr.generation.planning.semantic_action_plan import (
        apply_semantic_action_plan_patch, elaborate_semantic_action_plan, validate_requirement_environment,
    )
    from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
    environment = None
    if "environment_public" in packet or row["task"] != "SemanticPlanClarify":
        environment = validate_requirement_environment(audit.get("validation_environment"))
        if environment.protocol_id != bundle["binding"]["protocol_id"]:
            raise ValueError("layer2.protocol: source and label environment must agree")
        if "environment_public" in packet and packet["environment_public"] != public_requirement_environment(environment):
            raise ValueError("layer2.environment: public context differs from the label validation environment")
    if row["task"] == "SemanticPlanClarify":
        validate_information_result(output, bundle)
        return
    if output.get("protocol_id") != environment.protocol_id:
        raise ValueError("layer2.protocol: plan and label environment must agree")
    if row["task"] == "SemanticPlanGenerate":
        if packet["candidate_context"] is not None:
            raise ValueError("layer2.generate: unexpected repair candidate")
        elaborate_semantic_action_plan(output, environment)
        candidate = output
    else:
        context = packet["candidate_context"]
        if not isinstance(context, dict) or context["modification_scope"] != {
                "kind": "replace_step_operations", "step_id": output.get("step_id")}:
            raise ValueError("layer2.repair: patch is outside the authorized step")
        current = context["candidate"]
        candidate = apply_semantic_action_plan_patch(current, output, environment, validate_complete=True)
        if candidate == current:
            raise ValueError("layer2.repair: no-op patch is not a repair label")
    from sylph_tr.requirements.layer1_alignment import check_layer2_alignment
    alignment = check_layer2_alignment(bundle, requirement_environment=environment.normalized, semantic_action_plan=candidate)
    if alignment["has_definite_conflicts"]:
        raise ValueError("layer2.alignment: label changes explicit reviewed source requirements")


def group_leakage(rows):
    """Connected source/family/parent groups cannot cross any dataset partition.

    External parents are included as nodes, so siblings and transitive derivatives
    remain in the same split even when a parent is absent from the exported rows.
    """
    parent = {}

    def find(key):
        parent.setdefault(key, key)
        root = key
        while parent[root] != root:
            root = parent[root]
        while parent[key] != key:
            previous = parent[key]
            parent[key] = root
            key = previous
        return root

    def join(a, b):
        parent[find(b)] = find(a)

    for index, row in enumerate(rows):
        anchor = ("row", index)
        source = row.get("source") if isinstance(row.get("source"), Mapping) else {}
        lineage = row.get("lineage") if isinstance(row.get("lineage"), Mapping) else {}
        keys = [("sample_id", row.get("id")), ("family", row.get("protocol_family")), ("source_hash", source.get("sha256"))]
        if row.get("task") in LAYER2_TASKS:
            keys += [(key, lineage.get(key)) for key in ("source_group", "structure_group")]
            parents = lineage.get("parent_ids", [])
            if isinstance(parents, list):
                keys += [("sample_id", value) for value in parents]
        for kind, value in keys:
            if isinstance(value, str) and value.strip():
                join(anchor, (kind, value))
    groups = defaultdict(list)
    for index, row in enumerate(rows):
        groups[find(("row", index))].append({"index": index, "id": row.get("id"), "split": row.get("split")})
    return [{"code": "data.group_leakage", "path": "rows", "members": members}
            for members in groups.values() if len({str(m["split"]) for m in members}) > 1]
