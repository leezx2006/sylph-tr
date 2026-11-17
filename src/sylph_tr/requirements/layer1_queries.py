"""Deterministic experimental queries derived only from reviewed public facts.

A uses one whole-requirement query; B uses up to six linked-module queries;
C adds modeling questions inside those same query slots. The generator still
receives the complete handoff. Query omissions are explicit, not source edits.
"""
import json
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.layer1_schema import FIELDS, MODULE_BUCKETS, iter_facts

LEGACY_QUERY_VERSION = "sylph-tr.layer1-query-plan/1.0"
PREVIOUS_QUERY_VERSION = "sylph-tr.layer1-query-plan/1.1"
PREVIOUS_QUERY_VERSION_12 = "sylph-tr.layer1-query-plan/1.2"
PREVIOUS_QUERY_VERSION_13 = "sylph-tr.layer1-query-plan/1.3"
PREVIOUS_QUERY_VERSION_14 = "sylph-tr.layer1-query-plan/1.4"
QUERY_VERSION = "sylph-tr.layer1-query-plan/1.5"
QUERY_VERSION_16 = "sylph-tr.layer1-query-plan/1.6"
QUERY_VERSION_17 = "sylph-tr.layer1-query-plan/1.7"
QUERY_VERSION_18 = "sylph-tr.layer1-query-plan/1.8"
PREVIOUS_PREVIEW_QUERY_VERSION = "sylph-tr.layer1-query-preview/1.1"
PREVIOUS_PREVIEW_QUERY_VERSION_12 = "sylph-tr.layer1-query-preview/1.2"
PREVIEW_QUERY_VERSION = "sylph-tr.layer1-query-preview/1.3"
PREVIEW_QUERY_VERSION_16 = "sylph-tr.layer1-query-preview/1.4"
PREVIEW_QUERY_VERSION_17 = "sylph-tr.layer1-query-preview/1.5"
PREVIEW_QUERY_VERSION_18 = "sylph-tr.layer1-query-preview/1.6"
_REFERENCE_TYPES = {"role", "roles", "key", "values", "message", "state", "session", "objects"}
_QUESTIONS = {
    "session": "Which declared values identify this session, which operations create them, and how do its participants retain the binding?",
    "operation": "What are the typed inputs, key uses, produced values and binding semantics of this operation?",
    "key": "What evidence establishes key ownership, availability and trust, and which missing assumptions need clarification?",
    "message": "Which declared local checks and bindings must precede acceptance of this message?",
    "local_check": "What evidence does this check produce and which exact input or transcript does it validate?",
    "state": "How are the declared state lifecycle, initialization and linear or persistent resources represented?",
    "state_access": "Does this access read or consume state, and how is the declared repeat condition represented?",
    "security": "How is the declared goal bound to these participants, data, timing and explicit exceptions?",
}
_FUNCTION_QUESTION = (
    "Which actor, inputs, scope, and state transition implement this declared behavior, "
    "and which parts lack host support?"
)


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _references(fact):
    result = set()
    for name, cell in fact["fields"].items():
        if cell["status"] != "specified" or FIELDS[fact["kind"]][name] not in _REFERENCE_TYPES:
            continue
        value = cell["value"]
        result.update(value if isinstance(value, list) else [value])
    return result


def _retrieval_fields(fact):
    """Keep typed source facts but leave repeated review questions in the handoff."""
    result = {}
    for name, cell in fact["fields"].items():
        projected = {"status": cell["status"]}
        if cell["status"] == "specified":
            projected["value"] = deepcopy(cell["value"])
        elif "cause" in cell:
            projected["cause"] = cell["cause"]
        result[name] = projected
    return result


def build_layer1_queries(bundle, *, strategy="A", max_query_chars=24000, gap_view=None,
                         query_revision="1.5"):
    bundle = validate_handoff(bundle)
    return _build_layer1_queries(bundle, strategy=strategy, max_query_chars=max_query_chars,
                                 gap_view=gap_view, query_revision=query_revision)


def preview_layer1_queries(request, proposal, draft, *, strategy="A", max_query_chars=24000,
                           query_revision="1.5"):
    """Rehearse A/B/C retrieval on an exact unreviewed draft, never a handoff.

    The preview schema is deliberately distinct from the production query
    plan. It cannot certify the draft, authorize generation, or replace the
    host-created reviewed layer1_output.
    """
    from sylph_tr.requirements.requirement_outline import source_bound_draft

    if strategy not in {"A", "B", "C"} or not isinstance(draft, dict):
        raise ValueError("layer1.preview: A/B/C and an unreviewed draft required")
    fresh = source_bound_draft(request, proposal, draft, allow_legacy_consistency=True)
    if fresh["accepted"] is not False or fresh["semantic_fidelity_passed"] is not False:
        raise ValueError("layer1.preview: draft differs from the source-bound proposal")
    sections = {name: {"text": section["text"], "retain_unknown": bool(section["question"]),
                       "origin": "unreviewed_proposal"}
                for name, section in fresh["sections"].items()}
    provisional = {"structure": fresh["structure"], "sections": sections,
                   "content_sha256": fresh["draft_sha256"]}
    plan = _build_layer1_queries(provisional, strategy=strategy,
                                 max_query_chars=max_query_chars, query_revision=query_revision)
    plan["schema_version"] = (PREVIEW_QUERY_VERSION_18 if query_revision == "1.8"
                              else PREVIEW_QUERY_VERSION_17 if query_revision == "1.7"
                              else PREVIEW_QUERY_VERSION_16 if query_revision == "1.6"
                              else PREVIEW_QUERY_VERSION if query_revision == "1.5"
                              else PREVIOUS_PREVIEW_QUERY_VERSION_12 if query_revision == "1.4"
                              else PREVIOUS_PREVIEW_QUERY_VERSION)
    plan["query_plan_sha256"] = canonical_sha256({k: v for k, v in plan.items() if k != "query_plan_sha256"})
    body = {"schema_version": ("sylph-tr.layer1-retrieval-preview/1.6" if query_revision == "1.8"
                               else "sylph-tr.layer1-retrieval-preview/1.5" if query_revision == "1.7"
                               else "sylph-tr.layer1-retrieval-preview/1.4" if query_revision == "1.6"
                               else "sylph-tr.layer1-retrieval-preview/1.3" if query_revision == "1.5"
                               else "sylph-tr.layer1-retrieval-preview/1.2" if query_revision == "1.4"
                               else "sylph-tr.layer1-retrieval-preview/1.1"),
            "status": "unreviewed_retrieval_preview_only", "source_draft_sha256": fresh["draft_sha256"],
            "query_plan": plan, "normal_generation_eligible": False,
            "runtime_admission_granted": False, "proof_authority": "none"}
    return {**body, "preview_sha256": canonical_sha256(body)}


def _build_deduplicated_queries(bundle, *, strategy, max_query_chars, relation_first=False,
                                query_version=None):
    """Put every module's source facts ahead of advisory context in B/C.

    Object details appear once per query. Fact references retain stable IDs,
    so repeated checklist items do not spend the budget on the same object.
    """
    structure = bundle["structure"]
    facts = {fact["id"]: fact for _, _, fact in iter_facts(structure)}
    modules = {name: [fact["id"] for module, _, fact in iter_facts(structure) if module == name]
               for name in MODULE_BUCKETS}
    objects = {row["id"]: {key: row[key] for key in ("id", "kind", "name", "aliases", "scope")}
               for row in structure["objects"]}
    references = {identity: _references(fact) for identity, fact in facts.items()}
    queries = []
    for name in MODULE_BUCKETS:
        content = {"modules": [name], "sections": [], "facts": [], "objects": [],
                   "relations": [], "modeling_questions": []}
        queries.append({"id": name, "modules": [name], "fact_ids": [],
                        "linked_fact_ids": [], "text": _json(content)})
    used_chars = sum(len(row["text"]) for row in queries)
    delivered = set()

    def append(query, key, item, *, limit=max_query_chars, object_ids=()):
        nonlocal used_chars
        content = json.loads(query["text"])
        content[key].append(item)
        if key == "facts":
            known = {row["id"] for row in content["objects"]}
            content["objects"].extend(objects[identity] for identity in object_ids
                                      if identity in objects and identity not in known)
            content["objects"].sort(key=lambda row: row["id"])
        revised = _json(content)
        delta = len(revised) - len(query["text"])
        if used_chars + delta > limit:
            return False
        query["text"] = revised
        used_chars += delta
        return True

    def fact_row(identity):
        fact = facts[identity]
        object_ids = sorted(ref for ref in references[identity] if ref in objects)
        return {"id": identity, "kind": fact["kind"],
                "fields": _retrieval_fields(fact), "object_ids": object_ids}, object_ids

    # Round robin prevents a single dense module from consuming the shared
    # budget before other modules receive their first source fact.
    own_ids = [modules[query["id"]] for query in queries]
    for ordinal in range(max(map(len, own_ids), default=0)):
        for query, identities in zip(queries, own_ids):
            if ordinal >= len(identities):
                continue
            identity = identities[ordinal]
            row, object_ids = fact_row(identity)
            if append(query, "facts", row, object_ids=object_ids):
                query["fact_ids"].append(identity)
                delivered.add(identity)

    advisory_limit = max_query_chars - min(1024, max_query_chars // 8)
    if relation_first:
        # A compact relation is more useful than repeating its other endpoint's
        # full fact. The complete L2 input retains both facts and source spans.
        for query in queries:
            own_selected = set(query["fact_ids"])
            for relation in structure["relations"]:
                if relation["from_id"] in own_selected or relation["to_id"] in own_selected:
                    append(query, "relations",
                           {key: relation[key] for key in ("id", "kind", "from_id", "to_id")},
                           limit=advisory_limit)

    # Summaries remain in the complete L2 input. Include them in retrieval
    # only after source facts, with omissions visible through the query text.
    for query in queries:
        name = query["id"]
        append(query, "sections", {"module": name,
               **{key: bundle["sections"][name][key]
                  for key in ("text", "retain_unknown", "origin")}})

    for query in queries:
        own = set(modules[query["id"]])
        refs = set().union(*(references[identity] for identity in own)) if own else set()
        linked = {identity for identity in facts if identity not in own and references[identity] & refs}
        for relation in structure["relations"]:
            if relation["from_id"] in own and relation["to_id"] in facts:
                linked.add(relation["to_id"])
            if relation["to_id"] in own and relation["from_id"] in facts:
                linked.add(relation["from_id"])
        for identity in sorted(linked):
            row, object_ids = fact_row(identity)
            if append(query, "facts", row, limit=advisory_limit, object_ids=object_ids):
                query["linked_fact_ids"].append(identity)
                delivered.add(identity)
    for query in queries:
        selected = set(query["fact_ids"] + query["linked_fact_ids"])
        already = {row["id"] for row in json.loads(query["text"])["relations"]}
        for relation in structure["relations"]:
            if (relation["id"] not in already and relation["from_id"] in selected
                    and relation["to_id"] in selected):
                append(query, "relations",
                       {key: relation[key] for key in ("id", "kind", "from_id", "to_id")},
                       limit=advisory_limit)

    questions = []
    question_texts = {**_QUESTIONS, "function": _FUNCTION_QUESTION}
    if strategy == "C":
        urgent = {identity for statement in structure["statements"]
                  if statement["status"] == "unsupported" for identity in statement["fact_ids"]}
        candidates = [sorted((identity for identity in query["fact_ids"]
                              if facts[identity]["kind"] in question_texts),
                             key=lambda identity: (identity not in urgent, identity))
                      for query in queries]
        for ordinal in range(max(map(len, candidates), default=0)):
            for query, identities in zip(queries, candidates):
                if ordinal >= len(identities):
                    continue
                identity = identities[ordinal]
                question = {"fact_id": identity, "text": question_texts[facts[identity]["kind"]],
                            "authority": "retrieval_question_not_source_fact"}
                if append(query, "modeling_questions", question):
                    questions.append(question)
    body = {"schema_version": query_version or (QUERY_VERSION_16 if relation_first else QUERY_VERSION),
            "strategy": strategy,
            "layer1_output_sha256": bundle["content_sha256"],
            "budget": {"max_queries": 6, "max_query_chars": max_query_chars,
                       "max_units": 3, "max_operators": 8, "max_atomic_operators": 8,
                       "budget_unit": "characters_and_query_slots_not_model_tokens"},
            "queries": queries, "derived_questions": questions,
            "omitted_fact_ids": sorted(set(facts) - delivered),
            "omitted_question_fact_ids": sorted(
                {identity for identity, fact in facts.items() if fact["kind"] in question_texts}
                - {row["fact_id"] for row in questions}) if strategy == "C" else [],
            "proof_authority": "none"}
    if relation_first:
        delivered_relations = {row["id"] for query in queries
                               for row in json.loads(query["text"])["relations"]}
        body["omitted_relation_ids"] = sorted({row["id"] for row in structure["relations"]}
                                              - delivered_relations)
    return {**body, "query_plan_sha256": canonical_sha256(body)}


def _build_compact_whole_query(bundle, *, max_query_chars):
    """Keep each shared object once, then spend the single A slot on source links."""
    structure = bundle["structure"]
    facts = [fact for _, _, fact in iter_facts(structure)]
    objects = {row["id"]: {key: row[key] for key in ("id", "kind", "name", "aliases", "scope")}
               for row in structure["objects"]}
    content = {"modules": list(MODULE_BUCKETS), "sections": [], "facts": [],
               "objects": [], "relations": [], "modeling_questions": []}
    used_objects, delivered_facts, delivered_relations = set(), set(), set()

    def append(key, item, *, object_ids=()):
        trial = deepcopy(content)
        trial[key].append(item)
        for identity in object_ids:
            if identity in objects and identity not in used_objects:
                trial["objects"].append(objects[identity])
        trial["objects"].sort(key=lambda row: row["id"])
        if len(_json(trial)) > max_query_chars:
            return False
        content.update(trial)
        used_objects.update(identity for identity in object_ids if identity in objects)
        return True

    for fact in facts:
        object_ids = sorted(identity for identity in _references(fact) if identity in objects)
        if append("facts", {"id": fact["id"], "kind": fact["kind"],
                            "fields": _retrieval_fields(fact), "object_ids": object_ids},
                  object_ids=object_ids):
            delivered_facts.add(fact["id"])
    for relation in structure["relations"]:
        if (relation["from_id"] in delivered_facts and relation["to_id"] in delivered_facts
                and append("relations", {key: relation[key]
                                         for key in ("id", "kind", "from_id", "to_id")})):
            delivered_relations.add(relation["id"])
    for name in MODULE_BUCKETS:
        append("sections", {"module": name,
                            **{key: bundle["sections"][name][key]
                               for key in ("text", "retain_unknown", "origin")}})
    query = {"id": "whole", "modules": list(MODULE_BUCKETS),
             "fact_ids": [fact["id"] for fact in facts if fact["id"] in delivered_facts],
             "linked_fact_ids": [], "text": _json(content)}
    body = {"schema_version": QUERY_VERSION_17, "strategy": "A",
            "layer1_output_sha256": bundle["content_sha256"],
            "budget": {"max_queries": 6, "max_query_chars": max_query_chars,
                       "max_units": 3, "max_operators": 8, "max_atomic_operators": 8,
                       "budget_unit": "characters_and_query_slots_not_model_tokens"},
            "queries": [query], "derived_questions": [],
            "omitted_fact_ids": sorted({fact["id"] for fact in facts} - delivered_facts),
            "omitted_relation_ids": sorted({row["id"] for row in structure["relations"]}
                                           - delivered_relations),
            "omitted_question_fact_ids": [], "proof_authority": "none"}
    return {**body, "query_plan_sha256": canonical_sha256(body)}


def _build_logic_aware_queries(bundle, *, strategy, max_query_chars):
    """Project source alternatives before advisory query text, with omissions visible.

    This is a versioned retrieval projection. The complete Layer 2 packet keeps
    every group and its exact source even if the bounded search text omits one.
    """
    structure = bundle["structure"]
    groups = structure.get("logic_groups", ())
    fact_modules = {fact["id"]: module for module, _, fact in iter_facts(structure)}
    statements = {row["id"]: row for row in structure["statements"]}
    projections = {}
    targets = {}
    for group in groups:
        projections[group["id"]] = {key: deepcopy(group[key]) for key in
                                    ("id", "operator", "alternatives", "statement_ids")}
        linked_modules = {fact_modules[fact_id] for statement_id in group["statement_ids"]
                          for fact_id in statements[statement_id]["fact_ids"] if fact_id in fact_modules}
        targets[group["id"]] = (["whole"] if strategy == "A" else
                                [module for module in MODULE_BUCKETS if module in linked_modules]
                                or ["goals"])
    projection_cost = sum((len(_json(projections[group["id"]])) + 32) * len(targets[group["id"]])
                          for group in groups)
    base_limit = max(1200, max_query_chars - min(max_query_chars - 1200, projection_cost))
    if strategy == "A":
        base = _build_compact_whole_query(bundle, max_query_chars=base_limit)
    else:
        base = _build_deduplicated_queries(bundle, strategy=strategy, max_query_chars=base_limit,
                                           relation_first=True, query_version=QUERY_VERSION_17)
    used = sum(len(row["text"]) for row in base["queries"])
    by_id = {row["id"]: row for row in base["queries"]}
    omitted = set()
    for group in groups:
        projection = projections[group["id"]]
        for query_id in targets[group["id"]]:
            query = by_id[query_id]
            content = json.loads(query["text"])
            content.setdefault("logic_groups", []).append(projection)
            revised = _json(content)
            delta = len(revised) - len(query["text"])
            if used + delta > max_query_chars:
                omitted.add(group["id"])
                continue
            query["text"] = revised
            used += delta
    body = {key: deepcopy(value) for key, value in base.items() if key != "query_plan_sha256"}
    body["schema_version"] = QUERY_VERSION_18
    body["budget"]["max_query_chars"] = max_query_chars
    body["omitted_logic_group_ids"] = sorted(omitted)
    return {**body, "query_plan_sha256": canonical_sha256(body)}


def _build_layer1_queries(bundle, *, strategy="A", max_query_chars=24000, gap_view=None,
                          query_revision="1.5"):
    if (strategy not in {"A", "B", "C", "D"} or query_revision not in {"1.3", "1.4", "1.5", "1.6", "1.7", "1.8"}
            or (query_revision in {"1.7", "1.8"} and strategy == "D")
            or type(max_query_chars) is not int or not 1200 <= max_query_chars <= 24000):
        raise ValueError("layer1.query: unsupported strategy or query budget")
    if bundle["structure"].get("logic_groups") and query_revision != "1.8":
        raise ValueError("layer1.query: source logic groups require query revision 1.8")
    if query_revision == "1.8":
        return _build_logic_aware_queries(bundle, strategy=strategy, max_query_chars=max_query_chars)
    if query_revision == "1.7" and strategy == "A":
        return _build_compact_whole_query(bundle, max_query_chars=max_query_chars)
    if query_revision in {"1.5", "1.6", "1.7"} and strategy in {"B", "C"}:
        return _build_deduplicated_queries(bundle, strategy=strategy,
                                           max_query_chars=max_query_chars,
                                           relation_first=query_revision in {"1.6", "1.7"},
                                           query_version=QUERY_VERSION_17 if query_revision == "1.7" else None)
    if strategy == 'D':
        if (not isinstance(gap_view, dict) or gap_view['binding']['layer1_output_sha256'] != bundle['content_sha256']
                or gap_view.get('gap_view_sha256') != canonical_sha256({k:v for k,v in gap_view.items() if k != 'gap_view_sha256'})):
            raise ValueError('layer1.query: current host-derived gap view required')
    structure = bundle["structure"]
    facts = {f["id"]: f for _, _, f in iter_facts(structure)}
    modules = {name: [f["id"] for module, _, f in iter_facts(structure) if module == name] for name in MODULE_BUCKETS}
    objects = {o["id"]: {k: o[k] for k in ("id", "kind", "name", "aliases", "scope")} for o in structure["objects"]}
    references = {identity: _references(fact) for identity, fact in facts.items()}
    groups = [("whole", list(MODULE_BUCKETS))] if strategy == "A" or strategy == 'D' and max_query_chars < 3600 else [(m, [m]) for m in MODULE_BUCKETS]
    if strategy in {"B", "C"}:
        # Give a dense module (for example, a normative checklist) room for
        # its own facts. The same source-only weights apply to B and C.
        weights = []
        for _, names in groups:
            own = [fid for name in names for fid in modules[name]]
            fact_rows = []
            for fid in own:
                fact = facts[fid]
                fact_rows.append({"id": fid, "kind": fact["kind"], "fields": _retrieval_fields(fact),
                                  "objects": [objects[ref] for ref in sorted(references[fid]) if ref in objects]})
            sections = [{"module": name, **{key: bundle["sections"][name][key]
                         for key in ("text", "retain_unknown", "origin")}} for name in names]
            weights.append(max(1, len(_json(fact_rows)) + len(_json(sections))))
        floor = min(256, max_query_chars // (2 * len(groups)))
        available = max_query_chars - floor * len(groups)
        query_budgets = [floor + available * weight // sum(weights) for weight in weights]
        for index in range(max_query_chars - sum(query_budgets)):
            query_budgets[index] += 1
    else:
        query_budgets = [max_query_chars // len(groups)] * len(groups)
    queries, questions, delivered, delivered_gaps = [], [], set(), set()
    linked_candidates = {}
    for (identity, names), per_query in zip(groups, query_budgets):
        own = [f for name in names for f in modules[name]]
        linked = set()
        if strategy != "A":
            refs = set().union(*(references[f] for f in own))
            linked.update(f for f in facts if references[f] & refs)
            for relation in structure["relations"]:
                if relation["from_id"] in own and relation["to_id"] in facts:
                    linked.add(relation["to_id"])
                if relation["to_id"] in own and relation["from_id"] in facts:
                    linked.add(relation["from_id"])
        linked.difference_update(own)
        linked_candidates[identity] = sorted(linked)
        content = {"modules": names, "sections": [], "facts": [], "relations": [], "modeling_questions": []}
        selected = []

        def append_bounded(key, row):
            content[key].append(row)
            if len(_json(content)) > per_query:
                content[key].pop()
                return False
            return True

        if strategy == 'D':
            content.update(context_binding=gap_view['binding'], gaps=[], candidate_gaps=[])
            for gap in gap_view['items']:
                if gap['module'] in names or gap['module'] in {'objects', 'statements'}:
                    if append_bounded('gaps', gap):
                        delivered_gaps.add(gap['id'])
            for gap in gap_view['candidate_gaps']:
                append_bounded('candidate_gaps', gap)
        for fid in [*own, *(sorted(linked) if query_revision == "1.3" else [])]:
            fact = facts[fid]
            row = {"id": fact["id"], "kind": fact["kind"], "fields": _retrieval_fields(fact)}
            row["objects"] = [objects[ref] for ref in sorted(references[fid]) if ref in objects]
            if append_bounded("facts", row):
                selected.append(fid)
                delivered.add(fid)
        for name in names:
            # Proposal text and source locations remain in the full model
            # input; repeating them here would reweight superseded summaries.
            append_bounded("sections", {"module": name, **{key: bundle["sections"][name][key]
                           for key in ("text", "retain_unknown", "origin")}})
        for relation in structure["relations"]:
            if relation["from_id"] in selected and relation["to_id"] in selected:
                append_bounded("relations", {k: relation[k] for k in ("id", "kind", "from_id", "to_id")})
        queries.append({"id": identity, "modules": names, "fact_ids": [f for f in selected if f in own],
                        "linked_fact_ids": [f for f in selected if f in linked], "text": _json(content)})
    if query_revision in {"1.4", "1.5", "1.6"} and strategy in {"B", "C"}:
        # Module quotas reserve space for dense modules, but unused capacity
        # belongs to source facts before repeated cross-module context or
        # optional modeling questions.
        used_chars = sum(len(query["text"]) for query in queries)
        for query in queries:
            own_ids = [fid for name in query["modules"] for fid in modules[name]]
            for fid in own_ids:
                if fid in query["fact_ids"]:
                    continue
                fact = facts[fid]
                row = {"id": fid, "kind": fact["kind"], "fields": _retrieval_fields(fact),
                       "objects": [objects[ref] for ref in sorted(references[fid]) if ref in objects]}
                content = json.loads(query["text"])
                content["facts"].append(row)
                revised = _json(content)
                delta = len(revised) - len(query["text"])
                if used_chars + delta <= max_query_chars:
                    query["text"] = revised
                    query["fact_ids"].append(fid)
                    delivered.add(fid)
                    used_chars += delta
        advisory_limit = max_query_chars - min(1024, max_query_chars // 8)
        for query in queries:
            for fid in linked_candidates[query["id"]]:
                fact = facts[fid]
                row = {"id": fid, "kind": fact["kind"], "fields": _retrieval_fields(fact),
                       "objects": [objects[ref] for ref in sorted(references[fid]) if ref in objects]}
                content = json.loads(query["text"])
                content["facts"].append(row)
                revised = _json(content)
                delta = len(revised) - len(query["text"])
                if used_chars + delta <= advisory_limit:
                    query["text"] = revised
                    query["linked_fact_ids"].append(fid)
                    used_chars += delta
        for query in queries:
            content = json.loads(query["text"])
            selected = set(query["fact_ids"] + query["linked_fact_ids"])
            present_relations = {row["id"] for row in content["relations"]}
            for relation in structure["relations"]:
                if (relation["id"] in present_relations or relation["from_id"] not in selected
                        or relation["to_id"] not in selected):
                    continue
                content["relations"].append({k: relation[k] for k in ("id", "kind", "from_id", "to_id")})
                revised = _json(content)
                delta = len(revised) - len(query["text"])
                if used_chars + delta <= advisory_limit:
                    query["text"] = revised
                    used_chars += delta
                else:
                    content["relations"].pop()
    if strategy == "C":
        # First freeze exactly B's facts, links, sections and relations. Then
        # spend the shared *total* remaining budget on questions. Per-module
        # shares prevent source facts from crowding each other out, but idle
        # capacity in one module need not starve another module's questions.
        question_texts = {**_QUESTIONS, **({"function": _FUNCTION_QUESTION} if query_revision in {"1.4", "1.5", "1.6"} else {})}
        urgent = {fid for statement in structure["statements"] if statement["status"] == "unsupported"
                  for fid in statement["fact_ids"]} if query_revision in {"1.4", "1.5", "1.6"} else set()
        candidate_ids = [sorted((fid for fid in query["fact_ids"] if facts[fid]["kind"] in question_texts),
                                key=lambda fid: fid not in urgent) for query in queries]
        used_chars = sum(len(query["text"]) for query in queries)
        for ordinal in range(max(map(len, candidate_ids), default=0)):
            for query, ids in zip(queries, candidate_ids):
                if ordinal >= len(ids):
                    continue
                fid = ids[ordinal]
                question = {"fact_id": fid, "text": question_texts[facts[fid]["kind"]],
                            "authority": "retrieval_question_not_source_fact"}
                content = json.loads(query["text"])
                content["modeling_questions"].append(question)
                revised = _json(content)
                if used_chars + len(revised) - len(query["text"]) <= max_query_chars:
                    used_chars += len(revised) - len(query["text"])
                    query["text"] = revised
                    questions.append(question)
    body = {"schema_version": QUERY_VERSION_16 if query_revision == "1.6" else
            QUERY_VERSION if query_revision == "1.5" else
            PREVIOUS_QUERY_VERSION_14 if query_revision == "1.4" else PREVIOUS_QUERY_VERSION_13,
            "strategy": strategy, "layer1_output_sha256": bundle["content_sha256"],
            "budget": {"max_queries": 6, "max_query_chars": max_query_chars, "max_units": 3, "max_operators": 8,
                       "max_atomic_operators": 8, "budget_unit": "characters_and_query_slots_not_model_tokens"},
            "queries": queries, "derived_questions": questions, "omitted_fact_ids": sorted(set(facts) - delivered),
            "omitted_question_fact_ids": sorted(
                {fid for fid, fact in facts.items() if fact["kind"] in question_texts}
                - {question["fact_id"] for question in questions}) if strategy == "C" else [],
            "proof_authority": "none"}
    if strategy == 'D':
        body['gap_view_sha256'] = gap_view['gap_view_sha256']
        body['omitted_gap_ids'] = sorted(g['id'] for g in gap_view['items'] if g['id'] not in delivered_gaps)
    if query_revision == "1.6":
        delivered_relations = {row["id"] for query in queries
                               for row in json.loads(query["text"])["relations"]}
        body["omitted_relation_ids"] = sorted({row["id"] for row in structure["relations"]}
                                              - delivered_relations)
    return {**body, "query_plan_sha256": canonical_sha256(body)}


def validate_layer1_query_plan(plan):
    if (not isinstance(plan, dict) or plan.get("schema_version") not in {
            LEGACY_QUERY_VERSION, PREVIOUS_QUERY_VERSION, PREVIOUS_QUERY_VERSION_12,
            PREVIOUS_QUERY_VERSION_13, PREVIOUS_QUERY_VERSION_14, QUERY_VERSION,
            QUERY_VERSION_16, QUERY_VERSION_17, QUERY_VERSION_18}
            or plan.get("strategy") not in {"A", "B", "C", "D"}
            or plan.get("query_plan_sha256") != canonical_sha256({k: v for k, v in plan.items() if k != "query_plan_sha256"})):
        raise ValueError("layer1.query: invalid query plan or checksum")
    if plan["schema_version"] in {PREVIOUS_QUERY_VERSION, PREVIOUS_QUERY_VERSION_12,
                                   PREVIOUS_QUERY_VERSION_13, PREVIOUS_QUERY_VERSION_14,
                                   QUERY_VERSION, QUERY_VERSION_16, QUERY_VERSION_17,
                                   QUERY_VERSION_18} and (
            not isinstance(plan.get("omitted_question_fact_ids"), list)
            or any(not isinstance(fid, str) for fid in plan["omitted_question_fact_ids"])):
        raise ValueError("layer1.query: omitted question ledger required")
    if (plan["schema_version"] in {QUERY_VERSION_16, QUERY_VERSION_17, QUERY_VERSION_18}
            and (not isinstance(plan.get("omitted_relation_ids"), list)
                 or any(not isinstance(identity, str) for identity in plan["omitted_relation_ids"]))):
        raise ValueError("layer1.query: omitted relation ledger required")
    if plan["schema_version"] == QUERY_VERSION_18:
        omitted = plan.get("omitted_logic_group_ids")
        if (not isinstance(omitted, list) or len(set(omitted)) != len(omitted)
                or any(not isinstance(identity, str) for identity in omitted)):
            raise ValueError("layer1.query: omitted source-logic ledger required")
        for query in plan.get("queries", ()):
            try:
                content = json.loads(query["text"])
            except (ValueError, KeyError, TypeError) as exc:
                raise ValueError("layer1.query: invalid source-logic query text") from exc
            groups = content.get("logic_groups", [])
            if (not isinstance(groups, list) or any(not isinstance(row, dict)
                                                   or not isinstance(row.get("id"), str) for row in groups)
                    or len({row["id"] for row in groups}) != len(groups)):
                raise ValueError("layer1.query: duplicate or invalid projected source logic")
    queries = plan.get("queries", [])
    if (not queries or len(queries) > 6 or len({q["id"] for q in queries}) != len(queries)
            or sum(len(q["text"]) for q in queries) > plan["budget"]["max_query_chars"]
            or plan.get("proof_authority") != "none"):
        raise ValueError("layer1.query: query budget or authority differs")
