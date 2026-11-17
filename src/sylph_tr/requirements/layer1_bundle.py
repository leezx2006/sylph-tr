"""Source-bound structured requirements and explicit field review.

Validation proves shape/provenance only. Confirmation is a recorded user action,
not an entailment check. Executable semantics remain owned by the existing
Requirement Semantic Plan / RequirementEnvironment / Semantic Action Plan.
"""
from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_schema import (
    BUNDLE_VERSION, FIELDS, MODULE_BUCKETS, STRUCTURE_VERSION, STRUCTURE_VERSION_11, STRUCTURE_VERSION_12,
    STRUCTURE_VERSION_13, STRUCTURE_VERSION_14,
    cell_schema, iter_facts,
    proposal_structure, structure_schema,
)


class Layer1StructureError(ValueError):
    """A source-bound structure failure with a stable machine target."""

    def __init__(self, message, *, code, path, source=None, actual=None):
        super().__init__(message)
        self.diagnostic = {'schema_version': 'sylph-tr.layer1-structure-diagnostic/1.0',
            'code': code, 'path': path, 'actual': actual,
            'stage': 'source_compile', 'repairable': False,
            'document_id': source.get('document_id') if isinstance(source, dict) else None,
            'source_positions': deepcopy(source.get('spans', []))
                if isinstance(source, dict) else []}


def _schema_failure(proposal, violation):
    """Turn a wire-schema violation into a source-aware compiler target."""
    wire_path = str(violation.get('path', '$'))
    parts = (re.findall(r'[^.\[\]]+|\[\d+\]', wire_path[2:])
             if wire_path.startswith('$.') else [])
    parts = [part[1:-1] if part.startswith('[') else part for part in parts]
    path = ('/' + '/'.join(part.replace('~', '~0').replace('/', '~1')
                          for part in parts)) if parts else '$'
    node = proposal
    source = None
    missing = object()
    for part in parts:
        if isinstance(node, dict):
            if isinstance(node.get('source'), dict):
                source = node['source']
            node = node.get(part, missing)
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            node = missing
        if node is missing:
            break
    error = Layer1StructureError(f"layer1.schema: {violation.get('code', 'invalid structure')}",
        code=violation.get('code', 'layer1.schema.invalid'), path=path,
        source=source, actual=violation.get('actual') if node is missing else node)
    error.diagnostic.update(schema_path=wire_path,
        expected_kind=deepcopy(violation.get('expected')))
    return error


def _duplicate_index(values):
    seen = set()
    for index, value in enumerate(values):
        if value in seen:
            return index
        seen.add(value)
    return None


def _documents(documents):
    if not isinstance(documents, list) or not 1 <= len(documents) <= 128:
        raise ValueError("layer1.documents: require bounded source documents")
    result = {}
    for doc in documents:
        if (not isinstance(doc, dict) or set(doc) != {"id", "kind", "text"}
                or not isinstance(doc["id"], str) or not doc["id"] or doc["id"] in result
                or doc["kind"] not in ("original", "original_addendum", "user_supplement",
                                       "user_requirement", "modeling_choice")
                or not isinstance(doc["text"], str) or not doc["text"].strip() or len(doc["text"]) > 40000):
            raise ValueError("layer1.documents: invalid, duplicate or empty document")
        result[doc["id"]] = doc
    if "original" not in result or result["original"]["kind"] != "original":
        raise ValueError("layer1.documents: original source required")
    if sum(d["kind"] == "original" for d in result.values()) != 1:
        raise ValueError("layer1.documents: only one original source")
    return result


def _source(source, docs, *, structure_version=None, path='$'):
    from sylph_tr.requirements.layer1_schema import source_schema
    if not validate_json_schema(source, source_schema(version=structure_version))["passed"]:
        raise Layer1StructureError("layer1.source: invalid provenance",
            code='layer1.source.schema', path=path, source=source)
    doc = docs.get(source["document_id"])
    if doc is None:
        raise Layer1StructureError("layer1.source: missing source document",
            code='layer1.source.missing_document', path=path + '/document_id',
            source=source, actual=source['document_id'])
    authority = {
        "original_explicit": {"original", "original_addendum"},
        "user_supplement": {"user_supplement", "user_requirement"},
        "modeling_choice": {"modeling_choice"},
        # Keep historical interpretation records readable. Their source still
        # identifies the document; this label does not establish entailment.
        "model_interpretation": {"original", "original_addendum", "user_supplement",
                                 "user_requirement", "modeling_choice"},
    }
    if doc["kind"] not in authority[source["kind"]]:
        raise Layer1StructureError(
            "layer1.source: provenance kind conflicts with document authority",
            code='layer1.source.authority', path=path + '/kind',
            source=source, actual=source['kind'])
    for index, span in enumerate(source["spans"]):
        if not 0 <= span["start"] < span["end"] <= len(doc["text"]) or doc["text"][span["start"]:span["end"]] != span["quote"]:
            raise Layer1StructureError("layer1.source: exact source position and quotation required",
                code='layer1.source.position', path=path + f'/spans/{index}',
                source=source, actual=span)


def validate_structure(value, documents):
    docs = _documents(documents)
    if not isinstance(value, dict):
        raise Layer1StructureError('layer1.schema: structure must be an object',
            code='schema.type', path='$', actual=value)
    proposal = proposal_structure(value)
    version = proposal.get("schema_version")
    if version not in {STRUCTURE_VERSION, STRUCTURE_VERSION_11,
                       STRUCTURE_VERSION_12, STRUCTURE_VERSION_13, STRUCTURE_VERSION_14}:
        raise Layer1StructureError('layer1.schema: unsupported structure version',
            code='layer1.schema.unsupported_version', path='/schema_version',
            actual=version)
    report = validate_json_schema(proposal, structure_schema(version=version),
                                  explain_any_of=True)
    if not report["passed"]:
        violation = next((row for row in report['violations']
                          if row['code'] != 'schema.any_of'), report['violations'][0])
        raise _schema_failure(proposal, violation)
    if version in {STRUCTURE_VERSION_11, STRUCTURE_VERSION_12}:
        for index, fact in enumerate(proposal["modules"]["initial_trust"]["facts"]):
            acquisition = fact["fields"].get("acquisition", {}) if fact["kind"] == "key" else {}
            if acquisition.get("status") == "specified" and acquisition.get("value") == "network":
                raise Layer1StructureError(
                    "layer1.trust_boundary: network-observed key belongs in interaction",
                    code='layer1.trust_boundary.network_key_module',
                    path=f'/modules/initial_trust/facts/{index}/fields/acquisition/value',
                    source=fact['source'], actual='network')
    identities = set()
    rows = [*((row, f'/objects/{index}') for index, row in enumerate(proposal["objects"])),
            *((fact, path) for _, path, fact in iter_facts(proposal)),
            *((row, f'/relations/{index}') for index, row in enumerate(proposal["relations"])),
            *((row, f'/statements/{index}') for index, row in enumerate(proposal["statements"])),
            *((row, f'/logic_groups/{index}') for index, row in enumerate(proposal.get("logic_groups", ())))]
    for row, path in rows:
        if row["id"] in identities:
            raise Layer1StructureError(f"layer1.id: duplicate {row['id']}",
                code='layer1.id.duplicate', path=path + '/id',
                source=row['source'], actual=row['id'])
        identities.add(row["id"])
        _source(row["source"], docs, structure_version=version,
                path=path + '/source')
    if version in {STRUCTURE_VERSION_12, STRUCTURE_VERSION_13, STRUCTURE_VERSION_14}:
        object_ids = {row["id"] for row in proposal["objects"]}
        statements = {row["id"]: row for row in proposal["statements"]}
        for group_index, group in enumerate(proposal["logic_groups"]):
            group_path = f'/logic_groups/{group_index}'
            source_text = re.sub(r"\s+", " ", " ".join(
                span["quote"] for span in group["source"]["spans"])).strip()
            duplicate = _duplicate_index(group["statement_ids"])
            if duplicate is not None:
                raise Layer1StructureError("layer1.logic: duplicate statement reference",
                    code='layer1.logic.duplicate_statement_reference',
                    path=f'{group_path}/statement_ids/{duplicate}', source=group['source'],
                    actual=group['statement_ids'][duplicate])
            for statement_index, statement_id in enumerate(group["statement_ids"]):
                statement = statements.get(statement_id)
                if statement is None or not _relation_cites_statement(group, statement):
                    raise Layer1StructureError(
                        "layer1.logic: statement must cite the group's exact source span",
                        code='layer1.logic.statement_source_mismatch',
                        path=f'{group_path}/statement_ids/{statement_index}',
                        source=group['source'], actual=statement_id)
            for alternative_index, alternative in enumerate(group["alternatives"]):
                alternative_path = f'{group_path}/alternatives/{alternative_index}'
                branch_text = re.sub(r"\s+", " ", alternative["text"]).strip()
                if not branch_text or branch_text not in source_text:
                    raise Layer1StructureError(
                        "layer1.logic: alternative text must be an exact cited source fragment",
                        code='source.logic_alternative_not_cited',
                        path=f'{alternative_path}/text', source=group['source'],
                        actual=alternative['text'])
                if alternative["id"] in identities:
                    raise Layer1StructureError("layer1.logic: duplicate alternative identity",
                        code='layer1.logic.duplicate_alternative_identity',
                        path=f'{alternative_path}/id', source=group['source'],
                        actual=alternative['id'])
                identities.add(alternative["id"])
                duplicate = _duplicate_index(alternative["object_ids"])
                if duplicate is not None:
                    raise Layer1StructureError("layer1.logic: duplicate object reference",
                        code='layer1.logic.duplicate_object_reference',
                        path=f'{alternative_path}/object_ids/{duplicate}',
                        source=group['source'], actual=alternative['object_ids'][duplicate])
                for object_index, identity in enumerate(alternative["object_ids"]):
                    if identity not in object_ids:
                        raise Layer1StructureError(
                            "layer1.logic: alternative references missing object",
                            code='layer1.logic.missing_object',
                            path=f'{alternative_path}/object_ids/{object_index}',
                            source=group['source'], actual=identity)
    versions = {identity: text_sha256(doc["text"]) for identity, doc in docs.items()}
    if "source_versions" in value and value["source_versions"] != versions:
        raise Layer1StructureError(
            "layer1.source_version: source changed; re-extract or explicitly review a new revision",
            code='layer1.source_version.changed', path='/source_versions',
            actual=value['source_versions'])
    return {**proposal, "source_versions": versions}


def unresolved_items(structure):
    rows = []
    for module, path, fact in iter_facts(structure):
        for name, cell in fact["fields"].items():
            if cell["status"] not in ("specified", "not_applicable"):
                rows.append({"id": f"{fact['id']}/{name}", "fact_id": fact["id"], "module": module,
                             "field": name, "path": f"{path}/fields/{name}", **deepcopy(cell)})
    for index, obj in enumerate(structure["objects"]):
        if obj["scope"]["status"] != "specified":
            rows.append({"id": f"{obj['id']}/scope", "fact_id": obj["id"], "module": "objects", "field": "scope",
                         "path": f"/objects/{index}/scope", **deepcopy(obj["scope"])})
    return rows


def review_structure(structure, documents, *, decisions, supplements):
    """Apply field-targeted, evidenced review; no text-diff resolution heuristic.

    An omitted decision preserves the field. `retain` acknowledges an unknown;
    `confirm` records review of a specified field; `answer` supplies a separate
    exact-source-backed value (which still requires independent fidelity review).
    """
    current = validate_structure(structure, documents)
    if not isinstance(supplements, list) or any(d.get("kind") != "user_supplement" for d in supplements):
        raise ValueError("layer1.review: answers must be user supplements")
    all_documents = deepcopy(documents) + deepcopy(supplements)
    docs = _documents(all_documents)
    if not isinstance(decisions, list) or len(decisions) > 4096:
        raise ValueError("layer1.review: bounded decisions required")
    facts = {f["id"]: f for _, _, f in iter_facts(current)}
    objects = {obj["id"]: obj for obj in current["objects"]}
    seen, field_sources, reviews = set(), {}, []
    for decision in decisions:
        if not isinstance(decision, dict):
            raise ValueError("layer1.review: invalid decision")
        action = decision.get("decision")
        expected = {"fact_id", "field", "decision"} | ({"value", "source"} if action == "answer" else set())
        if set(decision) != expected or action not in ("confirm", "retain", "answer"):
            raise ValueError("layer1.review: unknown decision fields")
        target, name = decision["fact_id"], decision["field"]
        if target in facts:
            cell = facts[target]["fields"].get(name)
            descriptor = FIELDS[facts[target]["kind"]].get(name)
        elif target in objects and name == "scope":
            cell, descriptor = objects[target]["scope"], "scope"
        else:
            cell, descriptor = None, None
        if cell is None or (target, name) in seen:
            raise ValueError("layer1.review: invalid or duplicate field target")
        seen.add((target, name))
        if action == "confirm" and cell["status"] not in ("specified", "not_applicable"):
            raise ValueError("layer1.review: unresolved fields require an answer or retain")
        if action == "answer":
            try:
                _source(decision["source"], docs)
                if decision["source"]["kind"] != "user_supplement":
                    raise ValueError("answer must use an explicit user supplement")
                replacement = {"status": "specified", "value": decision["value"], "question": ""}
                if not validate_json_schema(replacement, cell_schema(descriptor))["passed"]:
                    raise ValueError("answer has wrong type")
            except ValueError as exc:
                raise ValueError(f"layer1.answer: {exc}") from exc
            if target in facts:
                facts[target]["fields"][name] = replacement
            else:
                objects[target]["scope"] = replacement
            field_sources[f"{target}/{name}"] = deepcopy(decision["source"])
        reviews.append({"fact_id": target, "field": name, "decision": action,
                        "semantic_status": "not_verified", "previous_status": cell["status"]})
    # The initial fact source remains original. Per-field overrides record the
    # supplement separately so changed values never inherit original authority.
    current.pop("source_versions")
    current = validate_structure(current, all_documents)
    result = {"structure": current, "documents": all_documents, "field_sources": field_sources,
              "field_reviews": reviews, "unresolved_items": unresolved_items(current),
              "consistency": check_structure(current), "semantic_fidelity_passed": False}
    result["review_sha256"] = canonical_sha256(result)
    return result


def check_structure(structure):
    from sylph_tr.requirements.layer1_checks import check_structure as check
    return check(structure)


def _validate_field_sources(field_sources, structure, docs):
    if not isinstance(field_sources, dict):
        raise ValueError("layer1.field_sources: expected a field source map")
    facts = {fact["id"]: fact for _, _, fact in iter_facts(structure)}
    objects = {obj["id"]: obj for obj in structure["objects"]}
    for key, source in field_sources.items():
        if not isinstance(key, str) or key.count("/") != 1:
            raise ValueError("layer1.field_sources: invalid field target")
        identity, field = key.split("/", 1)
        if identity in facts:
            cell = facts[identity]["fields"].get(field)
        elif identity in objects and field == "scope":
            cell = objects[identity]["scope"]
        else:
            cell = None
        if cell is None or cell["status"] != "specified":
            raise ValueError("layer1.field_sources: source target is missing or unresolved")
        _source(source, docs)
        if source["kind"] != "user_supplement":
            raise ValueError("layer1.field_sources: answered fields require a user supplement")


def _relation_cites_statement(relation, statement):
    """Conservatively link an edge only to a statement with the same cited span.

    Sharing a fact endpoint does not establish that a different source sentence
    supports the edge. A missing match remains an unaligned relation for review.
    """
    relation_source, statement_source = relation["source"], statement["source"]
    same_kind = relation_source["kind"] == statement_source["kind"]
    interpreted_from_cited_source = (relation_source["kind"] == "model_interpretation"
                                     and statement_source["kind"] in {"original_explicit", "user_supplement"})
    if (relation_source["document_id"] != statement_source["document_id"]
            or not (same_kind or interpreted_from_cited_source)):
        return False
    cited = {(span["start"], span["end"], span["quote"])
             for span in relation_source["spans"]}
    return any((span["start"], span["end"], span["quote"]) in cited
               for span in statement_source["spans"])


def _unclassified_spans(structure, documents):
    gaps = []
    for doc in documents:
        spans = sorted((span["start"], span["end"]) for statement in structure["statements"]
                       if statement["source"]["document_id"] == doc["id"] for span in statement["source"]["spans"])
        end = 0
        for start, stop in [*spans, (len(doc["text"]), len(doc["text"]))]:
            if start > end and doc["text"][end:start].strip():
                gaps.append({"document_id": doc["id"], "start": end, "end": start,
                             "quote": doc["text"][end:start], "status": "unclassified"})
            end = max(end, stop)
    return gaps


def _statement_coverage(structure):
    fact_modules = {fact["id"]: module for module, _, fact in iter_facts(structure)}
    return [{"statement_id": statement["id"], "source": deepcopy(statement["source"]),
             "fact_ids": list(statement["fact_ids"]),
             "modules": sorted({fact_modules[identity] for identity in statement["fact_ids"]
                                if identity in fact_modules}),
             "relation_ids": [relation["id"] for relation in structure["relations"]
                              if ({relation["from_id"], relation["to_id"]} & set(statement["fact_ids"])
                                  and _relation_cites_statement(relation, statement))],
             **({"logic_group_ids": [group["id"] for group in structure["logic_groups"]
                                    if statement["id"] in group["statement_ids"]
                                    and _relation_cites_statement(group, statement)]}
                if "logic_groups" in structure else {}),
             "source_status": statement["status"],
             "output_locations": [], "output_status": "not_aligned"}
            for statement in structure["statements"]]


def _validate_coverage_relations(coverage, structure, documents):
    """Only the host-derived source coverage may enter a handoff."""
    if (not isinstance(coverage, dict) or set(coverage) != {
            "statements", "unclassified_spans", "semantic_coverage_certified"}
            or coverage["statements"] != _statement_coverage(structure)
            or coverage["unclassified_spans"] != _unclassified_spans(structure, documents)
            or coverage["semantic_coverage_certified"] is not False):
        raise ValueError("layer1.coverage: source statement, relation, or gap ledger differs")


def build_handoff(*, draft, reviewed_sections, review, answers_sha256):
    """Called by the host resolution path, not a client asserted certification."""
    structure = review["structure"]
    coverage = _statement_coverage(structure)
    gaps = _unclassified_spans(structure, review["documents"])
    unresolved = deepcopy(review["unresolved_items"])
    for key, section in reviewed_sections.items():
        if section["retain_unknown"]:
            unresolved.append({"id": f"section/{key}", "module": key, "field": None,
                               "status": "not_stated", "question": draft["sections"][key]["question"]})
    body = {"schema_version": BUNDLE_VERSION,
            "binding": {"protocol_id": draft["input"]["protocol_id"], "task_mode": draft["input"]["task_mode"],
                        "source_sha256": draft["source_sha256"], "draft_sha256": draft["draft_sha256"],
                        "answers_sha256": answers_sha256, "review_sha256": review["review_sha256"], "review_revision": 1},
            "sections": {key: {**deepcopy(section),
                "proposed_text": draft["sections"][key]["text"],
                "proposed_question": draft["sections"][key]["question"],
                "proposed_source_spans": deepcopy(draft["sections"][key]["source_spans"])}
                for key, section in reviewed_sections.items()}, "structure": deepcopy(structure),
            "source_documents": deepcopy(review["documents"]), "field_sources": deepcopy(review["field_sources"]),
            "unresolved_items": unresolved, "consistency": deepcopy(review["consistency"]),
            "coverage": {"statements": coverage, "unclassified_spans": gaps, "semantic_coverage_certified": False},
            "authority": "reviewed_requirements_not_fidelity_or_security_certificate"}
    body["content_sha256"] = canonical_sha256(body)
    return body


def validate_handoff(bundle):
    expected = {"schema_version", "binding", "sections", "structure", "source_documents", "field_sources",
                "unresolved_items", "consistency", "coverage", "authority", "content_sha256"}
    if not isinstance(bundle, dict) or set(bundle) != expected or bundle["schema_version"] != BUNDLE_VERSION:
        raise ValueError("layer1.binding: invalid handoff version or fields")
    binding = bundle["binding"]
    binding_keys = {"protocol_id", "task_mode", "source_sha256", "draft_sha256",
                    "answers_sha256", "review_sha256", "review_revision"}
    hashes = ("source_sha256", "draft_sha256", "answers_sha256", "review_sha256")
    if (not isinstance(binding, dict) or set(binding) != binding_keys
            or not isinstance(binding["protocol_id"], str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,127}", binding["protocol_id"])
            or type(binding["review_revision"]) is not int or binding["review_revision"] < 1
            or any(not isinstance(binding[name], str)
                   or not re.fullmatch(r"[0-9a-f]{64}", binding[name]) for name in hashes)
            or bundle["authority"] != "reviewed_requirements_not_fidelity_or_security_certificate"):
        raise ValueError("layer1.binding: invalid review identity or authority")
    from sylph_tr.generation.planning.signature_source_admission import validate_task_mode
    validate_task_mode(binding["task_mode"])
    body = {k: v for k, v in bundle.items() if k != "content_sha256"}
    if canonical_sha256(body) != bundle["content_sha256"]:
        raise ValueError("layer1.integrity: handoff content changed")
    structure = validate_structure(bundle["structure"], bundle["source_documents"])
    if bundle["consistency"] != check_structure(structure):
        raise ValueError("layer1.derived: consistency differs from six-module facts; rebuild review")
    _validate_coverage_relations(bundle["coverage"], structure, bundle["source_documents"])
    docs = _documents(bundle["source_documents"])
    _validate_field_sources(bundle["field_sources"], structure, docs)
    if text_sha256(docs["original"]["text"]) != bundle["binding"]["source_sha256"]:
        raise ValueError("layer1.binding: source version differs")
    if set(bundle["sections"]) != set(MODULE_BUCKETS):
        raise ValueError("layer1.binding: six complete sections required")
    for section in bundle["sections"].values():
        # Older saved handoffs lack this optional lineage. New handoffs retain
        # exact proposal provenance, separate from any user-edited summary.
        lineage = {"proposed_text", "proposed_source_spans"}
        question_lineage = {"proposed_question"}
        required = {"text", "retain_unknown", "origin"}
        if (not isinstance(section, dict) or not required <= set(section)
                or set(section) - required - lineage - question_lineage
                or not isinstance(section["text"], str) or len(section["text"]) > 3000
                or type(section["retain_unknown"]) is not bool
                or section["origin"] not in {"confirmed_proposal", "user_supplement"}):
            raise ValueError("layer1.sections: invalid reviewed section fields")
        if (lineage | question_lineage) & set(section):
            if not lineage <= set(section) or not isinstance(section["proposed_text"], str) or len(section["proposed_text"]) > 3000:
                raise ValueError("layer1.source: incomplete section proposal provenance")
            if ("proposed_question" in section and (not isinstance(section["proposed_question"], str)
                    or len(section["proposed_question"]) > 3000)):
                raise ValueError("layer1.source: invalid proposed section question")
            spans = section["proposed_source_spans"]
            if (not isinstance(spans, list) or len(spans) > 64
                    or (section["proposed_text"].strip() and not spans)):
                raise ValueError("layer1.source: section proposal requires exact provenance")
            if spans:
                for span in spans:
                    if not isinstance(span, dict):
                        raise ValueError("layer1.source: invalid section source span")
                    document_id = span.get('document_id', 'original')
                    if set(span) not in ({'start', 'end', 'quote'},
                                         {'document_id', 'start', 'end', 'quote'}):
                        raise ValueError("layer1.source: invalid section source span")
                    _source({"document_id": document_id, "kind": "model_interpretation",
                             "spans": [{key: span[key] for key in ('start', 'end', 'quote')}]},
                            docs, structure_version=structure.get('schema_version'))
    fields = unresolved_items(structure)
    ledger = bundle["unresolved_items"]
    if not isinstance(ledger, list) or ledger[:len(fields)] != fields:
        raise ValueError("layer1.derived: unresolved fields differ from six-module facts; rebuild review")
    sections = [key for key, section in bundle["sections"].items() if section["retain_unknown"]]
    section_rows = ledger[len(fields):]
    if len(section_rows) != len(sections):
        raise ValueError("layer1.derived: unresolved section count differs from reviewed sections")
    for key, row in zip(sections, section_rows):
        if (not isinstance(row, dict) or set(row) != {"id", "module", "field", "status", "question"}
                or row["id"] != f"section/{key}" or row["module"] != key or row["field"] is not None
                or row["status"] != "not_stated" or not isinstance(row["question"], str)
                or ("proposed_question" in bundle["sections"][key]
                    and row["question"] != bundle["sections"][key]["proposed_question"])):
            raise ValueError("layer1.derived: unresolved section differs from reviewed sections")
    return deepcopy(bundle)
