"""Constrain a human revision to one confirmed source-language finding.

This receipt is a prerequisite for the ordinary manual revision checks. It is
not a semantic certificate, patch executor, or authorization to delete facts.
"""

import hashlib
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_dependencies import (
    build_dependency_graph, impact_for_nodes,
)
from sylph_tr.requirements.layer1_language_alignment import validate_language_alignment
from sylph_tr.requirements.layer1_language_relations import validate_language_relation_record
from sylph_tr.requirements.layer1_language_review import validate_language_review
from sylph_tr.requirements.layer1_manual_revision import _entities, validate_manual_revision


VERSION = 'sylph-tr.layer1-language-revision-scope/1.1'


def language_revision_neighborhood(parent, mapping):
    """Separate referenced objects from dependents that need reinspection."""
    roots = set(mapping['candidate_statement_ids']) | set(mapping['candidate_fact_ids'])
    graph = build_dependency_graph(parent)
    impact = impact_for_nodes(graph, roots)
    related = roots | set(impact['recheck_ids'])
    # Fact -> field -> typed object. This is a bounded reference walk, not a
    # permission to traverse the entire protocol through shared identities.
    fields = {e['target'] for e in graph['edges'] if e['owner'] in roots and e['kind'] == 'contains'}
    referenced = {e['target'] for e in graph['edges'] if e['owner'] in fields and e['kind'] == 'reference'}
    related.update(fields | referenced)
    # Identity assertions over two already reached objects belong to this
    # neighborhood. Do not traverse through them to unrelated objects.
    related.update(row['id'] for row in parent['structure']['relations']
                   if row['kind'] == 'same_as' and row['from_id'] in related and row['to_id'] in related)
    by_id = {n['id']: n for n in graph['nodes']}
    allowed = {('object' if n['path'].startswith('/structure/objects/') else n['kind'], identity)
               for identity in related if (n := by_id.get(identity)) is not None}
    return graph, impact, roots, allowed


def _require_connected_additions(parent, candidate, changed, roots, allowed, source_segment_id):
    old, new = _entities(parent), _entities(candidate)
    additions = {identity for kind, identity in changed if (kind, identity) not in old}
    if not additions:
        return
    graph = build_dependency_graph(candidate)
    if not graph.get('complete', True):
        raise ValueError('language_revision.scope: additions require a complete typed graph')
    permitted = {identity for _, identity in allowed} | additions
    permitted.update(e['target'] for e in graph['edges']
                     if e['owner'] in permitted and e['kind'] == 'contains')
    anchors = set(roots)
    if not anchors:
        # A genuinely unmapped source can be restored as a new mapped statement
        # plus its facts; a free-standing source-cited object is insufficient.
        anchors = {identity for kind, identity in changed if kind == 'statement'
                   and new[(kind, identity)]['status'] == 'mapped'
                   and new[(kind, identity)]['fact_ids']
                   and source_segment_id in new[(kind, identity)]['source']['citation_ids']}
    adjacency = {}
    for edge in graph['edges']:
        # Sharing a namespace is not a behavioral dependency. Otherwise any
        # unused new object in an existing session can pass the atomic scope.
        if edge['kind'] == 'scope':
            continue
        if edge['owner'] in permitted and edge['target'] in permitted:
            adjacency.setdefault(edge['owner'], set()).add(edge['target'])
            adjacency.setdefault(edge['target'], set()).add(edge['owner'])
    seen = anchors & permitted
    queue = list(seen)
    while queue:
        for identity in adjacency.get(queue.pop(), set()) - seen:
            seen.add(identity)
            queue.append(identity)
    if additions - seen:
        raise ValueError('language_revision.scope: new entities must connect to the confirmed source mapping')


def require_language_revision_scope(parent, candidate, change_evidence, record,
                                    report, review, relation_id, *, source):
    """Reject unrelated or destructive edits before submitting a manual child.

    A confirmed language finding narrows an existing manual revision; the
    regular schema, source and cross-module acceptance still runs afterward.
    """
    validate_language_relation_record(record, source)
    validate_language_alignment(report, record, parent, source=source)
    validate_language_review(review, record, report, parent, source=source)
    finding = next((row for row in review['findings']
                    if row['relation_id'] == relation_id), None)
    if (finding is None or finding['source_state'] != 'confirmed'
            or finding['alignment_state'] != 'confirmed_error'):
        raise ValueError('language_revision.scope: confirmed source and candidate error required')

    manual = validate_manual_revision(parent, candidate, change_evidence, source)
    if manual['full_reconstruction'] or manual.get('shape_scope_paths'):
        raise ValueError('language_revision.scope: malformed-parent reconstruction needs separate review')
    old, new = _entities(parent), _entities(candidate)
    changed = {(row['kind'], row['id']) for row in manual['changed_entities']}
    if any(key not in new for key in changed):
        raise ValueError('language_revision.scope: entity deletion needs separate authorization')

    statement = next(row for row in record['statements']
                     if row['statement_id'] == finding['statement_id'])
    source_segment_id = statement['source_segment_id']
    mapping = next(row for row in report['mappings']
                   if row['source_statement_id'] == finding['statement_id'])
    cited_facts = set(mapping['candidate_fact_ids'])
    for row in parent['structure']['statements']:
        if row.get('id') not in mapping['candidate_statement_ids']:
            continue
        for identity in row.get('fact_ids', []):
            existing = old.get(('fact', identity))
            if (existing is not None and source_segment_id in
                    existing['fact'].get('source', {}).get('citation_ids', [])):
                cited_facts.add(identity)
    roots = set(mapping['candidate_statement_ids']) | cited_facts
    allowed = {('statement', identity) for identity in mapping['candidate_statement_ids']}
    allowed.update(('fact', identity) for identity in cited_facts)
    graph_hash = None
    impacted = set()
    try:
        graph = build_dependency_graph(parent)
        if graph.get('complete', True):
            graph, impact, roots, neighborhood = language_revision_neighborhood(parent, mapping)
            graph_hash = graph['graph_sha256']
            impacted = set(impact['recheck_ids'])
            allowed.update(key for key in neighborhood
                           if key[0] in {'object', 'fact', 'statement', 'relation', 'logic_group'})
    except (KeyError, TypeError, ValueError, IndexError):
        # An incomplete graph cannot broaden the authorized edit set.
        pass

    evidence_by_key = {(row['kind'], row['id']): row for row in change_evidence}
    for key in changed:
        evidence = evidence_by_key[key]
        if source_segment_id not in evidence['source_segment_ids']:
            raise ValueError('language_revision.scope: each edit must cite the confirmed source statement')
        if key in old and key not in allowed:
            raise ValueError('language_revision.scope: existing entity is outside the confirmed finding')
        if key in old and key not in {('statement', identity) for identity in mapping['candidate_statement_ids']}:
            original = old[key]['fact'] if key[0] == 'fact' else old[key]
            original_source = original.get('source', {}) if isinstance(original, dict) else {}
            if source_segment_id not in original_source.get('citation_ids', []):
                raise ValueError('language_revision.scope: dependent entity lacks original source link')
        if key not in old and key[0] not in {'object', 'fact', 'statement', 'relation', 'logic_group'}:
            raise ValueError('language_revision.scope: unrelated entity addition')
    _require_connected_additions(parent, candidate, changed, roots, allowed, source_segment_id)

    body = {'schema_version': VERSION,
            'scope_checker_code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'source_sha256': record['source_sha256'],
            'source_version_sha256': record['source_version_sha256'],
            'relation_record_sha256': record['record_sha256'],
            'alignment_report_sha256': report['report_sha256'],
            'relation_review_sha256': review['review_sha256'],
            'relation_id': relation_id,
            'parent_candidate_sha256': report['candidate_sha256'],
            'candidate_sha256': canonical_sha256(candidate),
            'change_evidence_sha256': manual['change_evidence_sha256'],
            'changed_entities': manual['changed_entities'],
            'dependency_graph_sha256': graph_hash,
            'dependent_recheck_ids': sorted(impacted),
            'semantic_fidelity_passed': False,
            'handoff_authorized': False}
    return {**body, 'scope_sha256': canonical_sha256(body)}
