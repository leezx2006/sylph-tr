"""Validate the declared source evidence for a human-authored Layer 1 version."""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_schema import MODULE_BUCKETS_11


def _entities(candidate):
    structure = candidate["structure"]
    result = {}

    def add(kind, identity, value):
        key = (kind, identity)
        if key in result:
            raise ValueError("layer1.manual.scope: duplicate entity ID")
        result[key] = deepcopy(value)

    for section, row in candidate["sections"].items():
        add("section", section, row)
    for row in candidate.get("citations", []):
        add("citation", row["id"], row)
    for name, kind in (("objects", "object"), ("relations", "relation"),
                       ("statements", "statement"), ("logic_groups", "logic_group")):
        for row in structure[name]:
            add(kind, row["id"], row)
    for module, buckets in structure["modules"].items():
        for bucket, facts in buckets.items():
            for row in facts:
                add("fact", row["id"], {"module": module, "bucket": bucket, "fact": row})
    return result


def _shape_scope(parent, candidate):
    """Compare intact containers while treating malformed containers as empty."""
    if (not isinstance(parent, dict)
            or set(parent) - set(candidate)
            or (set(candidate) - set(parent)) - {'sections', 'citations', 'structure'}
            or parent.get('schema_version') != candidate.get('schema_version')):
        return [], None

    partial = deepcopy(parent)
    paths = []

    def replace(path, empty):
        target = partial
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = empty
        paths.append(path)

    if not isinstance(parent.get('sections'), dict) and isinstance(candidate.get('sections'), dict):
        replace(('sections',), {})
    if (('citations' not in parent or not isinstance(parent.get('citations'), list))
            and isinstance(candidate.get('citations'), list)):
        replace(('citations',), [])

    old_structure = parent.get('structure')
    new_structure = candidate.get('structure')
    if not isinstance(old_structure, dict):
        if isinstance(new_structure, dict):
            empty = deepcopy(new_structure)
            for name in ('objects', 'relations', 'statements', 'logic_groups'):
                empty[name] = []
            empty['modules'] = {module: {bucket: [] for bucket in buckets}
                                for module, buckets in new_structure['modules'].items()}
            replace(('structure',), empty)
    elif isinstance(new_structure, dict):
        for name in ('objects', 'relations', 'statements', 'logic_groups'):
            if (not isinstance(old_structure.get(name), list)
                    and isinstance(new_structure.get(name), list)):
                replace(('structure', name), [])
            elif (isinstance(old_structure.get(name), list)
                    and isinstance(new_structure.get(name), list)):
                for index, (old_row, new_row) in enumerate(zip(
                        old_structure[name], new_structure[name])):
                    if not isinstance(old_row, dict) and isinstance(new_row, dict):
                        replace(('structure', name, index),
                                {'id': new_row['id'], '_malformed_parent_row': True})
        old_modules = old_structure.get('modules')
        new_modules = new_structure.get('modules')
        if not isinstance(old_modules, dict):
            if isinstance(new_modules, dict):
                replace(('structure', 'modules'), {
                    module: {bucket: [] for bucket in buckets}
                    for module, buckets in new_modules.items()})
        elif isinstance(new_modules, dict):
            for module, new_buckets in new_modules.items():
                if module not in MODULE_BUCKETS_11:
                    continue
                if not isinstance(new_buckets, dict):
                    continue
                if module not in old_modules:
                    replace(('structure', 'modules', module), {
                        bucket: [] for bucket in new_buckets})
                    continue
                old_buckets = old_modules[module]
                if not isinstance(old_buckets, dict):
                    replace(('structure', 'modules', module), {
                        bucket: [] for bucket in new_buckets})
                    continue
                for bucket, new_rows in new_buckets.items():
                    if bucket not in MODULE_BUCKETS_11[module] or not isinstance(new_rows, list):
                        continue
                    if bucket not in old_buckets:
                        replace(('structure', 'modules', module, bucket), [])
                        continue
                    old_rows = old_buckets[bucket]
                    if not isinstance(old_rows, list):
                        replace(('structure', 'modules', module, bucket), [])
                        continue
                    for index, (old_row, new_row) in enumerate(zip(old_rows, new_rows)):
                        if not isinstance(old_row, dict) and isinstance(new_row, dict):
                            # The original row has no trustworthy ID. Use the
                            # proposed ID only to make the synthetic comparison
                            # possible; the proposed fact still needs its own
                            # exact source evidence and full schema validation.
                            replace(('structure', 'modules', module, bucket, index),
                                    {'id': new_row['id'], '_malformed_parent_row': True})
                            continue
                        if (isinstance(old_row, dict) and isinstance(new_row, dict)
                                and not isinstance(old_row.get('fields'), dict)
                                and isinstance(new_row.get('fields'), dict)):
                            replace(('structure', 'modules', module, bucket, index, 'fields'), {})

    if not paths:
        return [], None
    outside_parent = deepcopy(parent)
    outside_candidate = deepcopy(candidate)
    for path in paths:
        old = outside_parent
        new = outside_candidate
        for key in path[:-1]:
            old = old[key]
            new = new[key]
        old[path[-1]] = None
        new[path[-1]] = None
    if outside_parent != outside_candidate:
        raise ValueError('layer1.manual.shape_scope: edits outside the malformed container')
    return ['/' + '/'.join(map(str, path)) for path in paths], partial


def validate_manual_revision(parent, candidate, change_evidence, source_text):
    """Require exact entity coverage and source citations; never certify semantics."""
    if not isinstance(candidate, dict):
        raise ValueError("layer1.manual.scope: revised candidate must be an object")
    parent_version = parent.get('schema_version') if isinstance(parent, dict) else None
    if parent_version in ('sylph-tr.layer1-extraction/2.5', 'sylph-tr.layer1-extraction/2.6'):
        structure = candidate.get('structure')
        # Contract versions are outside the entity evidence diff. A complete
        # reconstruction must not silently discard an existing session contract.
        if (candidate.get('schema_version') != parent_version
                or not isinstance(structure, dict)
                or structure.get('schema_version') != 'sylph-tr.layer1-structure/1.4'):
            raise ValueError('layer1.manual.version: preserve the session extraction contract')
    try:
        new = _entities(candidate)
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ValueError('layer1.manual.schema: revised candidate has malformed containers') from exc
    force_full_reconstruction = False
    try:
        shape_paths, shape_parent = _shape_scope(parent, candidate)
    except ValueError as exc:
        if (str(exc).startswith('layer1.manual.shape_scope:')
                and isinstance(change_evidence, list)
                and len(change_evidence) == len(new)):
            # Preserve the older, more expensive full reconstruction path.
            # Every entity must still be cited below.
            shape_paths, shape_parent = [], None
            force_full_reconstruction = True
        else:
            raise
    full_reconstruction = (force_full_reconstruction or shape_parent is None
        and (not isinstance(parent, dict) or set(parent) != set(candidate)
             or parent.get('schema_version') != candidate.get('schema_version')))
    if shape_parent is not None:
        old = _entities(shape_parent)
    elif full_reconstruction:
        old = {}
    else:
        try:
            old = _entities(parent)
        except (KeyError, TypeError, AttributeError, ValueError):
            # A malformed first response is still immutable evidence. A complete
            # replacement must cite every entity rather than pretending to be
            # a small diff against an uninspectable parent.
            old = {}
            full_reconstruction = True
    changed = {key for key in old.keys() | new.keys() if old.get(key) != new.get(key)}
    if (not changed or not isinstance(change_evidence, list)
            or len(change_evidence) > 512 or len(change_evidence) != len(changed)):
        raise ValueError("layer1.manual.scope: every changed entity needs one evidence record")
    if isinstance(source_text, dict):
        from sylph_tr.requirements.layer1_source_versions import source_version_catalog
        segment_ids = {row['id'] for row in source_version_catalog(source_text)['segments']}
    else:
        segment_ids = {row["id"] for row in source_catalog(source_text, granularity="sentence")["segments"]}
    seen = set()
    for evidence in change_evidence:
        if (not isinstance(evidence, dict)
                or set(evidence) != {"kind", "id", "source_segment_ids", "reason"}
                or not isinstance(evidence["kind"], str) or not isinstance(evidence["id"], str)):
            raise ValueError("layer1.manual.scope: invalid change evidence")
        key = evidence["kind"], evidence["id"]
        if key not in changed or key in seen:
            raise ValueError("layer1.manual.scope: missing, duplicate or unrelated change evidence")
        seen.add(key)
        cited = evidence["source_segment_ids"]
        if (not isinstance(cited, list) or not cited or len(set(cited)) != len(cited)
                or any(not isinstance(identity, str) or identity not in segment_ids for identity in cited)
                or not isinstance(evidence["reason"], str) or not evidence["reason"].strip()):
            raise ValueError("layer1.manual.source: each change needs real cited source and a reason")
        entity = new.get(key, old.get(key))
        if key[0] == "fact":
            entity = entity["fact"]
        entity_citations = (entity.get("citation_ids", []) if key[0] == "section"
                            else [entity["id"]] if key[0] == "citation"
                            else entity["source"].get("citation_ids", []))
        if not set(cited) & set(entity_citations):
            raise ValueError("layer1.manual.source: evidence must cite the changed entity")
    if seen != changed:
        raise ValueError("layer1.manual.scope: incomplete change evidence")
    return {"full_reconstruction": full_reconstruction,
            "changed_entities": [{"kind": kind, "id": identity} for kind, identity in sorted(changed)],
            "change_evidence_sha256": canonical_sha256(change_evidence),
            **({'shape_scope_version': 'sylph-tr.layer1-manual-shape-scope/1.0',
                'shape_scope_paths': shape_paths,
                'shape_scope_sha256': canonical_sha256(shape_paths)} if shape_paths else {})}
