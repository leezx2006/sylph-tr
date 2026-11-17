"""Untrusted, source-bound disagreement screening for Layer 1 facts.

The model's absence of findings is never a semantic-fidelity certificate.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog


VERSION = "sylph-tr.layer1-source-agreement/1.0"
VERSION_2 = "sylph-tr.layer1-source-agreement/2.0"
VERSION_3 = "sylph-tr.layer1-source-agreement/3.0"
VERSION_4 = "sylph-tr.layer1-source-agreement/4.0"
VERSION_5 = "sylph-tr.layer1-source-agreement/5.0"
VERSION_6 = "sylph-tr.layer1-source-agreement/6.0"


def source_agreement_revision(record):
    version = record.get('schema_version') if isinstance(record, dict) else None
    if version not in {VERSION, VERSION_2, VERSION_3, VERSION_4, VERSION_5, VERSION_6}:
        raise ValueError('layer1.agreement.version: unsupported revision')
    return version.rsplit('/', 1)[1]


def source_agreement_schema(*, revision="1.0"):
    """Provider format guidance; validate_source_agreement_response is authoritative."""
    requested_revision = revision
    revision = {'5.0': '3.0', '6.0': '4.0'}.get(revision, revision)
    string = {"type": "string", "minLength": 1}
    finding = {"type": "object", "additionalProperties": False,
               "required": ["fact_id", "path", "verdict", "source_segment_ids",
                            "candidate_interpretation", "source_interpretation", "reason"],
               "properties": {"fact_id": string, "path": string,
                              "verdict": {"enum": ["contradicted", "insufficient"]},
                              "source_segment_ids": {"type": "array", "minItems": 1,
                                                     "items": string},
                              "candidate_interpretation": string,
                              "source_interpretation": string, "reason": string}}
    if revision not in {"1.0", "2.0", "3.0", "4.0"}:
        raise ValueError("layer1.agreement.version: unsupported revision")
    if revision == '4.0':
        finding['required'].append('document_id')
        finding['properties']['document_id'] = string
    properties = {"schema_version": {"const": VERSION_3 if revision == "3.0" else VERSION_2 if revision == "2.0" else VERSION},
                  "request_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                  "reviewed_fact_ids": {"type": "array", "items": string},
                  "findings": {"type": "array", "items": finding}}
    required = list(properties)
    if revision == '4.0':
        properties['schema_version'] = {'const': VERSION_4}
        properties['source_version_sha256'] = {'type': 'string', 'pattern': '^[0-9a-f]{64}$'}
        required.append('source_version_sha256')
    if revision in {"2.0", "3.0", "4.0"}:
        coverage_properties = {"source_segment_id": string, "candidate_gap": string,
                               "source_interpretation": string, "reason": string}
        if revision == '4.0':
            coverage_properties['document_id'] = string
        properties["reviewed_source_segment_ids"] = {"type": "array", "items": string}
        properties["coverage_findings"] = {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": list(coverage_properties), "properties": coverage_properties}}
        required.extend(("reviewed_source_segment_ids", "coverage_findings"))
    if revision in {'3.0', '4.0'}:
        entity_properties = {'entity_id': string,
            'entity_kind': {'enum': ['object', 'relation', 'logic_group', 'statement']},
            'path': string, 'verdict': {'enum': ['contradicted', 'insufficient']},
            'source_segment_ids': {'type': 'array', 'minItems': 1, 'items': string},
            'candidate_interpretation': string, 'source_interpretation': string,
            'reason': string}
        if revision == '4.0':
            entity_properties['document_id'] = string
        properties['reviewed_entity_ids'] = {'type': 'array', 'items': string}
        properties['entity_findings'] = {'type': 'array', 'items': {
            'type': 'object', 'additionalProperties': False,
            'required': list(entity_properties), 'properties': entity_properties}}
        required.extend(('reviewed_entity_ids', 'entity_findings'))
    if requested_revision in {'5.0', '6.0'}:
        properties['schema_version'] = {'const': VERSION_5 if requested_revision == '5.0' else VERSION_6}
        entity_properties['entity_kind']['enum'].append('section')
    return {"type": "object", "additionalProperties": False,
            "required": required, "properties": properties}


def build_source_agreement_request(proposal, source_text, *, revision="1.0"):
    """Pair each declared fact with its own cited source and specified fields."""
    requested_revision = revision
    revision = {'5.0': '3.0', '6.0': '4.0'}.get(revision, revision)
    if revision not in {"1.0", "2.0", "3.0", "4.0"}:
        raise ValueError("layer1.agreement.version: unsupported revision")
    if revision == '4.0':
        from sylph_tr.requirements.layer1_multi_source_extraction import compile_multidocument_extraction
        from sylph_tr.requirements.layer1_source_versions import source_version_catalog, validate_source_version
        source_version = validate_source_version(source_text)
        compile_multidocument_extraction(proposal, source_version=source_version)
        catalog = source_version_catalog(source_version)
        segments = {row['id']: row for row in catalog['segments']}
    else:
        segments = {row["id"]: row for row in source_catalog(
            source_text, granularity="sentence")["segments"]}

    def cited_segments(citations, document_id=None):
        if not citations or any(key not in segments for key in citations):
            raise ValueError('layer1.agreement.source: no valid cited source')
        if revision == '4.0' and any(segments[key]['document_id'] != document_id for key in citations):
            raise ValueError('layer1.agreement.source: citation belongs to another document')
        keys = ('id', 'text', 'start', 'end', 'document_id', 'source_kind') if revision == '4.0' else (
            'id', 'text', 'start', 'end')
        return [{key: segments[identity][key] for key in keys} for identity in citations]
    probes = []
    seen = set()
    for module, buckets in proposal["structure"]["modules"].items():
        for bucket, rows in buckets.items():
            for index, fact in enumerate(rows):
                identity = fact["id"]
                if identity in seen:
                    raise ValueError("layer1.agreement.input: duplicate fact ID")
                seen.add(identity)
                citations = fact["source"].get("citation_ids", [])
                document_id = fact['source'].get('document_id') if revision == '4.0' else None
                sources = cited_segments(citations, document_id)
                fields = {name: deepcopy(cell) for name, cell in fact["fields"].items()
                          if revision in {"2.0", "3.0", "4.0"} or cell.get("status") == "specified"}
                if not fields:
                    continue
                probes.append({"fact_id": identity, "kind": fact["kind"],
                               "path_prefix": f"/structure/modules/{module}/{bucket}/{index}/fields",
                               "fields": fields, "source_segment_ids": list(citations),
                               "source_segments": sources,
                               **({'document_id': document_id} if revision == '4.0' else {})})
    objects = [{key: deepcopy(obj.get(key, [] if key == "aliases" else None))
                for key in ("id", "kind", "name", "aliases")}
               for obj in proposal["structure"]["objects"]]
    body = {"schema_version": VERSION_4 if revision == '4.0' else VERSION_3 if revision == '3.0' else VERSION_2 if revision == "2.0" else VERSION,
            "source_sha256": source_version['original_source_sha256'] if revision == '4.0' else text_sha256(source_text),
            "candidate_sha256": canonical_sha256(proposal), "objects": objects,
            "probes": probes}
    if revision == '4.0':
        body['source_version_sha256'] = source_version['source_version_sha256']
        body['source_catalog_sha256'] = catalog['catalog_sha256']
        body['documents'] = [{'id': row['id'], 'source_kind': row['source_kind'],
                              'text_sha256': row['text_sha256']}
                             for row in source_version['documents']]
    if revision in {"2.0", "3.0", "4.0"}:
        statements = proposal["structure"].get("statements", [])
        body["source_probes"] = [{"id": identity, "text": segment["text"],
            "start": segment["start"], "end": segment["end"],
            "statements": [{"id": row["id"], "status": row["status"],
                            "fact_ids": list(row["fact_ids"]), "note": row.get("note", "")}
                           for row in statements if identity in row["source"].get("citation_ids", [])]}
            for identity, segment in segments.items()]
        if revision == '4.0':
            for row in body['source_probes']:
                row['document_id'] = segments[row['id']]['document_id']
                row['source_kind'] = segments[row['id']]['source_kind']
    if revision in {'3.0', '4.0'}:
        entity_probes = []
        for bucket, kind, names in (
            ('objects', 'object', ('kind', 'name', 'aliases', 'scope')),
            ('relations', 'relation', ('kind', 'from_id', 'to_id')),
            ('logic_groups', 'logic_group', ('operator', 'alternatives', 'statement_ids')),
            ('statements', 'statement', ('status', 'note', 'fact_ids')),
        ):
            for index, row in enumerate(proposal['structure'].get(bucket, [])):
                citations = row['source'].get('citation_ids', [])
                document_id = row['source'].get('document_id') if revision == '4.0' else None
                sources = cited_segments(citations, document_id)
                entity_probes.append({'id': row['id'], 'kind': kind,
                    'path_prefix': f'/structure/{bucket}/{index}',
                    'fields': {name: deepcopy(row[name]) for name in names},
                    'source_segment_ids': list(citations),
                    'source_segments': sources,
                    **({'document_id': document_id} if revision == '4.0' else {})})
        if len({row['id'] for row in entity_probes}) != len(entity_probes):
            raise ValueError('layer1.agreement.identity: duplicate entity ID')
        body['entity_probes'] = entity_probes
    if requested_revision in {'5.0', '6.0'}:
        body['schema_version'] = VERSION_5 if requested_revision == '5.0' else VERSION_6
        for name, section in proposal['sections'].items():
            citations = section['citation_ids'] or list(segments)
            by_document = {}
            for identity in citations:
                if identity not in segments:
                    raise ValueError('layer1.agreement.source: invalid section citation')
                document = segments[identity].get('document_id')
                by_document.setdefault(document, []).append(identity)
            for document, ids in by_document.items():
                # Colon cannot occur in a structural ID, so section probes
                # cannot collide with objects or facts. Never merge authorities.
                body['entity_probes'].append({'id': f'section:{name}:{document or "original"}',
                    'kind': 'section', 'path_prefix': f'/sections/{name}',
                    'fields': {key: deepcopy(section[key]) for key in ('text', 'question')},
                    'source_segment_ids': ids, 'source_segments': cited_segments(ids, document),
                    **({'document_id': document} if revision == '4.0' else {})})
    return {**body, "request_sha256": canonical_sha256(body)}


def validate_source_agreement_response(request, response):
    """Bind every model finding to this candidate's fact path and quoted source."""
    if (not isinstance(request, dict)
            or request.get("request_sha256") != canonical_sha256({
                key: value for key, value in request.items() if key != "request_sha256"})):
        raise ValueError("layer1.agreement.binding: request changed")
    if not isinstance(response, dict):
        raise ValueError("layer1.agreement.format: response must be an object")
    body = {key: value for key, value in response.items() if key != "agreement_sha256"}
    requested_version = request.get("schema_version")
    revision = {VERSION_5: VERSION_3, VERSION_6: VERSION_4}.get(requested_version, requested_version)
    if revision not in {VERSION, VERSION_2, VERSION_3, VERSION_4}:
        raise ValueError("layer1.agreement.version: unsupported request")
    expected = {"schema_version", "request_sha256", "reviewed_fact_ids", "findings"}
    if revision in {VERSION_2, VERSION_3, VERSION_4}:
        expected |= {"reviewed_source_segment_ids", "coverage_findings"}
    if revision in {VERSION_3, VERSION_4}:
        expected |= {'reviewed_entity_ids', 'entity_findings'}
    if revision == VERSION_4:
        expected.add('source_version_sha256')
    if (set(body) != expected
            or body["schema_version"] != requested_version
            or body["request_sha256"] != request["request_sha256"]
            or revision == VERSION_4 and body['source_version_sha256'] != request['source_version_sha256']):
        raise ValueError("layer1.agreement.binding: stale or malformed response")
    probes = {row["fact_id"]: row for row in request["probes"]}
    reviewed = body["reviewed_fact_ids"]
    if (not isinstance(reviewed, list) or len(reviewed) != len(probes)
            or any(type(identity) is not str for identity in reviewed)
            or set(reviewed) != set(probes) or len(set(reviewed)) != len(reviewed)):
        raise ValueError("layer1.agreement.coverage: every probed fact must be listed once")
    findings = body["findings"]
    if not isinstance(findings, list):
        raise ValueError("layer1.agreement.format: findings must be an array")
    seen_paths = set()
    required = {"fact_id", "path", "verdict", "source_segment_ids",
                "candidate_interpretation", "source_interpretation", "reason"}
    if revision == VERSION_4:
        required.add('document_id')
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != required:
            raise ValueError("layer1.agreement.format: invalid finding")
        if type(finding["fact_id"]) is not str or type(finding["path"]) is not str:
            raise ValueError("layer1.agreement.format: fact and path must be strings")
        probe = probes.get(finding["fact_id"])
        if probe is None:
            raise ValueError("layer1.agreement.scope: unknown fact")
        if revision == VERSION_4 and finding['document_id'] != probe['document_id']:
            raise ValueError('layer1.agreement.document: finding cites another document')
        paths = {probe["path_prefix"] + "/" + name for name in probe["fields"]}
        if finding["path"] not in paths or finding["path"] in seen_paths:
            raise ValueError("layer1.agreement.scope: path is not a unique probed field")
        seen_paths.add(finding["path"])
        citations = finding["source_segment_ids"]
        if (not isinstance(citations, list) or not citations
                or any(not isinstance(key, str) for key in citations)
                or not set(citations) <= set(probe["source_segment_ids"])):
            raise ValueError("layer1.agreement.source: finding cites another fact's source")
        if (finding["verdict"] not in {"contradicted", "insufficient"}
                or any(not isinstance(finding[key], str) or not finding[key].strip()
                       for key in ("candidate_interpretation", "source_interpretation", "reason"))):
            raise ValueError("layer1.agreement.format: finding needs a reasoned verdict")
    if revision in {VERSION_2, VERSION_3, VERSION_4}:
        source_probes = {row['id']: row for row in request['source_probes']}
        ids = set(source_probes)
        reviewed_segments = body["reviewed_source_segment_ids"]
        if (not isinstance(reviewed_segments, list) or len(reviewed_segments) != len(ids)
                or any(type(identity) is not str for identity in reviewed_segments)
                or set(reviewed_segments) != ids):
            raise ValueError("layer1.agreement.coverage: every source segment must be listed once")
        coverage = body["coverage_findings"]
        if not isinstance(coverage, list):
            raise ValueError("layer1.agreement.format: coverage findings must be an array")
        seen_segments = set()
        for finding in coverage:
            coverage_keys = {"source_segment_id", "candidate_gap", "source_interpretation", "reason"}
            if revision == VERSION_4:
                coverage_keys.add('document_id')
            if (not isinstance(finding, dict)
                    or set(finding) != coverage_keys
                    or type(finding['source_segment_id']) is not str
                    or finding["source_segment_id"] not in ids
                    or finding["source_segment_id"] in seen_segments):
                raise ValueError("layer1.agreement.source: invalid or duplicate coverage segment")
            if (revision == VERSION_4 and finding['document_id'] !=
                    source_probes[finding['source_segment_id']]['document_id']):
                raise ValueError('layer1.agreement.document: coverage cites another document')
            seen_segments.add(finding["source_segment_id"])
            if any(not isinstance(finding[key], str) or not finding[key].strip()
                   for key in ("candidate_gap", "source_interpretation", "reason")):
                raise ValueError("layer1.agreement.format: coverage finding needs an explanation")
    if revision in {VERSION_3, VERSION_4}:
        entity_probes = {row['id']: row for row in request['entity_probes']}
        reviewed_entities = body['reviewed_entity_ids']
        if (not isinstance(reviewed_entities, list) or len(reviewed_entities) != len(entity_probes)
                or any(type(i) is not str for i in reviewed_entities)
                or set(reviewed_entities) != set(entity_probes)):
            raise ValueError('layer1.agreement.coverage: every probed entity must be listed once')
        entity_findings = body['entity_findings']
        if not isinstance(entity_findings, list):
            raise ValueError('layer1.agreement.format: entity findings must be an array')
        seen_entity_paths = set()
        required_entity = {'entity_id', 'entity_kind', 'path', 'verdict', 'source_segment_ids',
                           'candidate_interpretation', 'source_interpretation', 'reason'}
        if revision == VERSION_4:
            required_entity.add('document_id')
        for finding in entity_findings:
            if not isinstance(finding, dict) or set(finding) != required_entity:
                raise ValueError('layer1.agreement.format: invalid entity finding')
            if type(finding['entity_id']) is not str or type(finding['path']) is not str:
                raise ValueError('layer1.agreement.format: entity and path must be strings')
            probe = entity_probes.get(finding['entity_id'])
            if (revision == VERSION_4 and probe is not None
                    and finding['document_id'] != probe['document_id']):
                raise ValueError('layer1.agreement.document: entity finding cites another document')
            if (probe is None or finding['entity_kind'] != probe['kind']
                    or finding['path'] not in {probe['path_prefix'] + '/' + name for name in probe['fields']}
                    or finding['path'] in seen_entity_paths):
                raise ValueError('layer1.agreement.scope: finding does not target a unique probed entity field')
            seen_entity_paths.add(finding['path'])
            citations = finding['source_segment_ids']
            if (not isinstance(citations, list) or not citations or len(set(citations)) != len(citations)
                    or any(not isinstance(i, str) for i in citations)
                    or not set(citations) <= set(probe['source_segment_ids'])):
                raise ValueError('layer1.agreement.source: entity finding cites another source')
            if (finding['verdict'] not in {'contradicted', 'insufficient'}
                    or any(not isinstance(finding[k], str) or not finding[k].strip()
                           for k in ('candidate_interpretation', 'source_interpretation', 'reason'))):
                raise ValueError('layer1.agreement.format: entity finding needs a reasoned verdict')
    digest = canonical_sha256(body)
    if "agreement_sha256" in response and response["agreement_sha256"] != digest:
        raise ValueError("layer1.agreement.binding: report changed")
    return {**deepcopy(body), "agreement_sha256": digest}
