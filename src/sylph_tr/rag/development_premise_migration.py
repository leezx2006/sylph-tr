"""Explicit source-bound pending-card condition migration; never review promotion."""
from copy import deepcopy
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.applicability import validate_requirements
from sylph_tr.rag.card_index_admission import CardSnapshot
from sylph_tr.rag.independent_review_packet import _source_passages
from sylph_tr.rag.knowledge_claim_review import card_claims
from sylph_tr.rag.knowledge_hierarchy import validate_knowledge_hierarchy
from sylph_tr.rag.public_knowledge import knowledge_eligibility

SCHEMA='sylph-tr.development-card-premise-migration/1.0'
SCHEMA_V2='sylph-tr.development-card-premise-migration/2.0'
SCHEMA_V3='sylph-tr.development-card-premise-migration/3.0'
SCHEMA_V4='sylph-tr.development-card-premise-migration/4.0'
_ROOT_FIELDS={'schema_version','base_catalog_sha256','base_hierarchy_sha256',
    'source_ledger_sha256','base_claim_proposals_sha256','machine_author_id','entries'}
_ENTRY_FIELDS={'document_id','base_content_sha256','requirements','source_support',
    'unresolved_condition_paths','branch_notes'}
_SUPPORT_FIELDS={'requirement_index','source_field_path','source_passage_ids','evidence_type','notes'}
# These are existing host actions and primitive IDs, not new modeled mechanisms.
_PRIMITIVE_BY_OPERATION={'verify_registered_signature':'verify_signature',
    'sign_registered':'sign','derive_public_key':'derive_public_key',
    'consume_state':'consume_state','read_persistent_state':'load_state',
    'compare_bound_field':'check_equality','fresh_value':'fresh','create_state':'create_state',
    'build_transcript':'construct_transcript','bind_identity':'bind_identity','bind_context':'bind_context',
    'send_message':'send','receive_message':'receive','emit_running':'emit_running',
    'emit_commit':'emit_commit','emit_secret':'emit_secret','terminate':'terminate'}


def _exact(value,fields,label):
    if not isinstance(value,dict) or set(value)!=fields:
        raise ValueError('premise migration: exact '+label+' fields required')


def _text(value,label):
    if not isinstance(value,str) or not value.strip() or len(value)>1800:
        raise ValueError('premise migration: bounded '+label+' text required')


def _conditions(card):
    prefixes=('/knowledge/preconditions','/knowledge/negative_conditions','/knowledge/abstractions')
    return [claim for claim in card_claims(card) if any(
        claim['field_path']==prefix or claim['field_path'].startswith(prefix+'/') for prefix in prefixes)]


def _base_proposals(catalog,value):
    if (not isinstance(value,dict) or value.get('schema_version')!='sylph-tr.rag-machine-claim-proposals/1.0'
            or value.get('authority')!='machine_suggestion_only_not_independent_review_or_release'
            or value.get('catalog_sha256')!=canonical_sha256(catalog)
            or not isinstance(value.get('proposals'),list)):
        raise ValueError('premise migration: pending base claim proposals differ')
    rows={}
    for row in value['proposals']:
        key=(row.get('document_id'),row.get('claim_id'))
        if key in rows or row.get('review_decision')!='unassessed':
            raise ValueError('premise migration: duplicate or adjudicated base claim')
        rows[key]=row
    expected={}
    for card in catalog['documents']:
        passages=set(card['knowledge']['provenance']['source_passage_ids'])
        for claim in card_claims(card):
            key=(card['document_id'],claim['claim_id'])
            row=rows.get(key,{})
            cited=row.get('candidate_passage_ids')
            if (any(row.get(field)!=claim[field] for field in ('field_path','text'))
                    or not isinstance(cited,list) or len(set(cited))!=len(cited)
                    or not set(cited)<=passages or not isinstance(row.get('reason'),str)
                    or not isinstance(row.get('machine_assessment'),str)):
                raise ValueError('premise migration: base proposal does not match source-bound claim')
            expected[key]=row
    if set(expected)!=set(rows):
        raise ValueError('premise migration: incomplete or extra base claims')
    return expected


def migrate_pending_card_premises(*, catalog,hierarchy,source_ledger_path,repository_root,
        recipe,expected_recipe_sha256,base_claim_proposals):
    _exact(recipe,_ROOT_FIELDS,'recipe')
    if recipe['schema_version'] not in {SCHEMA,SCHEMA_V2,SCHEMA_V3,SCHEMA_V4} or canonical_sha256(recipe)!=expected_recipe_sha256:
        raise ValueError('premise migration: external recipe pin or version differs')
    host_operations=recipe['schema_version'] in {SCHEMA_V2,SCHEMA_V3,SCHEMA_V4}
    source_checks=recipe['schema_version'] in {SCHEMA_V3,SCHEMA_V4}
    declaration_checks=recipe['schema_version']==SCHEMA_V4
    _text(recipe['machine_author_id'],'machine author')
    if not recipe['machine_author_id'].startswith('machine:'):
        raise ValueError('premise migration: machine author cannot claim independent reviewer identity')
    ledger=json.loads(Path(source_ledger_path).read_text(encoding='utf-8'))
    for field,current in (('base_catalog_sha256',catalog),('base_hierarchy_sha256',hierarchy),
            ('source_ledger_sha256',ledger),('base_claim_proposals_sha256',base_claim_proposals)):
        if recipe[field]!=canonical_sha256(current):
            raise ValueError('premise migration: stale '+field)
    if (catalog.get('schema_version')!='sylph-tr.rag-development-catalog/1.0'
            or catalog.get('status')!='analyst_development_pending_independent_review'
            or catalog.get('runtime_admission_granted') is not False
            or catalog.get('source_ledger_sha256')!=recipe['source_ledger_sha256']):
        raise ValueError('premise migration: only pending development catalog allowed')
    snapshot=CardSnapshot(catalog,None,recipe['source_ledger_sha256'],repository_root=Path(repository_root))
    checked=validate_knowledge_hierarchy(hierarchy,snapshot=snapshot,namespace='development',
        source_ledger=Path(source_ledger_path),repository_root=Path(repository_root),
        expected_hierarchy_sha256=recipe['base_hierarchy_sha256'])
    passages=_source_passages(ledger,Path(repository_root).resolve())
    old_proposals=_base_proposals(catalog,base_claim_proposals)
    entries=recipe['entries']
    if not isinstance(entries,list) or not 1<=len(entries)<=64:
        raise ValueError('premise migration: bounded nonempty entries required')
    original={card['document_id']:card for card in catalog['documents']}
    migrated=deepcopy(catalog)
    current={card['document_id']:card for card in migrated['documents']}
    changes={}
    for entry in entries:
        _exact(entry,_ENTRY_FIELDS|({'source_condition_checks'} if source_checks else set()),'entry')
        identity=entry['document_id']
        if identity not in original or identity in changes:
            raise ValueError('premise migration: unknown or duplicate document')
        old=original[identity]
        if source_checks and old['knowledge']['schema_version']!='sylph-tr.public-knowledge/1.2':
            raise ValueError('source.condition: explicit version1.2 predecessor required')
        if entry['base_content_sha256']!=canonical_sha256(old):
            raise ValueError('premise migration: stale card body')
        _text(entry['branch_notes'],'local branch notes')
        requirements=entry['requirements']
        validate_requirements(requirements,parameterized=True,host_operations=host_operations)
        if not requirements:
            raise ValueError('premise migration: explicit current-object requirements required')
        for requirement in requirements:
            if requirement['kind']=='host_operation':
                if any(_PRIMITIVE_BY_OPERATION.get(kind) not in old['knowledge']['operator_ids']
                        for kind in requirement['operation_kinds']):
                    raise ValueError('premise migration: host operation branch differs from existing card operators')
                continue
            for field in ('ref','role') if 'role' in requirement else ('ref',):
                selector=requirement[field]
                if not isinstance(selector,dict):
                    raise ValueError('premise migration: generic card needs task-bound object selectors')
                if any(_PRIMITIVE_BY_OPERATION.get(kind) not in old['knowledge']['operator_ids']
                        for kind in selector['operation_kinds']):
                    raise ValueError('premise migration: action branch differs from existing card operators')
        support=entry['source_support']
        if not isinstance(support,list) or len(support)!=len(requirements):
            raise ValueError('premise migration: every typed requirement needs source support')
        claim_paths={row['field_path'] for row in card_claims(old)}
        bound=set(old['knowledge']['provenance']['source_passage_ids'])
        for index,row in enumerate(support):
            _exact(row,_SUPPORT_FIELDS,'source support')
            cited=row['source_passage_ids']
            if (type(row['requirement_index']) is not int or row['requirement_index']!=index
                    or row['source_field_path'] not in claim_paths or row['evidence_type']!='application_condition'
                    or not isinstance(cited,list) or not cited or len(set(cited))!=len(cited)
                    or not set(cited)<=bound):
                raise ValueError('premise migration: unrelated source or unsupported direct-source claim')
            _text(row['notes'],'application condition notes')
        conditions=_conditions(old)
        if entry['unresolved_condition_paths']!=[row['field_path'] for row in conditions]:
            raise ValueError('premise migration: every unchecked source condition must remain unresolved')
        metadata=current[identity]['knowledge']
        metadata['schema_version']=('sylph-tr.public-knowledge/1.4' if declaration_checks else
            'sylph-tr.public-knowledge/1.3' if source_checks else
            'sylph-tr.public-knowledge/1.2' if host_operations else 'sylph-tr.public-knowledge/1.1')
        metadata['requirements']=deepcopy(requirements)
        metadata['unresolved_conditions']=list(dict.fromkeys(row['text'] for row in conditions))
        if source_checks:
            from sylph_tr.rag.source_condition_checks import validate_source_condition_checks
            metadata['source_condition_checks']=deepcopy(entry['source_condition_checks'])
            if len(metadata['source_condition_checks'])!=len(conditions):
                raise ValueError('source.condition: every source field requires a bound record')
            metadata['unresolved_conditions']=list(dict.fromkeys(row['text'] for row,record in
                zip(conditions,metadata['source_condition_checks']) if record.get('check') is None))
            validate_source_condition_checks(metadata)
        knowledge_eligibility(current[identity],None,phase='initial',operator_ids=metadata['operator_ids'])
        changes[identity]=entry
    classification=deepcopy(hierarchy)
    classification['origin']={'schema_version':hierarchy['schema_version'],
        'hierarchy_sha256':checked.hierarchy_sha256}
    classification['catalog_sha256']=canonical_sha256(migrated)
    for entry in classification['entries']:
        entry['content_sha256']=canonical_sha256(current[entry['document_id']])
    validate_knowledge_hierarchy(classification,snapshot=CardSnapshot(migrated,None,snapshot.source_ledger_sha256,
        repository_root=Path(repository_root)),
        namespace='development',source_ledger=Path(source_ledger_path),repository_root=Path(repository_root),
        expected_hierarchy_sha256=canonical_sha256(classification))
    proposals=[]
    inventory=[]
    for card in migrated['documents']:
        identity=card['document_id']
        conditions=_conditions(original[identity])
        change=changes.get(identity)
        inventory.append({'document_id':identity,'content_sha256':canonical_sha256(card),
            'typed_migration_applied':change is not None,'typed_requirement_count':len(card['knowledge'].get('requirements',[])),
            'source_conditions':[{'field_path':row['field_path'],'text':row['text'],
                'coverage':'not_fully_host_encoded','review_decision':'unassessed',
                'source_passage_ids':card['knowledge']['provenance']['source_passage_ids']} for row in conditions],
            'application_branch':deepcopy(change) if change else None})
        for claim in card_claims(card):
            prior=old_proposals.get((identity,claim['claim_id']))
            if prior is not None:
                proposals.append(deepcopy(prior))
                continue
            if claim['field_path'].startswith('/knowledge/requirements/'):
                source=change['source_support'][int(claim['field_path'].split('/')[3])]
                assessment='proposed_application_condition_not_source_direct'
                reason=source['notes']+' Unresolved source conditions remain unknown; no proof or execution authority.'
                cited=source['source_passage_ids']
            elif claim['field_path'].startswith('/knowledge/unresolved_conditions/'):
                source=next(row for row in conditions if row['text']==claim['text'])
                prior=old_proposals[(identity,source['claim_id'])]
                assessment='source_text_inherited_unresolved_for_current_task'
                reason='Unresolved duplicate of '+source['field_path']+'; prior machine text assessment: '+prior['reason']
                cited=prior['candidate_passage_ids']
            elif claim['field_path'].startswith('/knowledge/source_condition_checks/'):
                source=conditions[int(claim['field_path'].split('/')[3])]
                prior=old_proposals[(identity,source['claim_id'])]
                assessment='proposed_source_condition_binding_not_independent_review'
                reason=('Source field/text pin or scoped host predicate for '+source['field_path']+
                    '. Local key/event/message checks do not establish source fidelity, identity authentication or protocol security. '
                    'Mapping fidelity and applicability require real independent review; unencoded conditions stay unknown.')
                cited=prior['candidate_passage_ids']
            else:
                raise ValueError('premise migration: unexpected substantive prose rewrite')
            proposals.append({'document_id':identity,**claim,'machine_assessment':assessment,
                'candidate_passage_ids':deepcopy(cited),'reason':reason,'review_decision':'unassessed'})
    return {'catalog':migrated,'hierarchy':classification,
        'condition_inventory':{'authority':'machine_inventory_only_not_independent_review',
            'catalog_sha256':canonical_sha256(migrated),'recipe_sha256':expected_recipe_sha256,
            'fixed_source_passages':passages,'cards':inventory},
        'machine_claim_proposals':{'schema_version':base_claim_proposals['schema_version'],
            'authority':base_claim_proposals['authority'],'catalog_sha256':canonical_sha256(migrated),
            'proposals':proposals},
        'migration_report':{'authority':'pending_development_only_no_execution_or_proof',
            'card_count':len(migrated['documents']),
            'typed_card_count':sum(bool(card['knowledge'].get('requirements')) for card in migrated['documents']),
            'migrated_card_count':len(changes),'unchanged_card_count':len(migrated['documents'])-len(changes),
            'host_checked_card_count':sum(any(req['kind']=='host_operation' for req in
                card['knowledge'].get('requirements',[])) for card in migrated['documents']),
            'unmigrated_card_count':sum(not card['knowledge'].get('requirements') for card in migrated['documents']),
            'source_condition_count':sum(len(row['source_conditions']) for row in inventory),
            'source_checked_card_count':sum(card['knowledge'].get('schema_version') in
                {'sylph-tr.public-knowledge/1.3','sylph-tr.public-knowledge/1.4'}
                for card in migrated['documents']),
            'source_condition_predicate_count':sum(record['check'] is not None for card in migrated['documents']
                for record in card['knowledge'].get('source_condition_checks',[])),
            'catalog_sha256':canonical_sha256(migrated),'hierarchy_sha256':canonical_sha256(classification),
            'source_ledger_sha256':snapshot.source_ledger_sha256,'recipe_sha256':expected_recipe_sha256,
            'formal_release_activated':False,'goal_complete':False}}
