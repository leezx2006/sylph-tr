"""Small hand-authored wire fixtures for host checks, not semantic gold."""
from copy import deepcopy
from tests.layer1_cases import SOURCE, all_facts, structure


def wire_case():
    value = structure()
    value['schema_version'] = 'sylph-tr.layer1-structure/1.2'
    value['logic_groups'] = []
    for row in [*value['objects'], *all_facts(value), *value['statements']]:
        row['source'] = {'kind': 'original_explicit', 'citation_ids': ['source_0001']}
    proposal = {'schema_version': 'sylph-tr.layer1-extraction/2.3',
                'structure': value, 'sections': {name: {'text': SOURCE, 'citation_ids': ['source_0001'],
                                                      'question': ''} for name in value['modules']}}
    request = {'natural_language': SOURCE, 'outline_format': 'structured_v2_3',
               'task_mode': 'existing_protocol', 'protocol_id': 'contract_fixture'}
    return request, deepcopy(proposal)
