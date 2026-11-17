"""Typed reference graph and bounded patch impact; prose is never a reference."""
from collections import deque
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_schema import FIELDS, REFERENCE_KINDS, ARRAY_FIELDS, iter_facts, cell_schema
from sylph_tr.generation.json_schema import validate_json_schema


def build_dependency_graph(candidate):
    structure = candidate['structure']; nodes = {}; edges = []; invalid_cells = []
    def node(identity, kind, path): nodes[identity] = {'id':identity,'kind':kind,'path':path}
    def edge(owner, target, kind):
        if target != 'protocol': edges.append({'owner':owner,'target':target,'kind':kind})
    for i,obj in enumerate(structure['objects']):
        node(obj['id'], obj['kind'], f'/structure/objects/{i}')
        if obj['scope']['status'] == 'specified': edge(obj['id'],obj['scope']['value'],'scope')
    for _,path,fact in iter_facts(structure):
        path = '/structure' + path
        node(fact['id'],'fact',path)
        for name,descriptor in FIELDS[fact['kind']].items():
            cell = fact['fields'].get(name); pointer = path + '/fields/' + name
            node(pointer,'field',pointer); edge(fact['id'],pointer,'contains')
            if not validate_json_schema(cell, cell_schema(descriptor))['passed']:
                invalid_cells.append(pointer)
                continue
            if descriptor in REFERENCE_KINDS and cell['status'] == 'specified':
                for target in cell['value'] if descriptor in ARRAY_FIELDS else [cell['value']]:
                    edge(pointer,target,'reference')
    for i,row in enumerate(structure['relations']):
        node(row['id'],'relation',f'/structure/relations/{i}')
        for key in ('from_id','to_id'): edge(row['id'],row[key],'endpoint')
        if row['kind'] == 'depends_on': edge(row['from_id'],row['to_id'],'semantic_dependency')
        if row['kind'] == 'before': edge(row['to_id'],row['from_id'],'order')
        if row['kind'] in {'verifies','same_as','conflicts_with'}:
            edge(row['from_id'],row['to_id'],'recheck'); edge(row['to_id'],row['from_id'],'recheck')
    for i,row in enumerate(structure['statements']):
        node(row['id'],'statement',f'/structure/statements/{i}')
        for target in row['fact_ids']: edge(row['id'],target,'maps')
    for i,row in enumerate(structure.get('logic_groups', [])):
        node(row['id'],'logic_group',f'/structure/logic_groups/{i}')
        for target in row['statement_ids']: edge(row['id'],target,'maps'); edge(target,row['id'],'logic')
        for alternative in row['alternatives']:
            for target in alternative['object_ids']: edge(row['id'],target,'alternative')
    body = {'schema_version':'sylph-tr.layer1-dependencies/1.0',
            'candidate_sha256':canonical_sha256(candidate),'nodes':sorted(nodes.values(),key=lambda r:r['id']),
            'edges':sorted(edges,key=lambda r:(r['owner'],r['target'],r['kind']))}
    if invalid_cells:
        # A partial graph is usable only for repairing cell shapes. Missing
        # edges are not evidence that deletion or movement is safe.
        body.update(complete=False, invalid_cell_paths=sorted(invalid_cells))
    return {**body,'graph_sha256':canonical_sha256(body)}


def impact_for_nodes(graph, changed_ids):
    reverse = {}
    for edge in graph['edges']: reverse.setdefault(edge['target'],set()).add(edge['owner'])
    changed = set(changed_ids); seen = set(changed); queue = deque(sorted(changed))
    while queue:
        for dependent in sorted(reverse.get(queue.popleft(),())):
            if dependent not in seen: seen.add(dependent); queue.append(dependent)
    body = {'graph_sha256':graph['graph_sha256'], 'changed_ids':sorted(changed),
            'direct_dependent_ids':sorted(set().union(*(reverse.get(i,set()) for i in changed))),
            'recheck_ids':sorted(seen - changed)}
    return {**body,'impact_sha256':canonical_sha256(body)}


def patch_impact(candidate, patch):
    graph = build_dependency_graph(candidate)
    def changed_node(edit):
        if edit['op'] == 'replace_entity_field':
            if edit['path'].startswith('/sections/'):
                return edit['path']
            parts = edit['path'].split('/')
            return candidate['structure'][parts[2]][int(parts[3])]['id']
        if edit['op'] in {'replace_cell', 'add_registered_object', 'replace_section_citations',
                          'replace_section_question', 'replace_section_text'}:
            return edit['path']
        return edit.get('fact_id', edit.get('for_fact_id'))
    changed = [changed_node(e) for e in patch['edits']]
    impact = impact_for_nodes(graph, [i for i in changed if i])
    removed = {e['fact_id'] for e in patch['edits'] if e['op'] == 'remove_fact'}
    impact['must_update_ids'] = sorted({e['owner'] for e in graph['edges']
                                      if e['target'] in removed and e['kind'] in {'reference','endpoint','maps'}})
    impact['impact_sha256'] = canonical_sha256({k:v for k,v in impact.items() if k!='impact_sha256'})
    return impact
