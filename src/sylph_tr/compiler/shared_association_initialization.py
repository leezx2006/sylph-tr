"""Host-owned initializer units for an explicit shared-association declaration.

The public entry point emits only an initializer component. The experimental
action compiler uses the internal renderer after its own closed DSL checks.
No caller-provided AST, formula or inferred uniqueness restriction enters the
source declaration. Production refinement and full ISO goals remain open.
"""
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.shared_associations import validate_shared_associations

def _name(prefix,*parts):
    return prefix+'_'+ '_'.join(str(len(p))+'_'+p for p in parts)

def compile_shared_association_initializers(plan):
    validated=validate_shared_associations(plan)
    units, bindings = _compile_association_units([item['declaration'] for item in validated['associations']])
    body=dict(schema_version='sylph-tr.shared-association-initializers/1.0',validated=validated,units=units,bindings=bindings,
        integrated_with_action_compiler=False,production_admission=False)
    return {**body,'component_sha256':canonical_sha256(body)}


def _compile_association_units(declarations, value_names=None):
    """Internal renderer. Call only after source/environment/DSL validation."""
    units=[];bindings=[]
    def fact(name,args,persistent=False):return dict(name=name,arguments=args,persistent=persistent)
    def rule(name,premises,conclusions,actions=None):return dict(kind='rule',name=name,let_bindings=[],premises=premises,actions=actions or [],conclusions=conclusions)
    for row in declarations:
        start = len(units)
        aid=row['association_id'];ids=[b['value_ref'] for b in row['identity_bindings']]
        # Semantic IDs are checked as identifiers before becoming names in a
        # separate host namespace. The same map must later be used by actions.
        variables={ref:(value_names or {}).get(ref,_name('assoc',aid,ref)) for ref in [*ids,row['key_value_ref']]}
        public=['$'+variables[r] for r in ids];key='~'+variables[row['key_value_ref']]
        args=[*public,key];role_facts=[_name('AssocRole',aid,b['role']) for b in row['identity_bindings']]
        owned=_name('AssocOwned',aid);revealed=_name('AssocReveal',aid)
        states=[_name('AssocState',aid,sid) for sid in row['initial_states']]
        created=[fact(f,args,True) for f in role_facts]+[fact(owned,[identity,key],True) for identity in public]
        units.append(rule(_name('AssocIdentities',aid),[],[fact('Out',['<'+', '.join(public)+'>'])]))
        units.append(rule(_name('AssocRegister',aid),[fact('In',['<'+', '.join(public)+'>']),fact('Fr',[key])],created))
        units.append(rule(_name('AssocStart',aid),[fact(f,args,True) for f in role_facts],[fact(f,args) for f in states]))
        if row['disclosure']=='per_identity_any_time':
            # The original owned-key relation guards these message variables;
            # changing their source sorts would require a separate refinement.
            owner=_name('reveal',aid,'owner');secret=_name('reveal',aid,'secret')
            units.append(rule(_name('AssocDisclose',aid),[fact(owned,[owner,secret],True)],[fact('Out',[secret])],[fact(revealed,[owner])]))
        bindings.append(dict(association_id=aid,key_id=row['key_id'],value_variables=variables,
            role_facts=dict(zip([b['role'] for b in row['identity_bindings']],role_facts)),
            state_facts=dict(zip(row['initial_states'],states)),owned_key_fact=owned,reveal_event=revealed,
            carried_fields=[*ids,row['key_value_ref']],state_owner_prefix=False,
            rule_names=[u['name'] for u in units[start:]]))
    return units, bindings
