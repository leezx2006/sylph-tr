"""Propose scoped authentication certificates from the complete actual target.

These are positions and finite profiles for closed Lean checks, never proof
results. No compiler or generator is called to manufacture expected rules.
Unsupported goals remain explicit; the original input/model is never changed.
"""
from copy import deepcopy
from sylph_tr.hashing import canonical_sha256

VERSION = 'sylph-tr.authentication-proposals/1.1'


def _pair_contains(wanted, term):
    """Mirror only the admitted pair projections, never open signatures/keys."""
    return wanted == term or (term['kind'] == 'pair' and
        (_pair_contains(wanted, term['left']) or _pair_contains(wanted, term['right'])))


def _transcript(sender, recipient, challenge):
    return {'kind': 'pair', 'left': {'kind': 'atom', 'slot': sender},
            'right': {'kind': 'pair', 'left': {'kind': 'atom', 'slot': recipient},
                      'right': challenge}}


def _event(signature, sender, recipient, challenge, message):
    return {'signature': signature, 'arguments': [
        {'kind': 'atom', 'slot': sender}, {'kind': 'atom', 'slot': recipient}, challenge, message]}


def _output_supported(rule, term, sender, recipient, running):
    """Proposal-side scope only; Lean independently checks outputB again."""
    kind = term['kind']
    if kind == 'pair':
        return (_output_supported(rule, term['left'], sender, recipient, running) and
                _output_supported(rule, term['right'], sender, recipient, running))
    if kind == 'app2' and term['symbol'] == 1:
        message = term['arguments'][0]
        return any(event == _event(running, sender, recipient, challenge, message) and
                   message == _transcript(sender, recipient, challenge)
                   for event in rule['events'] for challenge in event['arguments'])
    if kind == 'var':
        return ((term['sort'] == 'fresh' and term['binder'] in rule['fresh_binders']) or
                any(_pair_contains(term, source) for source in rule['inputs']))
    # Source projections are not currently emitted by this target decoder.
    if kind == 'app1':
        return term['symbol'] == 0  # pk is opaque
    if kind == 'app2':
        return term['symbol'] == 3  # mac is opaque
    if kind == 'app3':
        return term['symbol'] == 2  # verify has no visible signature
    return kind in {'atom', 'fresh'}


def _commit_supported(rule, event, registration, sender, recipient, commit, true_atom):
    """Mirror guardB's exact binding, comparison, input and public premise."""
    for left, right in rule['equalities']:
        if (left['kind'] != 'app3' or left['symbol'] != 2 or
                right != {'kind': 'atom', 'slot': true_atom}):
            continue
        signature, message, public_key = left['arguments']
        if not any(_pair_contains(signature, source) for source in rule['inputs']):
            continue
        premise = {'signature': registration['public_signature'], 'arguments': [
            {'kind': 'atom', 'slot': registration['owner']}, public_key]}
        if premise not in rule['persistent_premises']:
            continue
        for challenge in event['arguments']:
            if message != _transcript(sender, recipient, challenge):
                continue
            for received in event['arguments']:
                # The supported theorem requires an actual explicit comparison.
                # A signature-only older fixture may be valid but is outside
                # this theorem profile; do not invent a reflexive guard for it.
                if (event == _event(commit, sender, recipient, challenge, received) and
                        any(message == a and received == b for a, b in rule['equalities'])):
                    return True
    return False


def _unique_state_supported(rule, state, owner, commit):
    """Mirror ChallengeUniquenessV6.ValidMode over the whole inventory."""
    premises, conclusions = rule['linear_premises'], rule['linear_conclusions']
    commits = [event for event in rule['events'] if event['signature'] == commit]
    if not premises and not conclusions and not commits:
        return True
    def token(term):
        return {'signature': state, 'arguments': [{'kind': 'atom', 'slot': owner}, term]}
    if not premises and not commits:
        return any(conclusions == [token({'kind': 'var', 'binder': binder, 'sort': 'fresh'})]
                   for binder in rule['fresh_binders'])
    if not conclusions and len(premises) == 1:
        for term in premises[0]['arguments']:
            if term['kind'] == 'var' and premises == [token(term)]:
                return all(len(event['arguments']) > 2 and event['arguments'][2] == term for event in commits)
    return False


def _scope_issue(witness, profile):
    """Reject unsupported proposals before optional theorem emission.

    This is a compatibility preflight, not a new proof/acceptance authority.
    The generated Lean instance still rechecks all these finite predicates.
    """
    rules = witness['actual_target']['target_rules']
    registration = witness['registrations'][profile['registration_index']]
    sender, recipient, running, commit = (profile[key] for key in ('sender', 'recipient', 'running', 'commit'))
    for rule in rules:
        if not all(_output_supported(rule, term, sender, recipient, running) for term in rule['outputs']):
            return 'authentication_output_origin_profile_not_supported'
        if not all(_commit_supported(rule, event, registration, sender, recipient, commit,
                                     witness['actual_target']['true_atom'])
                   for event in rule['events'] if event['signature'] == commit):
            return 'authentication_commit_binding_profile_not_supported'
        if not _unique_state_supported(rule, profile['state'], profile['owner'], commit):
            return 'authentication_linear_consumption_profile_not_supported'
    return None


def injective_formula(sender, recipient, commit, running):
    fields = [{'kind':'publicName','value':sender}, {'kind':'publicName','value':recipient},
              {'kind':'bound','value':0}, {'kind':'bound','value':1}]
    def action(signature, time):
        return {'kind':'action','signature':signature,'arguments':deepcopy(fields),'time':time}
    def binary(kind, left, right):return {'kind':kind,'left':left,'right':right}
    def quant(kind, variable, body):return {'kind':kind,'variable':variable,'body':body}
    def neg(body):return {'kind':'neg','body':body}
    body = binary('imp', action(commit,0), quant('existsTime',1,
        binary('conj', binary('conj', action(running,1), binary('before',1,0)),
            neg(quant('existsTime',2,binary('conj',action(commit,2),neg(binary('timeEqual',0,2))))))))
    return quant('allMessage',0,quant('allMessage',1,quant('allTime',0,body)))


def prepare_profiles(witness, goals):
    result = []
    rules = witness['actual_target']['target_rules']
    for goal in goals:
        row = {'goal_id':goal['id'], 'status':'unsupported', 'eligible':False,
               'reason':'authentication_formula_profile_not_supported',
               'proof_authority':'none', 'scope':'arbitrary finite custom-core executions only'}
        result.append(row)
        encoded = [(i,f) for i,f in enumerate(witness['formula_encodings']) if f['name']==goal['id']]
        if goal['kind']!='injective_agreement' or len(encoded)!=1:
            continue
        index, formula = encoded[0]
        if formula['status']!='encoded' or formula['trace_quantifier']!='all-traces':continue
        row.update(formula_index=index, actual_formula_sha256=formula['actual_formula_sha256'])
        try:
            implication = formula['formula']['body']['body']['body']
            commit = implication['left']['signature']
            running = implication['right']['body']['left']['left']['signature']
            fields = implication['left']['arguments']
            sender, recipient = fields[0]['value'], fields[1]['value']
            expected = injective_formula(sender,recipient,commit,running)
        except (KeyError,TypeError,IndexError):continue
        if canonical_sha256(expected)!=canonical_sha256(formula['formula']):continue
        commit_rules=[(i,rule) for i,rule in enumerate(rules)
                      if any(event['signature']==commit for event in rule['events'])]
        profiles=[]
        for rule_index, rule in commit_rules:
            states=[fact for fact in rule['linear_premises']
                    if fact['signature']['arity']==2 and not fact['signature']['persistent']
                    and fact['signature']['kind']=='ordinary' and len(fact['arguments'])==2
                    and fact['arguments'][0]['kind']=='atom']
            sites=[site for site in witness['verification_origin_sites']
                   if site['rule_index']==rule_index and site['eligible']]
            if len(states)!=1 or len(sites)!=1:break
            profiles.append({'state':deepcopy(states[0]['signature']),
                             'owner':states[0]['arguments'][0]['slot'],
                             'registration_index':sites[0]['registration_index']})
        if not profiles or len(profiles)!=len(commit_rules) or any(p!=profiles[0] for p in profiles):
            row['reason']='unique_linear_state_and_registered_verification_profile_required';continue
        row.update(profiles[0], sender=sender,recipient=recipient,commit=deepcopy(commit),running=deepcopy(running),
            challenge_index=2, actual_rule_inventory_sha256=canonical_sha256(rules))
        try:
            issue = _scope_issue(witness, row)
        except (KeyError, TypeError, IndexError, ValueError):
            issue = 'authentication_structural_profile_malformed'
        if issue:
            row['reason'] = issue
            continue
        row.update(status='closed_check_required', eligible=True, reason=None)
    return result


def required_declarations(profiles):
    """Names must all be in fresh real Lean output for requested authentication."""
    return [name+str(i) for i,p in enumerate(profiles) if p['eligible']
            for name in ('actualAuthentication','actualUniqueCommit','actualInjectiveAgreement','actualSourceInjectiveAgreement')]
