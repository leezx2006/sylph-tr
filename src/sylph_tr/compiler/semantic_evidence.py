"""Host-only rule-local evidence, projected through actual state fact fields.

Tokens identify static local bindings, not global protocol objects or runtime
sessions. Each state read creates fresh local tokens; only relations between
co-carried fields of that one fact survive. This is a finite admission policy,
not a proof of Python/Tamarin refinement or cryptographic authentication.
"""
from copy import deepcopy
import json


class EvidenceScope:
    def __init__(self, step_id, role, public_refs, initial_refs):
        self.step_id, self.role = step_id, role
        self.public_refs = set(public_refs)
        self.bindings = {ref: ('public', ref) for ref in public_refs}
        self.parents = {}
        self.inputs = {}
        self.verifications = {}
        self.dh_keys = {}
        self.sequence = 0
        self.transferred_equalities = set()
        for ref in sorted(initial_refs):
            if ref not in self.bindings:
                self.bind(ref)

    def bind(self, ref):
        if ref in self.public_refs:
            return
        self.sequence += 1
        self.bindings[ref] = (self.step_id, self.role, self.sequence, ref)

    def token(self, ref):
        # An unavailable ref must not alias a local or another rule's value.
        return self.bindings.get(ref, ('unavailable', self.step_id, ref))

    def root(self, token):
        # Iterative compression preserves the existing representative policy;
        # a long, valid comparison chain must not exhaust Python's call stack.
        if self.parents.setdefault(token, token) == token:
            return token
        path = []
        current = token
        while (parent := self.parents.setdefault(current, current)) != current:
            path.append(current)
            current = parent
        for member in path:
            self.parents[member] = current
        return current

    def representative(self, ref):
        return self.root(self.token(ref))

    def equal(self, left, right):
        a, b = self.representative(left), self.representative(right)
        if a != b:
            self.parents[b] = a

    def dependencies(self, ref):
        # Only locally established equality may expose a local constructor's
        # inputs. A received opaque transcript has no sender-side recipe.
        return self._dependency_tokens({self.token(ref)})

    def _dependency_tokens(self, seeds):
        # Build once per query: no stale cache across bind/equal/restore. Visit
        # each equivalence class and its actual constructor edges only once.
        members = {}
        for token in set(self.bindings.values()) | set(self.inputs):
            members.setdefault(self.root(token), set()).add(token)
        reached, expanded, pending = set(seeds), set(), set(seeds)
        while pending:
            roots = {self.root(token) for token in pending} - expanded
            if not roots:
                break
            expanded.update(roots)
            layer = set().union(*(members.get(root, ()) for root in roots))
            pending = set().union(*(self.inputs.get(member, ()) for member in layer))
            reached.update(layer, pending)
        return reached

    def construct(self, ref, refs):
        self.inputs[self.token(ref)] = set().union(*(self.dependencies(r) for r in refs))

    def verify(self, ref, message, key_id, key, kind, operation_index):
        self.verifications[self.token(ref)] = {
            'subject': key.get('owner') if kind == 'verify_registered_signature' else None,
            'verifier': self.role, 'key_ref': key_id, 'trust_source': key['trust_source'],
            'kind': kind, 'message_ref': message, 'message_token': self.token(message),
            'covered': self.dependencies(message),
            'origin': (self.step_id, operation_index),
        }

    def verification(self, ref):
        return self.verifications.get(self.token(ref))

    def verification_binding_failure(self, ref):
        """Controlled host diagnostic; never serialize a token as a fact."""
        proof = self.verification(ref)
        if proof is None:
            return 'missing_current_verification'
        if proof['message_token'] is None:
            return 'message_not_co_carried'
        if self.bindings.get(proof['message_ref']) != proof['message_token']:
            return 'message_binding_replaced_or_missing'
        return None

    def authentication_failure(self, evidence_ref, peer_token, peer):
        failure = self.verification_binding_failure(evidence_ref)
        if failure:
            return failure
        proof = self.verification(evidence_ref)
        if peer_token is None:
            return 'peer_share_not_co_carried'
        if proof['kind'] != 'verify_registered_signature':
            return 'registered_signature_required'
        if proof['subject'] != peer or proof['subject'] == self.role:
            return 'signature_subject_mismatch'
        if proof['trust_source'] not in {'initial', 'registered', 'certificate'}:
            return 'untrusted_key_source'
        # Equality checked after verification can expose a constructor at the
        # later use site. Start from frozen tokens, never look up old coverage
        # by variable name. Projection through a frame has already removed
        # non-carried tokens/recipes, and cannot be undone by this closure.
        if not any(self.root(t) == self.root(peer_token)
                   for t in self._dependency_tokens(proof['covered'])):
            return 'missing_local_comparison_or_covered_share'
        return None

    def authenticates(self, evidence_ref, peer_token, peer):
        return self.authentication_failure(evidence_ref, peer_token, peer) is None

    def save(self, fields):
        # Keep a host snapshot, not a model-provided witness or a global map.
        return {'fields': list(fields), 'scope': deepcopy(self)}

    def restore(self, frame):
        old = frame['scope']
        mapping = {old.token(ref): self.token(ref) for ref in self.public_refs}
        for ref in frame['fields']:
            self.bind(ref)
            mapping[old.token(ref)] = self.token(ref)
        carried = list(mapping)
        for left in carried:
            for right in carried:
                if old.root(left) == old.root(right):
                    self.parents[self.root(mapping[right])] = self.root(mapping[left])
                    if left != right:
                        names = sorted(ref for ref in set(frame['fields']) | self.public_refs
                                       if old.token(ref) in {left, right})
                        if len(names) == 2:
                            self.transferred_equalities.add(tuple(names))
        for ref in frame['fields']:
            source, target = old.token(ref), self.token(ref)
            self.inputs[target] = {mapping[t] for t in old.inputs.get(source, ()) if t in mapping}
            if source in old.verifications:
                proof = deepcopy(old.verifications[source])
                # Include equations established AFTER verification but BEFORE
                # this saved fact. Project before discarding uncarried helpers;
                # later reads of another fact cannot fill those missing links.
                proof['covered'] = {mapping[t] for t in old._dependency_tokens(proof['covered']) if t in mapping}
                proof['message_token'] = mapping.get(proof['message_token'])
                self.verifications[target] = proof
            if source in old.dh_keys:
                peer_ref, peer, peer_token = old.dh_keys[source]
                self.dh_keys[target] = (peer_ref, peer, mapping.get(peer_token))

    def audit(self):
        return {
            'scope': 'rule_local_with_co_carried_state_fields',
            'refinement_proved': False,
            'transferred_equalities': sorted(self.transferred_equalities),
            'verifications': {ref: {k: v for k, v in proof.items()
                if k not in {'covered', 'message_token'}}
                for ref in sorted(self.bindings)
                if (proof := self.verification(ref)) is not None},
        }

    def observation(self):
        """Serializable local bindings for host analysis; not model authority."""
        proofs = {}
        for ref in sorted(self.bindings):
            proof = self.verification(ref)
            if proof is not None:
                proofs[ref] = {**{k: deepcopy(v) for k, v in proof.items() if k != 'covered'},
                               'covered': sorted(proof['covered'], key=repr)}
        # JSON-native snapshots keep stored context and actual provider payload
        # identical; internal tuple tokens themselves remain untouched.
        return json.loads(json.dumps({'bindings': {ref: self.token(ref) for ref in sorted(self.bindings)},
                                      'verifications': proofs}, sort_keys=True))
