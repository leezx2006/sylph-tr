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
        parent = self.parents.setdefault(token, token)
        if parent != token:
            self.parents[token] = self.root(parent)
        return self.parents[token]

    def representative(self, ref):
        return self.root(self.token(ref))

    def equal(self, left, right):
        a, b = self.representative(left), self.representative(right)
        if a != b:
            self.parents[b] = a

    def dependencies(self, ref):
        # Only locally established equality may expose a local constructor's
        # inputs. A received opaque transcript has no sender-side recipe.
        reached = {self.token(ref)}
        while True:
            roots = {self.root(t) for t in reached}
            more = set(reached)
            for token in set(self.bindings.values()) | set(self.inputs):
                if self.root(token) in roots:
                    more.add(token)
                    more.update(self.inputs.get(token, ()))
            if more == reached:
                return reached
            reached = more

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

    def authenticates(self, evidence_ref, peer_token, peer):
        proof = self.verification(evidence_ref)
        return bool(proof and peer_token is not None
            and proof['kind'] == 'verify_registered_signature'
            and proof['subject'] == peer and proof['subject'] != self.role
            and proof['trust_source'] in {'initial', 'registered', 'certificate'}
            and any(self.root(t) == self.root(peer_token) for t in proof['covered']))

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
                proof['covered'] = {mapping[t] for t in proof['covered'] if t in mapping}
                proof['message_token'] = mapping.get(proof['message_token'])
                self.verifications[target] = proof
            if source in old.dh_keys:
                peer_ref, peer, peer_token = old.dh_keys[source]
                self.dh_keys[target] = (peer_ref, peer, mapping.get(peer_token))

    def audit(self):
        return json.loads(json.dumps({
            'scope': 'rule_local_with_co_carried_state_fields',
            'refinement_proved': False,
            'transferred_equalities': sorted(self.transferred_equalities),
            'verifications': {ref: {k: v for k, v in proof.items()
                if k not in {'covered', 'message_token'}}
                for ref in sorted(self.bindings)
                if (proof := self.verification(ref)) is not None},
        }))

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
