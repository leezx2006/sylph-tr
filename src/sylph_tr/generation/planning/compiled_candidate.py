"""Request-local compiler proposal transport, without cached proof authority.

JSON serialization retains the ordinary materialized candidate fields only.
The private proposal is copied on read and always independently lowered.
"""
from copy import deepcopy
from sylph_tr.hashing import canonical_sha256


class CompiledCandidate(dict):
    def __init__(self, materialized, projection):
        super().__init__(materialized)
        self._proposal = deepcopy(projection)
        self._inputs_sha256 = self._input_identity()

    def _input_identity(self):
        return canonical_sha256({'environment': self['augmented_requirement_environment'],
                                 'plan': self['semantic_action_plan']})

    def actual_compiler_proposal(self):
        if self._inputs_sha256 != self._input_identity():
            raise ValueError('compiler proposal belongs to different materialized inputs')
        return deepcopy(self._proposal)
