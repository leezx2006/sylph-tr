"""Host-derived relevance and deficits for bounded, heuristic planning.

This is a conservative *syntactic relevance union*, not a reachability proof,
attack cause, or admissible cost lower bound. Alternative producers, routes,
and restoration slots are all included. Their missing inputs need not all be
needed by a successful plan, so counts may overestimate actual remaining work.
Conversely they ignore scheduling/cryptographic semantics and may underestimate
it. Consumers may order candidates with these hints; they must not prune legal
branches or grant acceptance from them. The ordinary frontier and final goal
checks remain authoritative for this finite planning grammar.
"""

from collections import defaultdict, deque
from copy import deepcopy


class KnowledgeSearchGuidance:
    """Public-domain-only hints; call ``check`` during closure and evaluation.

    ``initial_roles`` may be a role sequence or the initial-knowledge mapping.
    Rule and delivery records are the already validated search input records.
    There is no catalog access, retrieval, hidden task lookup, or proof input.
    """

    def __init__(self, initial_roles, derivations, required_knowledge,
                 transferable_values, edges, required_deliveries=(),
                 state_memory=None, check=None):
        self._check = check if check is not None else lambda: None
        self._check()
        self.roles = tuple(sorted(initial_roles))
        self.required = {role: set(required_knowledge.get(role, ())) for role in self.roles}
        self.needed = {role: set() for role in self.roles}
        self.rules = tuple(sorted(derivations, key=lambda row: row.derivation_id))
        self.deliveries = tuple(sorted(required_deliveries, key=lambda row: row.delivery_id))
        self.relevant_derivation_ids = set()
        self.relevant_state_ids = set()
        self._required_consumed = set(state_memory.required_consumed) if state_memory is not None else set()
        slots = deepcopy(state_memory.slots) if state_memory is not None else {}
        self._persistent_required = {identifier for identifier in self._required_consumed
                                     if slots[identifier]["persistent"]}
        transferable = set(transferable_values)
        producers = defaultdict(list)
        incoming = defaultdict(list)
        related_slots = defaultdict(list)
        pending = deque()

        def need(role, ref):
            self._check()
            if ref not in self.needed[role]:
                self.needed[role].add(ref)
                pending.append((role, ref))

        def need_rule(rule):
            self._check()
            if rule.derivation_id in self.relevant_derivation_ids:
                return
            self.relevant_derivation_ids.add(rule.derivation_id)
            for ref in rule.requires:
                need(rule.role, ref)

        def need_slot(identifier):
            self._check()
            if identifier in self.relevant_state_ids:
                return
            self.relevant_state_ids.add(identifier)
            slot = slots[identifier]
            for ref in slot["fields"]:
                need(slot["owner"], ref)

        for rule in self.rules:
            self._check()
            for ref in rule.produces:
                self._check()
                producers[(rule.role, ref)].append(rule)
        by_id = {rule.derivation_id: rule for rule in self.rules}
        for sender, receiver in sorted(edges):
            self._check()
            incoming[receiver].append(sender)
        for identifier, slot in sorted(slots.items()):
            self._check()
            for ref in slot["fields"]:
                self._check()
                related_slots[(slot["owner"], ref)].append(identifier)
        for role in self.roles:
            self._check()
            for ref in sorted(self.required[role]):
                need(role, ref)
        for delivery in self.deliveries:
            self._check()
            for ref in delivery.fields:
                need(delivery.sender, ref)
            for identifier in delivery.after_derivations:
                need_rule(by_id[identifier])
        for identifier in sorted(self._required_consumed):
            need_slot(identifier)

        # Least finite closure over role/value pairs. Cycles and alternative
        # producers are retained without repeated traversal of the same pair.
        while pending:
            self._check()
            role, ref = pending.popleft()
            for rule in producers[(role, ref)]:
                need_rule(rule)
            if ref in transferable:
                for sender in incoming[role]:
                    need(sender, ref)
            for identifier in related_slots[(role, ref)]:
                need_slot(identifier)
        self._check()

    def features(self, frontier, fired, delivered):
        """JSON-serializable snapshot of deficits, not an acceptance endpoint.

        State phase counts distinguish not-created (two stages) from created
        but unconsumed (one). Persistent slots with a consumption obligation
        are explicitly reported as unsatisfiable in the current slot grammar;
        the heuristic does not fake completion or remove that obligation.
        """
        self._check()
        available = {}
        missing_required = {}
        missing_related = {}
        for role in self.roles:
            self._check()
            available[role] = frontier.available(role)
            required = sorted(self.required[role] - available[role])
            related = sorted(self.needed[role] - available[role])
            if required:
                missing_required[role] = required
            if related:
                missing_related[role] = related
        missing_deliveries = []
        delivery_prerequisites = []
        unfired_delivery_prerequisites = set()
        for delivery in self.deliveries:
            self._check()
            if delivery.delivery_id in delivered:
                continue
            missing_deliveries.append(delivery.delivery_id)
            missing_fields = sorted(set(delivery.fields) - frontier.data[delivery.sender])
            unfired = sorted(set(delivery.after_derivations) - set(fired))
            unfired_delivery_prerequisites.update(unfired)
            delivery_prerequisites.append({"delivery_id": delivery.delivery_id,
                "sender": delivery.sender, "missing_fields": missing_fields,
                "unfired_derivations": unfired})
        blocked_verifications = []
        for rule in self.rules:
            self._check()
            if (rule.derivation_id not in self.relevant_derivation_ids
                    or rule.derivation_id in fired or rule.operator != "verify_signature"):
                continue
            missing = sorted(set(rule.requires) - available[rule.role])
            if missing:
                blocked_verifications.append({"derivation_id": rule.derivation_id,
                    "role": rule.role, "missing_inputs": missing})
        memory = frontier.state_memory
        consumed = memory.consumed if memory is not None else set()
        created = memory.created if memory is not None else set()
        unconsumed = sorted(self._required_consumed - consumed)
        uncreated = sorted(set(unconsumed) - created)
        counts = {
            "direct_goal_gap": sum(len(refs) for refs in missing_required.values()) + len(missing_deliveries),
            "required_state_stage_gap": len(unconsumed) + len(uncreated),
            "relevant_prerequisite_gap": sum(len(refs) for refs in missing_related.values())
                                         + len(unfired_delivery_prerequisites),
            "missing_required_values": sum(len(refs) for refs in missing_required.values()),
            "missing_deliveries": len(missing_deliveries),
            "blocked_verifications": len(blocked_verifications),
            "missing_verification_inputs": sum(len(row["missing_inputs"]) for row in blocked_verifications),
        }
        self._check()
        return {"missing_required_knowledge": missing_required,
                "missing_relevant_knowledge": missing_related,
                "missing_deliveries": missing_deliveries,
                "missing_delivery_prerequisites": delivery_prerequisites,
                "blocked_verifications": blocked_verifications,
                "uncreated_required_states": uncreated,
                "unconsumed_required_states": unconsumed,
                "unconsumable_persistent_states": sorted(self._persistent_required - consumed),
                "counts": counts, "proof_authority": "none", "admissible_lower_bound": False}

    def priority(self, frontier, fired, delivered):
        """Lower sorts first; tuple ordering has no cost-optimality guarantee."""
        counts = self.features(frontier, fired, delivered)["counts"]
        return (counts["direct_goal_gap"], counts["required_state_stage_gap"],
                counts["relevant_prerequisite_gap"])
