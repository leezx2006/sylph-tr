"""Planning admission policy, separate from execution and security evidence.

Public input is a deliberately small sufficient case, not a complete attacker
deduction procedure. Other inputs retain a source/witness ordering obligation.
"""

ACTION_PLANNING_POLICY_VERSION = 'sylph-tr.action-planning/2.0'


def public_network_input(environment, message_id):
    """All actual receive fields are public under the explicit active network."""
    fields = environment.messages[message_id].get(
        'receive_fields', environment.messages[message_id]['fields'])
    return (environment.normalized.get('threat_model', {}).get('network') == 'active_dolev_yao'
            and bool(fields) and set(fields) <= environment.public_values)
