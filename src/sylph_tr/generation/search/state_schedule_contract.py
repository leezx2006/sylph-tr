"""Data contract shared by producer and independent replay, without planning code.

Plan identity covers protocol semantics. Resource counters are audit metadata;
the enclosing composition digest still binds their actual recorded bytes.
Neither an unsigned report nor a digest establishes resource enforcement.
"""
import math
from collections.abc import Mapping


SEMANTIC_FIELDS = frozenset({'schema_version', 'blocks', 'frontier', 'state_policy',
    'knowledge_witness_sha256', 'stored_field_count', 'proof_authority'})
RESULT_FIELDS = frozenset({'found', 'plan_sha256', 'expanded_nodes', 'generated_nodes', 'budget_report'})
_COUNTERS = frozenset({'expanded_nodes', 'generated_nodes', 'branch_attempts', 'queued_nodes', 'peak_queue_nodes'})
_LIMITS = frozenset({'max_expanded_nodes', 'max_generated_nodes', 'max_branch_attempts',
    'max_queue_nodes', 'timeout_seconds'})


def state_schedule_semantics(schedule):
    return {key: schedule[key] for key in SEMANTIC_FIELDS}


def valid_schedule_budget_report(report):
    """Validate syntax/accounting only; never trust this as a host receipt."""
    if not isinstance(report, Mapping) or set(report) != {
        'schema_version', 'limits', 'usage', 'scope', 'status', 'stop_reason'}:
        return False
    if (report['schema_version'] != 'sylph-tr.search-resource-budget/1.0'
            or report['scope'] != 'cooperative_search_only_not_hard_memory_limit_or_frontier_checkpoint'
            or report['status'] != 'available' or report['stop_reason'] is not None):
        return False
    limits, usage = report['limits'], report['usage']
    if not isinstance(limits, Mapping) or set(limits) != _LIMITS or not isinstance(usage, Mapping) or set(usage) != _COUNTERS:
        return False
    for key, n in limits.items():
        if key == 'timeout_seconds':
            if type(n) not in (int, float) or isinstance(n, float) and not math.isfinite(n) or n <= 0:
                return False
        elif type(n) is not int or n < (0 if key == 'max_branch_attempts' else 1):
            return False
    if any(type(n) is not int or n < 0 for n in usage.values()):
        return False
    return (all(usage[key] <= limits['max_' + key] for key in _COUNTERS - {'peak_queue_nodes', 'queued_nodes'})
        and usage['queued_nodes'] <= usage['peak_queue_nodes'] <= min(limits['max_queue_nodes'], usage['generated_nodes']))
