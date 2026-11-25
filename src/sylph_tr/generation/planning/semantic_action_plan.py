"""High-level, closed semantic actions with deterministic typed elaboration.

The model-facing plan deliberately contains no variable declarations, type
strings, recursive terms, state argument vectors, knowledge sets, Tamarin
facts, or proof claims.  All such representation details belong to the host
and are derived from a trusted requirement environment.


Compatibility facade and DSL projection. For the individual responsibilities,
see semantic_action_types/environment/schema/scheduling/elaboration/repairs.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.threat_model import project_threat_capabilities

from sylph_tr.domain.semantic_types import REQUIREMENT_ENVIRONMENT_VERSION as REQUIREMENT_ENVIRONMENT_VERSION
from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_VERSION as SEMANTIC_ACTION_PLAN_VERSION
from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_PATCH_VERSION as SEMANTIC_ACTION_PLAN_PATCH_VERSION
from sylph_tr.domain.semantic_types import TYPED_ACTION_IR_VERSION as TYPED_ACTION_IR_VERSION
from sylph_tr.domain.semantic_types import IDENTIFIER as IDENTIFIER
from sylph_tr.domain.semantic_types import ATOMIC_TYPES as ATOMIC_TYPES
from sylph_tr.domain.semantic_types import PARAMETRIC_TYPES as PARAMETRIC_TYPES
from sylph_tr.domain.semantic_types import EVENT_KINDS as EVENT_KINDS
from sylph_tr.domain.semantic_types import GOAL_KINDS as GOAL_KINDS
from sylph_tr.domain.semantic_types import KEY_KINDS as KEY_KINDS
from sylph_tr.domain.semantic_types import TRUST_SOURCES as TRUST_SOURCES
from sylph_tr.domain.semantic_types import TRANSCRIPT_CONSTRUCTION_KINDS as TRANSCRIPT_CONSTRUCTION_KINDS
from sylph_tr.domain.semantic_types import _transcript_input_refs as _transcript_input_refs
from sylph_tr.domain.semantic_types import SemanticActionError as SemanticActionError
from sylph_tr.domain.semantic_types import _identifier as _identifier
from sylph_tr.domain.semantic_types import _object as _object
from sylph_tr.domain.semantic_types import _list as _list
from sylph_tr.domain.semantic_types import _exact_keys as _exact_keys
from sylph_tr.domain.semantic_types import SemanticType as SemanticType
from sylph_tr.domain.semantic_types import parse_semantic_type as parse_semantic_type
from sylph_tr.domain.semantic_types import _require_scope as _require_scope
from sylph_tr.domain.semantic_types import _verification_private_pair as _verification_private_pair
from sylph_tr.domain.semantic_types import _require_signature_key as _require_signature_key
from sylph_tr.domain.semantic_types import _require_type as _require_type
from sylph_tr.domain.semantic_types import _dsl_type as _dsl_type

from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment as RequirementEnvironment
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment as validate_requirement_environment

from sylph_tr.generation.planning.semantic_action_schema import _closed_object as _closed_object
from sylph_tr.generation.planning.semantic_action_schema import _static_operation_domains as _static_operation_domains
from sylph_tr.generation.planning.semantic_action_schema import semantic_action_plan_contract as semantic_action_plan_contract
from sylph_tr.generation.planning.semantic_action_schema import semantic_action_plan_patch_contract as semantic_action_plan_patch_contract

from sylph_tr.compiler.semantic_action_scheduling import _split_leading_sends_before_receive as _split_leading_sends_before_receive
from sylph_tr.compiler.semantic_action_scheduling import _canonicalize_state_input_order as _canonicalize_state_input_order
from sylph_tr.compiler.semantic_action_scheduling import _continuation_requirement_preflight as _continuation_requirement_preflight
from sylph_tr.compiler.semantic_action_scheduling import _schedule_semantic_steps as _schedule_semantic_steps

from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan as elaborate_semantic_action_plan

from sylph_tr.generation.repair.semantic_action_repairs import apply_semantic_action_plan_patch as apply_semantic_action_plan_patch
from sylph_tr.generation.repair.semantic_action_repairs import enforce_requirement_transcript_components_repair as enforce_requirement_transcript_components_repair
from sylph_tr.generation.repair.semantic_action_repairs import reorder_local_value_producers_repair as reorder_local_value_producers_repair
from sylph_tr.generation.repair.semantic_action_repairs import apply_terminal_state_output_repair as apply_terminal_state_output_repair
from sylph_tr.generation.repair.semantic_action_repairs import split_same_transition_linear_state_repair as split_same_transition_linear_state_repair
from sylph_tr.generation.repair.semantic_action_repairs import relocate_secret_events_after_confirmation_repair as relocate_secret_events_after_confirmation_repair






__all__ = [
    "ATOMIC_TYPES",
    "PARAMETRIC_TYPES",
    "REQUIREMENT_ENVIRONMENT_VERSION",
    "SEMANTIC_ACTION_PLAN_VERSION",
    "SEMANTIC_ACTION_PLAN_PATCH_VERSION",
    "TYPED_ACTION_IR_VERSION",
    "RequirementEnvironment",
    "SemanticActionError",
    "SemanticType",
    "apply_semantic_action_plan_patch",
    "apply_terminal_state_output_repair",
    "split_same_transition_linear_state_repair",
    "relocate_secret_events_after_confirmation_repair",
    "elaborate_semantic_action_plan",
    "parse_semantic_type",
    "compile_semantic_action_plan",
    "project_semantic_action_plan_to_protocol_dsl",
    "semantic_action_plan_contract",
    "semantic_action_plan_patch_contract",
    "validate_requirement_environment",
]

from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan, project_semantic_action_plan_to_protocol_dsl
