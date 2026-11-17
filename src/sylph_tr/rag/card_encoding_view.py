"""Versioned semantic text views for public knowledge cards.

Only substantive prose enters embeddings. Provenance, hashes and private labels
remain in the index mapping, not in the semantic input.
"""

from __future__ import annotations

import hashlib
from typing import Callable, Mapping, Any


VIEW_VERSION = "sylph-tr.public-card-encoding-view/1.0"


def _items(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return [item.strip() for item in value if item.strip()]
    raise ValueError(f"card encoding {field} requires prose strings")


def project_card_encoding_views(card: Mapping[str, Any], *,
                                token_count: Callable[[str], int],
                                max_tokens: int) -> list[dict[str, Any]]:
    """Split only at semantic-field boundaries and repeat critical conditions."""
    if type(max_tokens) is not int or max_tokens < 1 or not callable(token_count):
        raise ValueError("card encoding requires a positive token bound and tokenizer")
    if not isinstance(card, Mapping) or not isinstance(card.get("knowledge"), Mapping):
        raise ValueError("card encoding requires public knowledge metadata")
    knowledge = card["knowledge"]
    intent = []
    for field, label in (("semantic_intent", "Intent"),):
        intent.extend(f"{label}: {item}" for item in _items(card.get(field), field))
    conditions = []
    for field, label in (("preconditions", "Prerequisite"),
                         ("negative_conditions", "Negative condition"),
                         ("abstractions", "Abstraction")):
        conditions.extend(f"{label}: {item}" for item in _items(knowledge.get(field), field))
    core = [*intent, *conditions]
    if not intent:
        raise ValueError("card encoding has no semantic intent or conditions")
    if token_count("\n".join(intent)) > max_tokens:
        raise ValueError("card encoding critical conditions exceed token budget")
    details = []
    for field, label in (("inputs", "Input"), ("outputs", "Output"),
                         ("state_effects", "State effect"),
                         ("reference_fragment", "Reference"),
                         ("usage_notes", "Usage")):
        details.extend(f"{label}: {item}" for item in _items(knowledge.get(field), field))
    groups: list[list[str]] = []
    core_fits = token_count("\n".join(core)) <= max_tokens
    if core_fits and token_count("\n".join([*core, *details])) <= max_tokens:
        groups.append([*core, *details])
    else:
        if core_fits:
            groups.append(core)
        else:
            current = list(intent)
            for item in conditions:
                if token_count("\n".join([*current, item])) > max_tokens:
                    if current == intent:
                        raise ValueError("card encoding critical conditions exceed token budget")
                    groups.append(current)
                    current = [*intent, item]
                    if token_count("\n".join(current)) > max_tokens:
                        raise ValueError("card encoding critical conditions exceed token budget")
                else:
                    current.append(item)
            groups.append(current)
        anchors = [next((item for item in conditions if item.startswith(prefix)), "")
                   for prefix in ("Prerequisite:", "Negative condition:")]
        anchored = list(intent)
        for anchor in anchors:
            if anchor and token_count("\n".join([*anchored, anchor])) <= max_tokens:
                anchored.append(anchor)
        for item in details:
            for base in (core if core_fits else [], anchored, intent):
                if base and token_count("\n".join([*base, item])) <= max_tokens:
                    groups.append([*base, item])
                    break
            else:
                raise ValueError("card encoding semantic field exceeds token budget")
    views = []
    for ordinal, group in enumerate(groups):
        text = "\n".join(group)
        views.append({"view_version": VIEW_VERSION, "view_id": f"v{ordinal:03d}",
                      "text": text,
                      "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                      "token_count": token_count(text)})
    return views
