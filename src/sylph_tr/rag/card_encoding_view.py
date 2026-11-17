"""Versioned semantic text views for public knowledge cards.

Only substantive prose enters embeddings. Provenance, hashes and private labels
remain in the index mapping, not in the semantic input.
"""

from __future__ import annotations

import hashlib
from typing import Callable, Mapping, Any


VIEW_VERSION = "sylph-tr.public-card-encoding-view/1.0"
FOCUSED_VIEW_VERSION = "sylph-tr.public-card-encoding-view/2.0"
ENCODING_VIEW_VERSIONS = (VIEW_VERSION, FOCUSED_VIEW_VERSION)


def validate_encoding_view_version(value: str) -> str:
    if not isinstance(value, str) or value not in ENCODING_VIEW_VERSIONS:
        raise ValueError("card encoding view version is unsupported")
    return value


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
                                max_tokens: int,
                                encoding_view_version: str = VIEW_VERSION) -> list[dict[str, Any]]:
    """Split only at semantic-field boundaries and repeat critical conditions."""
    validate_encoding_view_version(encoding_view_version)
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
    if encoding_view_version == FOCUSED_VIEW_VERSION:
        if not core_fits:
            raise ValueError("card encoding critical conditions exceed token budget")
        if token_count("\n".join([*core, *details])) <= max_tokens:
            groups.append([*core, *details])
        for label in ("Input", "Output", "State effect", "Reference", "Usage"):
            fields = [item for item in details if item.startswith(label + ":")]
            if not fields:
                continue
            group = [*core, *fields]
            if token_count("\n".join(group)) > max_tokens:
                raise ValueError("card encoding semantic field exceeds token budget")
            groups.append(group)
        # A complete view may equal its sole focused view. Encode it once.
        groups = [list(text.split("\n")) for text in dict.fromkeys("\n".join(group) for group in groups)]
    elif core_fits and token_count("\n".join([*core, *details])) <= max_tokens:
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
        views.append({"view_version": encoding_view_version, "view_id": f"v{ordinal:03d}",
                      "text": text,
                      "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                      "token_count": token_count(text)})
    return views
