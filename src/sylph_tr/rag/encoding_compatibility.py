"""Reviewed compatibility between an index and a later encoding runtime."""
from collections.abc import Mapping
from typing import Any

from sylph_tr.hashing import canonical_sha256


# This upgrade adds dependency, integrity and build-input checks. The model,
# tokenizer, text preparation, vector calculation and ranking remain unchanged.
REVIEWED_ENCODING_UPGRADES = frozenset({
    (
        "f635e52cdb8c0a3c5ec12df5332e558ab13fcc3bdaa7df4a99002b7aa4f7d4ea",
        "120785cbfe8052fe7680c05a853d5f9090ff10384a6b53501165fe14af253683",
    ),
})


def encoding_contract_matches(indexed: Mapping[str, Any], runtime: Mapping[str, Any]) -> bool:
    """Accept identical contracts or an explicitly reviewed, complete pair."""
    if not isinstance(indexed, Mapping) or not isinstance(runtime, Mapping):
        return False
    for contract in (indexed, runtime):
        body = {key: value for key, value in contract.items() if key != "contract_sha256"}
        if contract.get("contract_sha256") != canonical_sha256(body):
            return False
    return indexed == runtime or (
        indexed["contract_sha256"], runtime["contract_sha256"]
    ) in REVIEWED_ENCODING_UPGRADES
