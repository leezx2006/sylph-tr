"""Shared fail-closed policy for retired fixed-family v3 execution."""


class LegacyV3RetiredError(ValueError):
    """Historical records remain readable; no legacy work may be started."""

    code = "legacy_v3_retired"

    def __init__(self) -> None:
        super().__init__(
            "Legacy semantic_v3 execution is retired. Historical records remain "
            "readable but cannot be started, retried, or resumed. Create a new "
            "semantic_action workflow with a reviewed public host task; legacy "
            "evidence does not authorize current strict acceptance."
        )
