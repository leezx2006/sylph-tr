from __future__ import annotations

from types import SimpleNamespace

from sylph_tr.runtime.api import runtime_readiness


def test_reviewed_card_health_is_disabled_when_only_legacy_rag_exists() -> None:
    host = SimpleNamespace(_reviewed_card_runtime=None)

    status = runtime_readiness._reviewed_card_rag_readiness(host)

    assert status["configured"] is False
    assert status["ready"] is False
    assert status["disabled"] is True
    assert status["release_sha256"] is None


def test_reviewed_card_health_revalidates_configured_release() -> None:
    revoked = False

    def revalidate() -> None:
        if revoked:
            raise ValueError("reviewed release is revoked")

    reviewed = SimpleNamespace(
        backend="bm25",
        config={"expected_release_sha256": "a" * 64,
                "expected_index_manifest_sha256": None},
        snapshot=SimpleNamespace(documents=[{"document_id": "reviewed-fixture"}]),
        revalidate=revalidate,
    )
    host = SimpleNamespace(_reviewed_card_runtime=reviewed)

    status = runtime_readiness._reviewed_card_rag_readiness(host)
    assert status["ready"] is True
    assert status["release_sha256"] == "a" * 64
    assert status["card_count"] == 1

    revoked = True
    status = runtime_readiness._reviewed_card_rag_readiness(host)
    assert status["configured"] is True
    assert status["ready"] is False
    assert status["blockers"][0]["code"] == "reviewed_card_rag.revalidation_failed"


def test_reviewed_card_health_does_not_expose_internal_failure_path() -> None:
    def revalidate() -> None:
        raise ValueError("private release path D:\\internal\\release.json changed")

    reviewed = SimpleNamespace(
        backend="bm25",
        config={"expected_release_sha256": "a" * 64,
                "expected_index_manifest_sha256": None},
        snapshot=SimpleNamespace(documents=[]),
        revalidate=revalidate,
    )
    status = runtime_readiness._reviewed_card_rag_readiness(
        SimpleNamespace(_reviewed_card_runtime=reviewed))

    assert status["ready"] is False
    assert "D:\\internal" not in status["blockers"][0]["message"]
