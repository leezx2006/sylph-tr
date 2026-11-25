"""Frozen AutoSM publication consistency, not a new model/proof experiment."""
from regression.test_autosm18_full_chain_comparison import MODULE, UPSTREAM


def test_published_autosm_process_and_rewriting_verdicts_match() -> None:
    summary = MODULE.published_summary(
        (UPSTREAM / "summarized_results.txt").read_text(encoding="utf-8")
    )
    baseline = MODULE.autosm_published_baseline(summary)
    assert baseline["security_scorable_count"] == 17
    assert baseline["exact_task_matches"] == 17
    assert baseline["matched_lemmas"] == baseline["shared_lemmas"] == 97
