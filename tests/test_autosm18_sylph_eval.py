from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "evaluation" / "run_autosm18_sylph_eval.py"
SPEC = importlib.util.spec_from_file_location("run_autosm18_sylph_eval", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_official_case_count_is_eighteen() -> None:
    assert len(MODULE.CASES) == 18
    assert len(set(MODULE.CASES)) == 18


def test_lemma_and_restriction_blocks_are_extracted_without_rules() -> None:
    source = '''theory T\nbegin\nrestriction Eq: "All x #i. E(x) @i ==> x=x"\nrule R:\n [ Fr(~x) ] --[ E(~x) ]-> [ ]\nlemma Reach:\n exists-trace "Ex x #i. E(x) @i"\nend\n'''
    lemmas, oracle = MODULE.lemma_contract(source)
    assert lemmas == [{"name": "Reach", "trace_quantifier": "exists-trace"}]
    assert "restriction Eq" in oracle
    assert "lemma Reach" in oracle
    assert "rule R" not in oracle


def test_scored_contract_excludes_unreported_helper_lemmas() -> None:
    source = '''theory T\nbegin\nrestriction Eq: "All x #i. E(x) @i ==> x=x"\nlemma Scored:\n exists-trace "Ex #i. E() @i"\nlemma Helper:\n "All #i. E() @i ==> F() @i"\nend\n'''
    lemmas, oracle = MODULE.lemma_contract(source, {"Scored"})
    assert lemmas == [{"name": "Scored", "trace_quantifier": "exists-trace"}]
    assert "restriction Eq" in oracle
    assert "lemma Scored" in oracle
    assert "lemma Helper" not in oracle


def test_prompt_never_contains_reference_source() -> None:
    messages = MODULE.prompt_messages(
        case_id="demo",
        description="A sends a nonce to B.",
        interface=[{"name": "Commit", "arity": 2}],
        round_index=1,
    )
    rendered = messages[1]["content"]
    assert "reference_model" not in rendered
    assert "theory T" not in rendered
    assert "reference rule" not in rendered.lower()
    assert "Commit" in rendered


def test_oracle_injection_replaces_final_end() -> None:
    result = MODULE.inject_oracle("theory T\nbegin\nend\n", 'lemma L:\n exists-trace "Ex #i. F() @i"')
    assert result.count("\nend\n") == 1
    assert "lemma L" in result


def test_official_summary_parser_uses_reference_models_only() -> None:
    source = '''summary of summaries:\n\nanalyzed: Demo-P.spthy\n  L (all-traces): verified (3 steps)\n\nsummary of summaries:\n\nanalyzed: Demo-R.spthy\n  L (all-traces): falsified - found trace (4 steps)\n'''
    assert MODULE.official_expected_verdicts(source) == {"Demo-R.spthy": {"L": "falsified"}}


def test_fidelity_gate_rejects_missing_interface() -> None:
    candidate = "theory T\nbegin\nrule R: [ Fr(~x) ] --> [ Out(~x) ]\nend\n"
    reference = "theory T\nbegin\nrule R: [ Fr(~x) ] --[ Commit(~x) ]-> [ Out(~x) ]\nend\n"
    report = MODULE.fidelity_gate(candidate, reference, [{"name": "Commit", "arity": 1}])
    assert report["passed"] is False
    assert report["missing_action_signatures"] == [{"name": "Commit", "arity": 1}]
