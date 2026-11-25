"""Remove the complete composer in an isolated source copy, not a mock.

Regression caught: eagerly importing a compatibility composer makes the new
search/compiler unusable when that full protocol implementation is absent.
These are structural checks, not Tamarin proofs or a blind generalization test.
"""

import ast
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]


def test_search_and_compiler_work_with_complete_composer_physically_removed(tmp_path):
    source = tmp_path / "src"
    shutil.copytree(ROOT / "src", source, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    module = source / "sylph_tr/generation/planning/executable_protocol_operator.py"
    text = module.read_text(encoding="utf-8")
    definitions = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)
                   and n.name == "compose_signed_challenge_vertical_slice"]
    assert len(definitions) == 1
    node = definitions[0]
    lines = text.splitlines(keepends=True)
    # Only the complete function is removed; keep all atomic contracts and
    # package exports unchanged so that an import dependency really fails.
    module.write_text("".join(lines[:node.lineno - 1] + lines[node.end_lineno:]), encoding="utf-8")
    assert not any(isinstance(n, ast.FunctionDef) and n.name == node.name
                   for n in ast.parse(module.read_text(encoding="utf-8")).body)
    cases = json.loads((ROOT / "configs/signature-goal-v3-positive-20260904.json").read_text(encoding="utf-8"))["cases"]
    # Current in-memory structural test inputs explicitly choose registration;
    # the historical file and its experiment denominator remain unchanged.
    for case in cases:
        case["signature_goal"]["key_initialization"] = "repeatable"
    for index, case in enumerate(deepcopy(cases)):
        goal = case["signature_goal"]
        names = {goal["signer"]: f"UnseenSigner{index}", goal["verifier"]: f"UnseenVerifier{index}"}
        names.update({row["value_id"]: f"UnseenField{index}X{j}" for j, row in enumerate(goal["inputs"])})
        goal["protocol_id"] = f"UnseenProtocol{index}"
        goal["signer"], goal["verifier"] = names[goal["signer"]], names[goal["verifier"]]
        for row in goal["inputs"]:
            row["value_id"] = names[row["value_id"]]
            row["source_role"] = names[row["source_role"]]
        for field in ["agreement_fields", "before_challenge", "unavailable_verifier_fields"]:
            goal[field] = [names.get(value, value) for value in goal[field]]
        context = f"AddedContext{index}"
        goal["inputs"].append({"value_id": context, "kind": "payload", "source": "initial", "source_role": goal["verifier"]})
        goal["agreement_fields"].append(context)
        cases.append({"case_id": f"renamed-context-{index}", "signature_goal": goal})
    noninjective = deepcopy(cases[0]["signature_goal"])
    noninjective.update(protocol_id="NoFreshnessOneMessage", injective=False, freshness_allowed=False, max_messages=1)
    cases.append({"case_id": "one-message", "signature_goal": noninjective})
    four_message = deepcopy(cases[1]["signature_goal"])
    four_message.update(protocol_id="RequestAndNotification", confirmation_required=True, max_messages=4)
    cases.append({"case_id": "four-messages", "signature_goal": four_message})
    child = r'''
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import sylph_tr.generation as generation
from sylph_tr.generation import executable_protocol_operator as legacy
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
assert not hasattr(legacy, 'compose_signed_challenge_vertical_slice')
assert not hasattr(generation, 'compose_signed_challenge_vertical_slice')
# A fixed baseline must actually be unavailable: no substitute or fallback.
try:
    import sylph_tr.generation.signature_fixed_goal_baseline
except ImportError:
    pass
else:
    raise AssertionError('complete baseline unexpectedly available')
records = []
for case in json.load(sys.stdin):
    goal = case['signature_goal']
    before = json.dumps(goal, sort_keys=True)
    first = synthesize_signature_operator_graph(goal)
    second = synthesize_signature_operator_graph(goal)
    assert first['supported'], first.get('diagnostics')
    assert first['composition_sha256'] == second['composition_sha256']
    assert json.dumps(goal, sort_keys=True) == before
    projection = compile_semantic_action_plan(first['semantic_action_plan'], first['augmented_requirement_environment'])
    assert projection['compiled_protocol']['local_derivability']['passed']
    transcript = first['augmented_requirement_environment']['semantic_relations']['transcripts']['HostSignatureTranscript']
    assert set(goal['agreement_fields']) <= set(transcript)
    records.append({'case_id': case['case_id'], 'messages': len(first['augmented_requirement_environment']['messages'])})
root = Path(sys.argv[1]).resolve()
for name, module in list(sys.modules.items()):
    if name == 'sylph_tr' or name.startswith('sylph_tr.'):
        assert Path(module.__file__).resolve().is_relative_to(root), name
print(json.dumps(records))
'''
    result = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(source)],
                            cwd=tmp_path, input=json.dumps(cases), text=True,
                            capture_output=True, timeout=90)
    assert result.returncode == 0, result.stdout + result.stderr
    records = json.loads(result.stdout)
    assert [row["messages"] for row in records] == [2, 3, 2, 4, 3, 2, 3, 2, 4, 3, 1, 4]


def test_legacy_package_export_still_composes_when_compatibility_code_is_present():
    from sylph_tr.generation import compose_signed_challenge_vertical_slice
    from sylph_tr.generation.signature_fixed_goal_baseline import compose_signature_goal_fixed_baseline

    cases = json.loads((ROOT / "configs/signature-goal-v3-positive-20260904.json").read_text(encoding="utf-8"))["cases"]
    for case in cases:
        case["signature_goal"]["key_initialization"] = "repeatable"
    baseline = compose_signature_goal_fixed_baseline(cases[0]["signature_goal"])
    result = compose_signed_challenge_vertical_slice(baseline["baseline_requirement_environment"])
    assert result["supported"] is True
