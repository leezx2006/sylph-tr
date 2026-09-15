"""AST-lite semantic contract evaluation for Tamarin candidates.

The parser handles the benchmark's stable Tamarin surface instead of pretending
to be a complete Tamarin grammar. It works on balanced terms, facts and rule
sections, so checks are independent of whitespace, comments and rule names.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Iterable

from sylph_tr.evaluation.pipeline import StageContext
from sylph_tr.evaluation.pipeline import StageOutcome
from sylph_tr.evaluation.pipeline import StageResult
from sylph_tr.evaluation.preparation import CandidatePreparationError
from sylph_tr.evaluation.preparation import PreparedCandidate
from sylph_tr.evaluation.preparation import prepare_candidate
from sylph_tr.evaluation.schema import SemanticConstraint


RULE_RE = re.compile(
    r"(?ims)^\s*rule\s+(?P<name>[A-Za-z][A-Za-z0-9_]*)\s*:\s*"
    r"(?P<body>.*?)(?=^\s*(?:rule|lemma|restriction|equations|end)\b|\Z)"
)
BUILTINS_RE = re.compile(r"(?im)^\s*builtins\s*:\s*([^\r\n]+)")
IDENTIFIER_CALL_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*)\s*\(")
ATOM_RE = re.compile(r"(?<![A-Za-z0-9_])[~$]?[A-Za-z][A-Za-z0-9_]*")


@dataclass(frozen=True)
class Fact:
    name: str
    arguments: tuple[str, ...]
    persistent: bool


@dataclass(frozen=True)
class Rule:
    name: str
    premises: tuple[Fact, ...]
    actions: tuple[Fact, ...]
    conclusions: tuple[Fact, ...]


@dataclass(frozen=True)
class SemanticModel:
    builtins: frozenset[str]
    rules: tuple[Rule, ...]


def _strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", "", source)


def _canonical(term: str) -> str:
    return re.sub(r"\s+", "", term)


def _matching(text: str, opening: int, left: str, right: str) -> int | None:
    depth = 0
    quote: str | None = None
    for index in range(opening, len(text)):
        char = text[index]
        if quote:
            if char == quote and (index == 0 or text[index - 1] != "\\"):
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == left:
            depth += 1
        elif char == right:
            depth -= 1
            if depth == 0:
                return index
    return None


def _split_top_level(text: str) -> tuple[str, ...]:
    parts: list[str] = []
    start = 0
    stack: list[str] = []
    pairs = {")": "(", "]": "[", ">": "<", "}": "{"}
    quote: str | None = None
    for index, char in enumerate(text):
        if quote:
            if char == quote and (index == 0 or text[index - 1] != "\\"):
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char in "([<{":
            stack.append(char)
        elif char in ")]>}":
            if stack and stack[-1] == pairs[char]:
                stack.pop()
        elif char == "," and not stack:
            parts.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return tuple(parts)


def _facts(section: str) -> tuple[Fact, ...]:
    facts: list[Fact] = []
    position = 0
    while match := IDENTIFIER_CALL_RE.search(section, position):
        opening = match.end() - 1
        closing = _matching(section, opening, "(", ")")
        if closing is None:
            break
        before = section[: match.start()].rstrip()
        facts.append(
            Fact(
                name=match.group(1),
                arguments=_split_top_level(section[opening + 1 : closing]),
                persistent=bool(before and before[-1] == "!"),
            )
        )
        position = closing + 1
    return tuple(facts)


def _parse_rule(name: str, body: str) -> Rule | None:
    action_start = body.find("--[")
    if action_start >= 0:
        action_end = body.find("]->", action_start)
        if action_end < 0:
            return None
        premises = body[:action_start]
        actions = body[action_start + 3 : action_end]
        conclusions = body[action_end + 3 :]
    else:
        arrow = body.find("-->")
        if arrow < 0:
            return None
        premises = body[:arrow]
        actions = ""
        conclusions = body[arrow + 3 :]
    return Rule(
        name=name,
        premises=_facts(premises),
        actions=_facts(actions),
        conclusions=_facts(conclusions),
    )


def parse_semantic_model(texts: Iterable[str]) -> SemanticModel:
    builtins: set[str] = set()
    rules: list[Rule] = []
    for raw in texts:
        text = _strip_comments(raw)
        for declaration in BUILTINS_RE.findall(text):
            builtins.update(
                item.strip().lower()
                for item in declaration.split(",")
                if item.strip()
            )
        for match in RULE_RE.finditer(text):
            rule = _parse_rule(match.group("name"), match.group("body"))
            if rule is not None:
                rules.append(rule)
    return SemanticModel(frozenset(builtins), tuple(rules))


def _all_facts(rule: Rule) -> tuple[Fact, ...]:
    return rule.premises + rule.actions + rule.conclusions


def _action_matches(model: SemanticModel, name: str) -> Iterable[tuple[Rule, Fact]]:
    for rule in model.rules:
        for fact in rule.actions:
            if fact.name == name:
                yield rule, fact


def _function_calls(term: str, name: str) -> list[tuple[str, ...]]:
    calls: list[tuple[str, ...]] = []
    position = 0
    pattern = re.compile(rf"\b{re.escape(name)}\s*\(")
    while match := pattern.search(term, position):
        opening = match.end() - 1
        closing = _matching(term, opening, "(", ")")
        if closing is None:
            break
        calls.append(_split_top_level(term[opening + 1 : closing]))
        position = closing + 1
    return calls


def _term_atoms(term: str) -> set[str]:
    return {_canonical(atom) for atom in ATOM_RE.findall(term)}


def _fact_terms(rule: Rule) -> Iterable[str]:
    for fact in _all_facts(rule):
        yield from fact.arguments


def _selected_argument(fact: Fact, index: Any) -> tuple[str | None, str | None]:
    if not isinstance(index, int) or isinstance(index, bool):
        return None, "arg 必须是从 0 开始的整数"
    if index < 0 or index >= len(fact.arguments):
        return None, f"{fact.name} 缺少参数位置 {index}"
    return fact.arguments[index], None


def _evaluate_constraint(
    model: SemanticModel,
    constraint: SemanticConstraint,
) -> tuple[bool, str, dict[str, Any]]:
    params = constraint.parameters
    check_type = constraint.check_type

    if check_type == "required_builtin":
        name = str(params.get("name", "")).lower()
        observed = name in model.builtins
        return observed, (
            f"声明了 builtin {name}" if observed else f"缺少 builtin {name}"
        ), {"builtin": name, "declared_builtins": sorted(model.builtins)}

    if check_type == "required_linear_fact":
        name = str(params.get("fact", ""))
        occurrences = [
            fact
            for rule in model.rules
            for fact in _all_facts(rule)
            if fact.name == name
        ]
        observed = bool(occurrences) and all(not fact.persistent for fact in occurrences)
        return observed, (
            f"{name} 仅以线性事实出现"
            if observed
            else f"{name} 缺失或被声明为持久事实"
        ), {
            "fact": name,
            "occurrences": len(occurrences),
            "persistent_occurrences": sum(fact.persistent for fact in occurrences),
        }

    if check_type == "function_payload_min_arity":
        function = str(params.get("function", ""))
        argument = int(params.get("argument", 0))
        minimum = int(params.get("min_arity", 1))
        arities: list[int] = []
        for rule in model.rules:
            for term in _fact_terms(rule):
                for call in _function_calls(term, function):
                    if argument >= len(call):
                        arities.append(0)
                        continue
                    payload = call[argument].strip()
                    if payload.startswith("<") and payload.endswith(">"):
                        arities.append(len(_split_top_level(payload[1:-1])))
                    else:
                        arities.append(1)
        observed = bool(arities) and min(arities) >= minimum
        return observed, (
            f"{function} 的载荷元数均不小于 {minimum}"
            if observed
            else f"{function} 载荷元数不足或函数缺失"
        ), {"function": function, "observed_arities": arities, "minimum": minimum}

    action = str(params.get("action", ""))
    matches = list(_action_matches(model, action))
    if check_type.startswith("action_") and not matches:
        return False, f"未找到 action fact {action}", {"action": action}

    if check_type in {
        "action_arg_fresh",
        "action_arg_derived_from_fresh",
        "action_arg_directly_output",
        "action_arg_not_directly_output",
    }:
        outcomes: list[bool] = []
        evidence: list[dict[str, Any]] = []
        for rule, fact in matches:
            selected, error = _selected_argument(fact, params.get("arg"))
            if error:
                return False, error, {"action": action}
            assert selected is not None
            fresh = [
                argument
                for premise in rule.premises
                if premise.name == "Fr"
                for argument in premise.arguments
            ]
            outputs = [
                argument
                for conclusion in rule.conclusions
                if conclusion.name == "Out"
                for argument in conclusion.arguments
            ]
            if check_type == "action_arg_fresh":
                ok = any(_canonical(selected) == _canonical(item) for item in fresh)
            elif check_type == "action_arg_derived_from_fresh":
                selected_atoms = _term_atoms(selected)
                ok = any(bool(_term_atoms(item) & selected_atoms) for item in fresh)
            elif check_type == "action_arg_directly_output":
                ok = any(_canonical(selected) == _canonical(item) for item in outputs)
            else:
                ok = all(_canonical(selected) != _canonical(item) for item in outputs)
            outcomes.append(ok)
            evidence.append(
                {
                    "rule": rule.name,
                    "selected": selected,
                    "fresh": fresh,
                    "outputs": outputs,
                    "matched": ok,
                }
            )
        observed = bool(outcomes) and all(outcomes)
        return observed, (
            f"{action} 的数据流满足 {check_type}"
            if observed
            else f"{action} 的数据流不满足 {check_type}"
        ), {"action": action, "evidence": evidence}

    if check_type == "action_args_in_function":
        function = str(params.get("function", ""))
        indices = params.get("args", [])
        if not isinstance(indices, list) or not all(
            isinstance(index, int) and not isinstance(index, bool)
            for index in indices
        ):
            return False, "args 必须是整数列表", {"action": action}
        evidence: list[dict[str, Any]] = []
        outcomes: list[bool] = []
        for rule, fact in matches:
            selected: list[str] = []
            for index in indices:
                argument, error = _selected_argument(fact, index)
                if error:
                    return False, error, {"action": action}
                assert argument is not None
                selected.append(argument)
            calls = [
                call
                for term in _fact_terms(rule)
                for call in _function_calls(term, function)
            ]
            ok = any(
                all(
                    _term_atoms(argument)
                    <= set().union(*(_term_atoms(part) for part in call))
                    for argument in selected
                )
                for call in calls
            )
            outcomes.append(ok)
            evidence.append(
                {
                    "rule": rule.name,
                    "selected": selected,
                    "function_calls": [list(call) for call in calls],
                    "matched": ok,
                }
            )
        observed = bool(outcomes) and all(outcomes)
        return observed, (
            f"{action} 的指定参数被 {function} 绑定"
            if observed
            else f"{action} 的指定参数未被 {function} 完整绑定"
        ), {"action": action, "function": function, "evidence": evidence}

    if check_type == "fact_arg_not_directly_output":
        name = str(params.get("fact", ""))
        index = params.get("arg")
        evidence: list[dict[str, Any]] = []
        observed_any = False
        safe = True
        for rule in model.rules:
            outputs = [
                argument
                for conclusion in rule.conclusions
                if conclusion.name == "Out"
                for argument in conclusion.arguments
            ]
            for fact in _all_facts(rule):
                if fact.name != name:
                    continue
                observed_any = True
                selected, error = _selected_argument(fact, index)
                if error:
                    return False, error, {"fact": name}
                assert selected is not None
                ok = all(_canonical(selected) != _canonical(item) for item in outputs)
                safe &= ok
                evidence.append(
                    {
                        "rule": rule.name,
                        "selected": selected,
                        "outputs": outputs,
                        "matched": ok,
                    }
                )
        observed = observed_any and safe
        return observed, (
            f"{name} 的指定参数未被直接公开"
            if observed
            else f"{name} 的指定参数被直接公开或事实缺失"
        ), {"fact": name, "evidence": evidence}

    return False, f"不支持的语义检查类型：{check_type}", {}


def evaluate_semantic_constraints(
    source: str,
    constraints: Iterable[SemanticConstraint],
) -> dict[str, Any]:
    """Evaluate a frozen semantic contract against one Tamarin theory.

    This is the source-level counterpart of :class:`SemanticFidelityStage`.
    It is intentionally bounded to the documented AST-lite fragment and is
    suitable for before/after repair certificates where candidate preparation
    and hidden-lemma injection are handled by a separate trusted evaluator.
    """

    model = parse_semantic_model([source])
    obligations: list[dict[str, Any]] = []
    for constraint in constraints:
        observed, diagnostic, evidence = _evaluate_constraint(model, constraint)
        obligations.append(
            {
                "id": constraint.constraint_id,
                "type": constraint.check_type,
                "mandatory": constraint.mandatory,
                "description": constraint.description,
                "expected": constraint.expected,
                "observed": observed,
                "matched": observed == constraint.expected,
                "diagnostic": diagnostic,
                "evidence": evidence,
            }
        )
    mandatory = [row for row in obligations if row["mandatory"]]
    return {
        "schema_version": "sylph-tr.semantic-contract-evaluation/1.0",
        "passed": bool(mandatory) and all(row["matched"] for row in mandatory),
        "declared_builtins": sorted(model.builtins),
        "parsed_rules": [rule.name for rule in model.rules],
        "obligations": obligations,
        "interpretation_boundary": (
            "Deterministic checks over the benchmark AST-lite Tamarin fragment; "
            "not a proof of unrestricted natural-language equivalence."
        ),
    }


def _preparation_details(prepared: PreparedCandidate) -> dict[str, object]:
    return {
        "source_sha256": prepared.source_sha256,
        "project_sha256": prepared.project_sha256,
        "prepared_sha256": prepared.prepared_sha256,
        "included_files": list(prepared.included_files),
        "hidden_fragment_sha256": prepared.hidden_fragment_sha256,
    }


class SemanticFidelityStage:
    """Fourth layer: compare behavior-shaping structure with the contract."""

    name = "semantic_fidelity"

    def run(self, context: StageContext) -> StageResult:
        started = time.monotonic()
        try:
            with prepare_candidate(
                context.candidate,
                reserved_prefix=context.case.reserved_prefix,
            ) as prepared:
                paths = [prepared.entry_path] + [
                    prepared.workdir / relative
                    for relative in prepared.included_files
                ]
                model = parse_semantic_model(
                    path.read_text(encoding="utf-8") for path in paths
                )
                obligations: list[dict[str, Any]] = []
                for constraint in context.case.semantic_constraints:
                    observed, diagnostic, evidence = _evaluate_constraint(
                        model,
                        constraint,
                    )
                    obligations.append(
                        {
                            "id": constraint.constraint_id,
                            "type": constraint.check_type,
                            "category": "semantic_contract",
                            "mandatory": constraint.mandatory,
                            "description": constraint.description,
                            "expected": constraint.expected,
                            "observed": observed,
                            "matched": observed == constraint.expected,
                            "diagnostic": diagnostic,
                            "evidence": evidence,
                        }
                    )
                mandatory = [item for item in obligations if item["mandatory"]]
                mismatches = [item for item in mandatory if not item["matched"]]
                outcome = (
                    StageOutcome.PASSED
                    if mandatory and not mismatches
                    else StageOutcome.FAILED
                )
                details = _preparation_details(prepared)
                details.update(
                    {
                        "semantic_contract_sha256": (
                            context.case.semantic_contract_sha256
                        ),
                        "declared_builtins": sorted(model.builtins),
                        "parsed_rules": [rule.name for rule in model.rules],
                        "obligations": obligations,
                    }
                )
                diagnostic = (
                    f"{len(mandatory)} 个 mandatory 语义约束全部符合契约。"
                    if not mismatches
                    else "；".join(
                        f"{item['id']}: expected={item['expected']}, "
                        f"observed={item['observed']}"
                        for item in mismatches
                    )
                )
                return StageResult(
                    name=self.name,
                    outcome=outcome.value,
                    observed_status=(
                        "matched" if outcome == StageOutcome.PASSED
                        else "contract_mismatch"
                    ),
                    expected_status="all_mandatory_match",
                    duration_seconds=round(time.monotonic() - started, 6),
                    diagnostic=diagnostic,
                    command=[],
                    return_code=0,
                    stdout="",
                    stderr="",
                    details=details,
                )
        except CandidatePreparationError as exc:
            return StageResult(
                name=self.name,
                outcome=StageOutcome.FAILED.value,
                observed_status=exc.code,
                expected_status="all_mandatory_match",
                duration_seconds=round(time.monotonic() - started, 6),
                diagnostic=str(exc),
                command=[],
                return_code=None,
                stdout="",
                stderr="",
                details={},
            )
