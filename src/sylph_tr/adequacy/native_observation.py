"""Fail-closed observations and development contracts for raw Tamarin sources.

This module is deliberately a *translation validator*, not a Tamarin parser.
It recognizes a small, declared surface used by the Paper-A native pilot and
returns ``UNKNOWN`` as soon as the source leaves that surface.  Every extracted
object retains an exact source span so a certificate can be audited against the
hash-bound ``.spthy`` bytes.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re
from typing import Any, Iterable, Mapping


NATIVE_OBSERVATION_SCHEMA_VERSION = "sylph-tr.native-observation/1.0"
NATIVE_CERTIFICATE_SCHEMA_VERSION = "sylph-tr.native-adequacy-certificate/1.0"
SUPPORTED_BUILTINS = frozenset(
    {"symmetric-encryption", "asymmetric-encryption", "signing", "diffie-hellman"}
)


def _hash(value: Any) -> str:
    if isinstance(value, str):
        payload = value.encode("utf-8")
    else:
        payload = json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _span(source: str, start: int, end: int) -> dict[str, int]:
    return {
        "start_offset": start,
        "end_offset": end,
        "start_line": source.count("\n", 0, start) + 1,
        "end_line": source.count("\n", 0, end) + 1,
    }


def _diagnostic(
    code: str,
    path: str,
    actual: Any,
    expected: Any,
    semantic_impact: str,
    *,
    category: str,
) -> dict[str, Any]:
    row = {
        "code": code,
        "path": path,
        "actual": deepcopy(actual),
        "expected": deepcopy(expected),
        "semantic_impact": semantic_impact,
        "category": category,
    }
    row["evidence_hash"] = _hash(row)
    return row


def _mask_comments(source: str) -> str:
    """Replace comments with spaces while retaining offsets and newlines."""

    pattern = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)

    def repl(match: re.Match[str]) -> str:
        return "".join("\n" if char == "\n" else " " for char in match.group(0))

    return pattern.sub(repl, source)


def _split_top_level(value: str, separator: str = ",") -> list[str]:
    parts: list[str] = []
    round_depth = square_depth = angle_depth = 0
    quote: str | None = None
    start = 0
    for index, char in enumerate(value):
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "(":
            round_depth += 1
        elif char == ")":
            round_depth -= 1
        elif char == "[":
            square_depth += 1
        elif char == "]":
            square_depth -= 1
        elif char == "<":
            angle_depth += 1
        elif char == ">":
            angle_depth -= 1
        elif (
            char == separator
            and round_depth == 0
            and square_depth == 0
            and angle_depth == 0
        ):
            parts.append(value[start:index].strip())
            start = index + 1
    tail = value[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _matching(value: str, start: int, opener: str, closer: str) -> int | None:
    depth = 0
    quote: str | None = None
    for index in range(start, len(value)):
        char = value[index]
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return index
    return None


def _normalize_term(value: str) -> str:
    return re.sub(r"\s+", "", value)


def _same_symbol(left: Any, right: Any) -> bool:
    return isinstance(left, str) and isinstance(right, str) and left.lstrip("~$") == right.lstrip("~$")


def _parse_fact(value: str) -> dict[str, Any] | None:
    text = value.strip()
    persistent = text.startswith("!")
    if persistent:
        text = text[1:].lstrip()
    match = re.fullmatch(r"([A-Za-z][A-Za-z0-9_]*)\s*\((.*)\)", text, re.DOTALL)
    if not match:
        return None
    return {
        "name": match.group(1),
        "persistent": persistent,
        "arguments": [_normalize_term(item) for item in _split_top_level(match.group(2))],
        "raw": value.strip(),
    }


def _parse_fact_list(value: str) -> list[dict[str, Any]] | None:
    if not value.strip():
        return []
    rows = [_parse_fact(item) for item in _split_top_level(value)]
    return None if any(row is None for row in rows) else [row for row in rows if row]


def _parse_rule_body(body: str) -> dict[str, Any] | None:
    # Let bindings are kept as normalized textual aliases.  The observer never
    # treats them as proof; evaluators must explicitly resolve the aliases used.
    lets: dict[str, str] = {}
    let_match = re.match(r"\s*let\s+(.*?)\s+in\s+", body, re.DOTALL)
    if let_match:
        let_text = let_match.group(1)
        for line in let_text.splitlines():
            match = re.match(r"\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
            if match:
                lets[match.group(1)] = _normalize_term(match.group(2))
        body = body[let_match.end() :]
    first = body.find("[")
    if first < 0:
        return None
    p_end = _matching(body, first, "[", "]")
    if p_end is None:
        return None
    action_open = body.find("--[", p_end)
    plain_arrow = body.find("-->", p_end)
    if action_open < 0 or (plain_arrow >= 0 and plain_arrow < action_open):
        if plain_arrow < 0:
            return None
        action_text = ""
        arrow_end = plain_arrow + 3
    else:
        a_end = _matching(body, action_open + 2, "[", "]")
        if a_end is None or not re.match(r"\s*->", body[a_end + 1 :]):
            return None
        action_text = body[action_open + 3 : a_end]
        arrow_end = a_end + 1 + re.match(r"\s*->", body[a_end + 1 :]).end()  # type: ignore[union-attr]
    c_open = body.find("[", arrow_end)
    if c_open < 0:
        return None
    c_end = _matching(body, c_open, "[", "]")
    if c_end is None:
        return None
    premises = _parse_fact_list(body[first + 1 : p_end])
    actions = _parse_fact_list(action_text)
    conclusions = _parse_fact_list(body[c_open + 1 : c_end])
    if premises is None or actions is None or conclusions is None:
        return None
    return {
        "lets": lets,
        "premises": premises,
        "actions": actions,
        "conclusions": conclusions,
    }


def _fact_terms(facts: Iterable[Mapping[str, Any]], name: str) -> list[str]:
    return [
        str(argument)
        for fact in facts
        if fact.get("name") == name
        for argument in fact.get("arguments", [])
    ]


def observe_native_tamarin(source: str) -> dict[str, Any]:
    """Extract an auditable observation from the declared native pilot fragment."""

    masked = _mask_comments(source)
    diagnostics: list[dict[str, Any]] = []
    source_hash = _hash(source)
    unsupported: list[str] = []
    for token, pattern in {
        "include": r"(?m)^\s*include\b",
        "process": r"(?m)^\s*process\b",
        "custom_equations": r"(?m)^\s*equations\s*:",
        "custom_functions": r"(?m)^\s*functions\s*:",
    }.items():
        if re.search(pattern, masked):
            unsupported.append(token)
    builtin_match = re.search(r"(?m)^\s*builtins\s*:\s*([^\n]+)", masked)
    builtins = (
        [item.strip() for item in builtin_match.group(1).split(",") if item.strip()]
        if builtin_match
        else []
    )
    unsupported.extend(f"builtin:{item}" for item in builtins if item not in SUPPORTED_BUILTINS)

    marker = re.compile(r"(?m)^\s*(rule|lemma)\s+([A-Za-z][A-Za-z0-9_]*)\s*:")
    matches = list(marker.finditer(masked))
    rules: list[dict[str, Any]] = []
    lemmas: list[dict[str, Any]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else masked.rfind("end")
        end = len(masked) if end < match.end() else end
        body = masked[match.end() : end]
        witness = {
            "source_sha256": source_hash,
            "span": _span(source, match.start(), end),
            "source_text": source[match.start() : end].strip(),
        }
        if match.group(1) == "rule":
            parsed = _parse_rule_body(body)
            if parsed is None:
                diagnostics.append(
                    _diagnostic(
                        "native.rule_parse_unknown",
                        f"rules.{match.group(2)}",
                        witness["span"],
                        "rule in the declared bracketed multiset-rewrite fragment",
                        "No semantic observation is guessed for a rule that cannot be translated reliably.",
                        category="unknown",
                    )
                )
                continue
            row = {"name": match.group(2), **parsed, "witness": witness}
            row["receive_terms"] = _fact_terms(row["premises"], "In")
            row["send_terms"] = _fact_terms(row["conclusions"], "Out")
            row["fresh_origins"] = _fact_terms(row["premises"], "Fr")
            row["linear_state_premises"] = [
                fact for fact in row["premises"]
                if fact["name"] not in {"In", "Fr"} and not fact["persistent"]
            ]
            row["linear_state_conclusions"] = [
                fact for fact in row["conclusions"]
                if fact["name"] != "Out" and not fact["persistent"]
            ]
            rules.append(row)
        else:
            quantifier_match = re.search(r"\b(exists-trace|all-traces)\b", body)
            formula_match = re.search(r'"(.*?)"', body, re.DOTALL)
            if not formula_match:
                diagnostics.append(
                    _diagnostic(
                        "native.lemma_parse_unknown",
                        f"lemmas.{match.group(2)}",
                        witness["span"],
                        "quoted trace formula in the declared fragment",
                        "The property formula cannot be compared to the independent contract.",
                        category="unknown",
                    )
                )
                continue
            formula = re.sub(r"\s+", " ", formula_match.group(1)).strip()
            lemmas.append(
                {
                    "name": match.group(2),
                    "trace_quantifier": quantifier_match.group(1) if quantifier_match else "all-traces",
                    "formula": formula,
                    "formula_normalized": _normalize_term(formula),
                    "time_orderings": re.findall(r"(#?[A-Za-z0-9_]+)\s*<\s*(#?[A-Za-z0-9_]+)", formula),
                    "action_references": sorted(
                        set(re.findall(r"\b([A-Z][A-Za-z0-9_]*)\s*\(", formula))
                    ),
                    "witness": witness,
                }
            )
    if unsupported:
        diagnostics.append(
            _diagnostic(
                "native.unsupported_surface",
                "candidate",
                sorted(set(unsupported)),
                "only declared builtins and no include/process/custom equation surface",
                "The conditional observer theorem does not cover this Tamarin surface.",
                category="unknown",
            )
        )
    # The typed fragment observation is attached for migration and coverage
    # experiments.  Legacy six-case fields above remain byte-for-byte stable.
    from .native_frontend import observe_native_fragment

    fragment = observe_native_fragment(source)
    observation = {
        "schema_version": NATIVE_OBSERVATION_SCHEMA_VERSION,
        "source_sha256": source_hash,
        "supported": not diagnostics,
        "builtins": builtins,
        "rules": rules,
        "lemmas": lemmas,
        "linear_state": [
            {"rule": rule["name"], "produced": rule["linear_state_conclusions"], "consumed": rule["linear_state_premises"]}
            for rule in rules
            if rule["linear_state_conclusions"] or rule["linear_state_premises"]
        ],
        "compromise_actions": [
            {"rule": rule["name"], "action": action, "witness": rule["witness"]}
            for rule in rules
            for action in rule["actions"]
            if re.search(r"Reveal|Compromise|Corrupt", action["name"], re.IGNORECASE)
        ],
        "diagnostics": diagnostics,
        "native_fragment_v1": fragment,
        "fragment_supported": fragment["supported"],
        "component_status": fragment["component_status"],
        "state_graph": fragment["state_graph"],
        "binding_graph": fragment["binding_graph"],
        "source_closure": fragment["source_closure"],
    }
    observation["observation_sha256"] = _hash(observation)
    return observation


def _verified_lemmas(job: Mapping[str, Any], source_sha256: str) -> tuple[set[str], list[dict[str, Any]]]:
    diagnostics: list[dict[str, Any]] = []
    results = job.get("results")
    result = results[0] if isinstance(results, list) and len(results) == 1 else None
    if not isinstance(result, Mapping) or result.get("source_sha256") != source_sha256:
        diagnostics.append(
            _diagnostic(
                "native.proof_source_hash_mismatch",
                "proof_job.results.0.source_sha256",
                None if not isinstance(result, Mapping) else result.get("source_sha256"),
                source_sha256,
                "The proof transcript may belong to a different candidate.",
                category="provenance_error",
            )
        )
        return set(), diagnostics
    verified: set[str] = set()
    for stage in result.get("stages", []):
        if not isinstance(stage, Mapping):
            continue
        details = stage.get("details", {})
        if details.get("output_truncated") is True:
            diagnostics.append(
                _diagnostic(
                    "native.proof_output_truncated",
                    f"proof_job.stages.{stage.get('name')}",
                    True,
                    False,
                    "A truncated transcript cannot be audited as exact lemma evidence.",
                    category="unknown",
                )
            )
        for obligation in details.get("obligations", []):
            if (
                isinstance(obligation, Mapping)
                and obligation.get("observed") == "verified"
                and obligation.get("matched") is True
                and obligation.get("return_code") == 0
                and obligation.get("output_truncated") is False
            ):
                verified.add(str(obligation.get("lemma")))
    return verified, diagnostics


def _rule_with(rule_rows: Iterable[Mapping[str, Any]], *, receive: str | None = None, send: str | None = None, fresh: bool = False) -> Mapping[str, Any] | None:
    for rule in rule_rows:
        receives = [str(item) for item in rule.get("receive_terms", [])]
        sends = [str(item) for item in rule.get("send_terms", [])]
        if receive is not None and not any(receive in item for item in receives):
            continue
        if send is not None and not any(send in item for item in sends):
            continue
        if fresh and not rule.get("fresh_origins"):
            continue
        return rule
    return None


def _action(rule: Mapping[str, Any] | None, *, excluding: set[str] | None = None) -> Mapping[str, Any] | None:
    if not isinstance(rule, Mapping):
        return None
    excluded = excluding or {"Eq"}
    return next((row for row in rule.get("actions", []) if row.get("name") not in excluded), None)


def _lemma(observation: Mapping[str, Any], quantifier: str) -> Mapping[str, Any] | None:
    return next(
        (row for row in observation.get("lemmas", []) if row.get("trace_quantifier") == quantifier),
        None,
    )


def _obligation(
    obligation_id: str,
    passed: bool,
    *,
    actual: Any,
    expected: Any,
    path: str,
    semantic_impact: str,
    witness: Any = None,
    unknown: bool = False,
) -> dict[str, Any]:
    verdict = "pass" if passed else ("unknown" if unknown else "fail")
    diagnostics = [] if passed else [
        _diagnostic(
            f"native.{obligation_id}", path, actual, expected, semantic_impact, category=verdict
        )
    ]
    return {
        "id": obligation_id,
        "passed": passed,
        "verdict": verdict,
        "actual": deepcopy(actual),
        "expected": deepcopy(expected),
        "witness": deepcopy(witness),
        "diagnostics": diagnostics,
    }


def _common_obligations(observation: Mapping[str, Any], verified: set[str]) -> list[dict[str, Any]]:
    positive = _lemma(observation, "exists-trace")
    universal = _lemma(observation, "all-traces")
    return [
        _obligation(
            "positive_trace_verified",
            isinstance(positive, Mapping) and positive.get("name") in verified,
            actual=None if not isinstance(positive, Mapping) else positive.get("name"),
            expected="one source-bound verified exists-trace lemma",
            path="lemmas.exists-trace",
            semantic_impact="Universal properties may otherwise pass vacuously.",
            witness=None if not isinstance(positive, Mapping) else positive.get("witness"),
            unknown=not verified,
        ),
        _obligation(
            "required_property_verified",
            isinstance(universal, Mapping) and universal.get("name") in verified,
            actual=None if not isinstance(universal, Mapping) else universal.get("name"),
            expected="one source-bound verified all-traces lemma",
            path="lemmas.all-traces",
            semantic_impact="No unverified formula can discharge the external requirement.",
            witness=None if not isinstance(universal, Mapping) else universal.get("witness"),
            unknown=not verified,
        ),
    ]


def _transport_obligations(observation: Mapping[str, Any], mode: str) -> list[dict[str, Any]]:
    rules = observation.get("rules", [])
    operator = {"symmetric": "senc(", "signature": "sign(", "public_key": "aenc("}[mode]
    send = _rule_with(rules, send=operator, fresh=True)
    receive = _rule_with(rules, receive=("<" if mode == "signature" else operator))
    send_action = _action(send)
    receive_action = _action(receive)
    send_term = None if send is None else next((x for x in send.get("send_terms", []) if operator in x), None)
    recv_term = None if receive is None else next(iter(receive.get("receive_terms", [])), None)
    if mode == "signature":
        payload_ok = bool(
            send_term and re.fullmatch(r"<([^,<>]+),sign\(\1,[^)]+\)>", send_term)
            and recv_term and re.fullmatch(r"<([^,<>]+),([^<>]+)>", recv_term)
            and any("verify(" in arg and ",m," in arg for fact in receive.get("actions", []) for arg in fact.get("arguments", []))
            and send_action and send_action.get("arguments") == ["~m"]
            and receive_action and receive_action.get("arguments") == ["m"]
        )
    else:
        payload_ok = bool(
            send_term and "~m" in send_term and recv_term and "m" in recv_term
            and send_action and "~m" in send_action.get("arguments", [])
            and receive_action and "m" in receive_action.get("arguments", [])
        )
    universal = _lemma(observation, "all-traces")
    formula = "" if universal is None else str(universal.get("formula_normalized", ""))
    exact_relation = bool(
        send_action and receive_action
        and f"{receive_action['name']}(m)@i" in formula
        and f"{send_action['name']}(m)@j" in formula
        and "j<i" in formula
    ) if mode != "public_key" else bool("Secret(m)" in formula and "K(m)" in formula)
    return [
        _obligation(
            "payload_binding",
            payload_ok,
            actual={"send_term": send_term, "receive_term": recv_term, "send_action": send_action, "receive_action": receive_action},
            expected="the same fresh payload is protected, received, and emitted at the acceptance observation",
            path="bindings.payload",
            semantic_impact="A verifier-successful model/property pair may agree on the wrong field.",
            witness={"send": None if send is None else send.get("witness"), "receive": None if receive is None else receive.get("witness")},
        ),
        _obligation(
            "property_payload_relation",
            exact_relation,
            actual=formula,
            expected="the all-traces property relates the same protected payload with the required time order",
            path="lemmas.all-traces.formula",
            semantic_impact="The property may drift in lockstep with the model and verify the wrong relation.",
            witness=None if universal is None else universal.get("witness"),
        ),
    ]


def _challenge_obligations(observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    rules = observation.get("rules", [])
    producer = next((r for r in rules if r.get("fresh_origins") and r.get("linear_state_conclusions")), None)
    state = None if producer is None else producer.get("linear_state_conclusions", [None])[0]
    consumer = next(
        (
            r for r in rules
            if state and any(
                f.get("name") == state.get("name")
                and len(f.get("arguments", [])) == len(state.get("arguments", []))
                and all(_same_symbol(a, b) for a, b in zip(f.get("arguments", []), state.get("arguments", [])))
                for f in r.get("linear_state_premises", [])
            )
        ),
        None,
    )
    accept = _action(consumer)
    universal = _lemma(observation, "all-traces")
    formula = "" if universal is None else str(universal.get("formula_normalized", ""))
    state_ok = bool(state and consumer and not state.get("persistent") and state.get("arguments") == ["~challenge"] and accept and accept.get("arguments") == ["challenge"])
    uniqueness_ok = bool(
        accept
        and f"{accept['name']}(challenge)@i" in formula
        and f"{accept['name']}(challenge)@j" in formula
        and ("#i=#j" in formula or "i=j" in formula)
    )
    return [
        _obligation("fresh_linear_state_binding", state_ok, actual={"producer": producer, "consumer": consumer, "accept": accept}, expected="fresh challenge stored once in linear state and the same challenge accepted on consumption", path="bindings.freshness", semantic_impact="A replay guard that is persistent or bound to another value does not enforce one-use acceptance.", witness={"producer": None if producer is None else producer.get("witness"), "consumer": None if consumer is None else consumer.get("witness")}),
        _obligation("at_most_once_formula", uniqueness_ok, actual=formula, expected="two accepts of the same challenge imply equal timepoints", path="lemmas.all-traces.formula", semantic_impact="A weakened or redirected uniqueness formula can verify without enforcing the requested one-use property.", witness=None if universal is None else universal.get("witness")),
    ]


def _compromise_obligations(observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    universal = _lemma(observation, "all-traces")
    formula = "" if universal is None else str(universal.get("formula_normalized", ""))
    rules = observation.get("rules", [])
    secret_rule = next((r for r in rules if any(a.get("name") == "Secret" for a in r.get("actions", []))), None)
    secret = next((a for a in (secret_rule or {}).get("actions", []) if a.get("name") == "Secret"), None)
    payload_ok = bool(secret and secret.get("arguments") == ["~m"] and "Secret(m)" in formula and "K(m)" in formula)
    boundary_ok = bool("BobKeyReveal(skB)@r" in formula and "r<j" in formula and "AliceKeyReveal" not in formula)
    return [
        _obligation("secret_payload_binding", payload_ok, actual={"secret_action": secret, "formula": formula}, expected="the fresh encrypted payload is the value protected by the secrecy formula", path="bindings.payload", semantic_impact="Secrecy may be proved for a credential or tag instead of the required payload.", witness=None if secret_rule is None else secret_rule.get("witness")),
        _obligation("exact_compromise_boundary", boundary_ok, actual=formula, expected="only BobKeyReveal before attacker knowledge is an exception; AliceKeyReveal is excluded", path="exceptions", semantic_impact="A widened subject or missing time boundary weakens the external secrecy requirement.", witness=None if universal is None else universal.get("witness")),
    ]


def _signed_dh_obligations(observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    rules = observation.get("rules", [])
    signer = _rule_with(rules, send="sign(")
    verifier = next((r for r in rules if any(a.get("name") == "Eq" and any("verify(" in arg for arg in a.get("arguments", [])) for a in r.get("actions", []))), None)
    signed_data = None if signer is None else signer.get("lets", {}).get("signed_data")
    verified_data = None if verifier is None else verifier.get("lets", {}).get("signed_data")
    transcript_ok = signed_data == "<'Alice','Bob',gx,gy>" and verified_data == signed_data
    committed = None if signer is None else next((a for a in signer.get("actions", []) if a.get("name") != "Eq"), None)
    accepted = None if verifier is None else next((a for a in verifier.get("actions", []) if a.get("name") != "Eq"), None)
    keys_ok = bool(committed and accepted and committed.get("arguments", [])[:4] == accepted.get("arguments", [])[:4] and committed.get("arguments", [])[-1:] == ["key"] and accepted.get("arguments", [])[-1:] == ["key"] and signer.get("lets", {}).get("key") == "gx^~y" and verifier.get("lets", {}).get("key") == "gy^x")
    universal = _lemma(observation, "all-traces")
    formula = "" if universal is None else str(universal.get("formula_normalized", ""))
    agreement_ok = bool(committed and accepted and f"{accepted['name']}('Alice','Bob',gx,gy,key)@i" in formula and f"{committed['name']}('Alice','Bob',gx,gy,key)@j" in formula and "j<i" in formula)
    return [
        _obligation("signed_transcript_binding", transcript_ok, actual={"signed": signed_data, "verified": verified_data}, expected="both identities and both ordered DH shares are signed and verified", path="bindings.identity_session", semantic_impact="Omitting either identity or share admits unknown-key-share or session-misbinding drift.", witness={"signer": None if signer is None else signer.get("witness"), "verifier": None if verifier is None else verifier.get("witness")}),
        _obligation("dh_key_binding", keys_ok, actual={"committed": committed, "accepted": accepted, "bob_key": None if signer is None else signer.get("lets", {}).get("key"), "alice_key": None if verifier is None else verifier.get("lets", {}).get("key")}, expected="both events bind the same DH key modulo the declared DH equation", path="bindings.session", semantic_impact="Agreement actions can retain arity while pointing to a non-derived or different session value.", witness={"signer": None if signer is None else signer.get("witness"), "verifier": None if verifier is None else verifier.get("witness")}),
        _obligation("session_agreement_formula", agreement_ok, actual=formula, expected="Alice acceptance implies an earlier Bob commitment on both identities, both shares, and the same key", path="lemmas.all-traces.formula", semantic_impact="A verified property may omit exactly the transcript field removed from the model.", witness=None if universal is None else universal.get("witness")),
    ]


def assess_native_tamarin_adequacy(
    *,
    case_id: str,
    source: str,
    requirement_contract: Mapping[str, Any],
    proof_job: Mapping[str, Any],
    expected_source_sha256: str,
) -> dict[str, Any]:
    """Assess one of the six frozen development requirements, fail closed."""

    observation = observe_native_tamarin(source)
    source_hash = _hash(source)
    diagnostics = list(observation["diagnostics"])
    if source_hash != expected_source_sha256:
        diagnostics.append(_diagnostic("native.frozen_source_hash_mismatch", "candidate_source_sha256", source_hash, expected_source_sha256, "The candidate is not the frozen baseline named by the certificate.", category="provenance_error"))
    verified, proof_diagnostics = _verified_lemmas(proof_job, source_hash)
    diagnostics.extend(proof_diagnostics)
    obligations = _common_obligations(observation, verified)
    if case_id == "pilot-symmetric":
        obligations += _transport_obligations(observation, "symmetric")
    elif case_id == "pilot-signature":
        obligations += _transport_obligations(observation, "signature")
    elif case_id == "pilot-public_key":
        obligations += _transport_obligations(observation, "public_key")
    elif case_id == "extended-one-time-challenge":
        obligations += _challenge_obligations(observation)
    elif case_id == "extended-compromise-boundary":
        obligations += _compromise_obligations(observation)
    elif case_id == "extended-signed-dh":
        obligations += _signed_dh_obligations(observation)
    else:
        diagnostics.append(_diagnostic("native.unsupported_contract", "case_id", case_id, "one of the frozen six development contracts", "No adequacy claim is made outside the declared contract compiler.", category="unknown"))

    # The old contract remains the independent semantic source.  These exact
    # compromise checks expose rather than conceal an underspecified boundary.
    universal = _lemma(observation, "all-traces")
    formula = "" if universal is None else str(universal.get("formula_normalized", ""))
    allowed = []
    for item in requirement_contract.get("obligations", []):
        if item.get("kind") == "compromise_scope":
            allowed = list(item.get("allowed_exceptions", []))
    if case_id in {"pilot-symmetric", "pilot-signature", "pilot-public_key", "extended-signed-dh"} and not allowed:
        reveal_refs = sorted(set(re.findall(r"([A-Za-z][A-Za-z0-9_]*Reveal[A-Za-z0-9_]*)\(", formula)))
        obligations.append(_obligation("no_unstated_compromise", not reveal_refs, actual=reveal_refs, expected=[], path="exceptions", semantic_impact="The generated property adds a compromise exception absent from the candidate-blind requirement contract.", witness=None if universal is None else universal.get("witness")))

    diagnostics.extend(d for row in obligations for d in row["diagnostics"])
    categories = {row["category"] for row in diagnostics}
    if "provenance_error" in categories:
        verdict = "provenance_error"
    elif categories & {"unknown", "missing"}:
        verdict = "unknown"
    elif any(not row["passed"] for row in obligations) or diagnostics:
        verdict = "fail"
    else:
        verdict = "pass"
    result = {
        "schema_version": NATIVE_CERTIFICATE_SCHEMA_VERSION,
        "case_id": case_id,
        "verdict": verdict,
        "accepted": verdict == "pass",
        "candidate_source_sha256": source_hash,
        "expected_source_sha256": expected_source_sha256,
        "requirement_contract_sha256": _hash(requirement_contract),
        "proof_job_sha256": _hash(proof_job),
        "observation_sha256": observation["observation_sha256"],
        "verified_lemmas": sorted(verified),
        "obligations": obligations,
        "diagnostics": diagnostics,
        "formal_boundary": {
            "claim": "contract-relative acceptance over the declared native pilot observation fragment",
            "not_claimed": [
                "natural-language to contract fidelity",
                "full Tamarin parsing or semantics",
                "unrestricted custom equations, includes, processes, or destructors",
                "symbolic-model to implementation security",
            ],
        },
    }
    result["certificate_sha256"] = _hash(result)
    return result


__all__ = [
    "NATIVE_CERTIFICATE_SCHEMA_VERSION",
    "NATIVE_OBSERVATION_SCHEMA_VERSION",
    "assess_native_tamarin_adequacy",
    "observe_native_tamarin",
]
