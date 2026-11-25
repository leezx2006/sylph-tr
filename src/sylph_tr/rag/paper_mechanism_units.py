"""Bounded source observations for SPTHY references, not a semantic verifier.

Declaration boundaries and rule interfaces reuse the existing source contract.
Edges describe possible symbolic producers; variable spelling never establishes
role, session, trust, temporal or cryptographic parameter correspondence.
"""
from collections import defaultdict, deque
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from .model_catalog import _decl_name, _fact_calls, _rule_segments, _split_top_level
from .source_units import structural_units, surface_check

VERSION = "sylph-tr.paper-mechanism-extraction/1"
MAX_CLOSURE_UNITS = 64


def _comments(text):
    """Mask only comments; retain quoted terms/formulas and exact offsets."""
    masked, spans, i, quote = list(text), [], 0, None
    while i < len(text):
        char, pair = text[i], text[i:i + 2]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif pair in {"//", "/*"}:
            end = text.find("\n", i + 2) if pair == "//" else text.find("*/", i + 2)
            end = len(text) if end < 0 else end + (2 if pair == "/*" else 0)
            spans.append((i, end))
            masked[i:end] = [c if c in "\r\n" else " " for c in text[i:end]]
            i = end
            continue
        i += 1
    return "".join(masked), spans


def _facts(segment):
    result = []
    for term in _split_top_level(segment):
        match = re.fullmatch(r"\s*(!?)([A-Z][A-Za-z0-9_]*)\s*\((.*)\)\s*", term, re.S)
        if match:
            args = _split_top_level(match[3])
            result.append({"name": match[2], "arity": len(args), "persistent": bool(match[1]),
                "arguments": args, "source_term": term.strip()})
        elif term.strip():
            result.append({"unparsed": term.strip()})
    return result


def extract_mechanisms(document):
    """One rule anchor and its bounded, same-parent symbolic dependency set.

    All declarations/restrictions are conservative mandatory context. Relevant
    lemma interfaces pull in their event producers. Includes/macros requiring
    preprocessing remain blocked; no alternate source is substituted.
    """
    text, parent = document["text"], document["document_id"]
    clean, comment_spans = _comments(text)
    source = document["sha256"]
    units = {}

    def unit(kind, begin, end):
        raw = text[begin:end]
        identifier = "paper-unit:" + canonical_sha256({"parent": source, "kind": kind,
            "start": begin, "end": end, "text_sha256": text_sha256(raw)})
        check = (surface_check(raw, kind=kind, single_declaration=True) if kind != "annotation" else
            {"status": "source_annotation", "issues": [], "proof_authority": "none"})
        row = {"unit_id": identifier, "parent_id": parent, "source_sha256": source,
            "kind": kind, "start_char": begin, "end_char": end,
            "start_line": text.count("\n", 0, begin) + 1,
            "end_line": text.count("\n", 0, end) + 1, "text_sha256": text_sha256(raw),
            "position_base": "unchanged_unicode_parent_source", "text": raw, "surface_check": check}
        units[identifier] = row
        return row

    declarations, rules, lemmas, restrictions = [], {}, [], []
    unsupported = []
    # surface_units is intentionally conservative; its failures remain visible.
    for part in structural_units(text):
        begin = part["start_char"]
        end = begin + len(clean[begin:part["end_char"]].rstrip())
        row = unit(part["kind"], begin, end)
        row["annotations"] = []
        for left, right in comment_spans:
            if (right <= begin and not clean[right:begin].strip()
                    or left >= end and not clean[end:left].strip()):
                row["annotations"].append(unit("annotation", left, right)["unit_id"])
        if row["kind"] == "rule":
            name = _decl_name(row["text"], "rule")
            if name in rules:
                unsupported.append("duplicate_rule_name:" + name)
            segments = _rule_segments(clean[begin:end].split(":", 1)[-1])
            row["name"] = name
            row["interface"] = ({k: _facts(v) for k, v in zip(("premises", "events", "conclusions"), segments)}
                if segments else None)
            rules[name] = row
        elif row["kind"] == "lemma":
            lemmas.append(row)
        elif row["kind"] == "restriction":
            restrictions.append(row)
            declarations.append(row)
        elif row["kind"] in {"header", "signature", "equational_theory", "macro", "predicate"}:
            declarations.append(row)
        else:
            unsupported.append("unsupported_declaration:" + row["kind"])
    directives = list(re.finditer(r"(?m)^\s*#\w+[^\n]*", clean))
    unsupported.extend("preprocessing_or_cross_file:" + m[0].strip() for m in directives)
    if re.search(r"(?m)^\s*process\b", clean):
        unsupported.append("sapic_process_translation")
    builtin_rows = [u["text"].split(":", 1)[-1] for u in declarations
        if re.match(r"\s*builtins\s*:", u["text"], re.I)]
    builtins = sorted({v.strip() for raw in builtin_rows for v in raw.split(",") if v.strip()})
    producers, event_producers = defaultdict(list), defaultdict(list)
    for name, row in rules.items():
        if row["interface"] is None:
            continue
        for fact in row["interface"]["conclusions"]:
            if "name" in fact and fact["name"] != "Out":
                producers[(fact["name"], fact["arity"])].append((name, fact))
        for fact in row["interface"]["events"]:
            if "name" in fact:
                event_producers[(fact["name"], fact["arity"])].append((name, fact))

    records = []
    for name, root in rules.items():
        required = {u["unit_id"] for u in declarations} | {root["unit_id"]}
        root_events = {(f["name"], f["arity"]) for f in (root["interface"] or {}).get("events", []) if "name" in f}
        attached = [u for u in lemmas if root_events.intersection(_fact_calls(_comments(u["text"])[0]))]
        required.update(u["unit_id"] for u in attached)
        unresolved, pending, edges, alternatives = [], [], [], []
        pending.extend(["source_purpose_and_counterexample_status", "actual_target_parameter_binding",
            "role_key_trust_session_event_and_time_correspondence", "attacker_and_goal_compatibility"])
        if any(u["kind"] == "equational_theory" for u in declarations):
            pending.append("unsupported_custom_equation_semantics")
        queue = deque([name])
        # Formula facts are event interfaces, never source state inputs.
        relevant_restrictions = [u for u in restrictions if root_events.intersection(_fact_calls(_comments(u["text"])[0]))]
        for formula in [*relevant_restrictions, *attached]:
            for symbol, arity in _fact_calls(_comments(formula["text"])[0]):
                if symbol in {"K", "KU", "KD"}:
                    pending.append("builtin_attacker_event:" + symbol)
                    continue
                candidates = event_producers[(symbol, arity)]
                if not candidates:
                    unresolved.append({"kind": "missing_event_producer", "symbol": symbol, "arity": arity,
                        "from_unit": formula["unit_id"]})
                for producer, fact in candidates:
                    queue.append(producer)
                    edges.append({"relation": "event_interface", "from_unit": formula["unit_id"],
                        "to_unit": rules[producer]["unit_id"], "symbol": symbol, "arity": arity,
                        "parameter_binding": "pending; formula/source variables not unified"})
        seen, revisited = set(), set()
        while queue:
            current = queue.popleft()
            if current in seen:
                revisited.add(current)
                continue
            if len(required) >= MAX_CLOSURE_UNITS and rules[current]["unit_id"] not in required:
                unresolved.append({"kind": "closure_bound", "rule": current, "limit": MAX_CLOSURE_UNITS})
                continue
            seen.add(current)
            row = rules[current]
            required.add(row["unit_id"])
            interface = row["interface"]
            if interface is None:
                unresolved.append({"kind": "unparsed_rule_interface", "rule": current})
                continue
            for fact in interface["premises"]:
                if "name" not in fact:
                    unresolved.append({"kind": "unparsed_premise", "rule": current, **fact})
                    continue
                if fact["name"] in {"In", "Fr"} and not fact["persistent"]:
                    continue
                candidates = producers[(fact["name"], fact["arity"])]
                if not candidates:
                    unresolved.append({"kind": "missing_state_producer", "from_unit": row["unit_id"], **fact})
                if len(candidates) > 1:
                    alternatives.append({"consumer": row["unit_id"], "fact": fact,
                        "producer_units": sorted({rules[p]["unit_id"] for p, _ in candidates}),
                        "selection": "all possible producers retained; actual instance not selected"})
                    pending.append("multiple_producer_parameter_binding")
                for producer, output in candidates:
                    queue.append(producer)
                    if output["persistent"] != fact["persistent"]:
                        unresolved.append({"kind": "source_state_mode_conflict", "consumer": current,
                            "producer": producer, "input": fact, "output": output})
                    edges.append({"relation": "possible_state_producer", "from_unit": row["unit_id"],
                        "to_unit": rules[producer]["unit_id"], "input": fact, "output": output,
                        "parameter_binding": "pending; equal symbol/arity does not bind owner or session"})
            if any("unparsed" in f for side in interface.values() for f in side):
                unresolved.append({"kind": "unparsed_fact_interface", "rule": current})
        # Restrictions on newly included dependency events may require further
        # event interfaces. Unhandled references stay pending, never complete.
        observed_events = {(f["name"], f["arity"]) for rule in seen
            for f in (rules[rule]["interface"] or {}).get("events", []) if "name" in f}
        for formula in restrictions:
            refs = set(_fact_calls(_comments(formula["text"])[0]))
            if refs & observed_events and refs - observed_events - {("K", 1), ("KU", 1), ("KD", 1)}:
                unresolved.append({"kind": "restriction_event_interface_not_closed", "unit_id": formula["unit_id"],
                    "missing_event_interfaces": [list(value) for value in sorted(refs - observed_events)]})
        if revisited:
            pending.append("shared_or_cyclic_reachability_not_a_producibility_check")
        for identifier in list(required):
            required.update(units[identifier].get("annotations", []))
        for identifier in sorted(required):
            if units[identifier]["surface_check"]["status"] not in {"bounded_surface_pass", "source_annotation"}:
                unresolved.append({"kind": "source_surface_failure", "unit_id": identifier,
                    "issues": units[identifier]["surface_check"]["issues"]})
        unresolved.extend({"kind": "unsupported_source_construct", "detail": reason} for reason in sorted(set(unsupported)))
        observations = root["interface"] or {}
        labels = []
        if re.search(r"\bverify\s*\(", _comments(root["text"])[0]):
            labels.append("signature verification call observed")
        if any(f.get("name") not in {None, "In", "Fr"} and not f.get("persistent") for f in observations.get("premises", [])):
            labels.append("linear state consumption observed")
        if any(f.get("persistent") for f in observations.get("premises", [])):
            labels.append("persistent fact read observed")
        if root_events:
            labels.append("event interface observed")
        ordered = sorted(required, key=lambda key: (units[key]["start_char"], units[key]["end_char"]))
        identifier = "paper-mechanism:" + canonical_sha256({"version": VERSION, "parent": source,
            "root_unit_id": root["unit_id"]})
        records.append({"mechanism_id": identifier, "schema_version": VERSION, "parent_id": parent,
            "source_sha256": source, "root_unit_id": root["unit_id"], "entry_rule": name,
            "required_unit_ids": ordered, "dependency_edges": edges, "producer_alternatives": alternatives,
            "unresolved": unresolved, "pending": sorted(set(pending)), "builtins": builtins,
            "observations": observations, "summary": name + "; " + "; ".join(labels),
            "purpose": document["purpose"], "evidence_level": document["evidence_level"],
            "dependency_status": "unresolved" if unresolved else "bounded_symbol_closure",
            "binding_status": "pending", "adoption_allowed": False, "proof_authority": "none",
            "checks": {"surface": "failed" if any(u["kind"] == "source_surface_failure" for u in unresolved) else "bounded",
                "interface": "symbol_arity_and_persistence_only", "local_producibility": "not_run",
                "compilation": "not_run", "nonempty_execution": "not_run", "security_proof": "not_run"}})
    return {"parent_id": parent, "units": units, "mechanisms": records,
        "source_status": "rule_anchors_extracted" if records else "unsupported_or_no_rule_anchors",
        "unsupported": sorted(set(unsupported))}
