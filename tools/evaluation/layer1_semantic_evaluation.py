"""Read-only semantic evaluation safeguards; never issue production review authority.

These functions validate supplied assessor rows. They do not decide entailment.
Repair edges require recorded ancestry and an applied-patch receipt, not filenames.
"""
from collections import Counter

from sylph_tr.hashing import canonical_sha256, text_sha256
from layer1_experiment_metrics import pointer

VERDICTS = {"preserved", "partial", "omitted", "unsupported", "changed",
            "context_insufficient", "representation_unsupported", "undecided", "unavailable"}


def verified_edges(records, source_sha256):
    """Return applied edges only; rejected attempts remain in the caller's inventory."""
    by_attempt = {r.get("attempt_sha256"): r for r in records if r.get("attempt_sha256")}
    edges = []
    for child in records:
        if child.get("role") != "automatic_repair" or child.get("decision") != "patch":
            continue
        parent = by_attempt.get(child.get("parent_attempt_sha256"))
        context, receipt = child.get("context"), child.get("receipt")
        if not parent or not isinstance(context, dict) or not isinstance(receipt, dict):
            continue
        if not isinstance(child.get("patch"), dict):
            continue
        if any(not isinstance(r.get("candidate"), dict) or
               canonical_sha256(r["candidate"]) != r.get("candidate_sha256")
               for r in (parent, child)):
            continue
        patch_hash = canonical_sha256(child["patch"])
        if (context.get("source_sha256") != source_sha256 or
                context.get("parent_candidate_sha256") != parent["candidate_sha256"] or
                receipt.get("source_sha256") != source_sha256 or
                receipt.get("parent_candidate_sha256") != parent["candidate_sha256"] or
                receipt.get("candidate_sha256") != child["candidate_sha256"] or
                receipt.get("patch_sha256") != patch_hash or child.get("patch_sha256") != patch_hash):
            continue
        edges.append({"parent_attempt_sha256": parent["attempt_sha256"],
                      "child_attempt_sha256": child["attempt_sha256"],
                      "parent_candidate_sha256": parent["candidate_sha256"],
                      "child_candidate_sha256": child["candidate_sha256"],
                      "patch_sha256": patch_hash,
                      "changed": parent["candidate_sha256"] != child["candidate_sha256"],
                      "post_apply_error": child.get("error")})
    return edges


def validate_rows(units, rows, source, candidate):
    unit_ids = [u["unit_id"] for u in units]
    units_by_id = {u["unit_id"]: u for u in units}
    row_ids = [r.get("unit_id") for r in rows]
    if len(set(unit_ids)) != len(unit_ids) or len(set(row_ids)) != len(row_ids) or set(unit_ids) != set(row_ids):
        raise ValueError("audit.coverage: exactly one row per source unit required")
    for unit in units:
        if unit.get("source_sha256") != text_sha256(source) or not unit.get("source_evidence"):
            raise ValueError("audit.source: missing or stale source binding")
        for span in unit["source_evidence"]:
            start, end = span.get("start"), span.get("end")
            if (type(start) is not int or type(end) is not int or not 0 <= start < end <= len(source)
                    or source[start:end] != span.get("quote")):
                raise ValueError("audit.source: invalid quote or source offsets")
    for row in rows:
        if row.get("source_sha256") != text_sha256(source):
            raise ValueError("audit.source: stale assessment row source binding")
        if (type(row.get("important")) is not bool or
                row["important"] != units_by_id[row["unit_id"]].get("important")):
            raise ValueError("audit.importance: row cannot alter source-unit importance")
        if row.get("authority") != "model_assisted_preliminary" or row.get("human_decision") is not None:
            raise ValueError("audit.authority: preliminary model ledger cannot contain human approval")
        if row.get("candidate_sha256") != canonical_sha256(candidate):
            raise ValueError("audit.candidate: stale candidate")
        if row.get("verdict") not in VERDICTS or not row.get("reason", "").strip():
            raise ValueError("audit.verdict: explicit justified verdict required")
        if (candidate is None) != (row["verdict"] == "unavailable"):
            raise ValueError("audit.availability: distinguish absent output from semantic omission")
        paths = row.get("evidence_paths")
        if not isinstance(paths, list) or (row["verdict"] == "preserved" and not paths):
            raise ValueError("audit.evidence: evidence paths required for retained meaning")
        for path in paths:
            pointer(candidate, path)


def aggregate_rows(rows):
    def tally(selected):
        counts = Counter(row["verdict"] for row in selected)
        return {"denominator": len(selected), **{v: counts[v] for v in sorted(VERDICTS)}}
    return {"all_planned_units": len(rows), "all_units": tally(rows),
            "important_units": tally([row for row in rows if row["important"]]),
            "independent_semantic_accuracy": None, "semantic_fidelity_passed": False,
            "authority": "model_assisted_preliminary", "unavailable_outputs_excluded_from_denominator": False}
