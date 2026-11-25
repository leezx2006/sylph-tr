"""Recheck published first drafts and reproduce protocol-paired estimates offline."""
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

import numpy as np


HERE = Path(__file__).resolve().parent
PAIRS = {
    "interpretation": (("I", "O"), ("IC", "R")),
    "big_RAG": (("R", "O"), ("IC", "I")),
    "C-D": (("IC", "ID"),), "C-B": (("IC", "IB"),),
    "B-A": (("IB", "I"),), "C-A": (("IC", "I"),), "D-A": (("ID", "I"),),
}


def table(name):
    with (HERE / "results" / (name + ".csv")).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_json(name):
    return json.loads((HERE / name).read_bytes())


def object_hash(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return digest(encoded.encode())


def check_intervals(values, row):
    assert len(values) == int(row["families"])
    if not values:
        assert not row["delta"]
        return
    values = np.asarray(values, dtype=float)
    rng = np.random.default_rng(20261125)
    indices = rng.integers(0, len(values), size=(20000, len(values)))
    lo, hi = np.quantile(values[indices].mean(axis=1), [.025, .975])
    np.testing.assert_allclose([values.mean(), lo, hi],
                               [float(row[k]) for k in ("delta", "lo", "hi")], atol=1e-10)
    signs = [sum(values > 1e-10), sum(abs(values) <= 1e-10), sum(values < -1e-10)]
    assert signs == [int(row[k]) for k in ("improved", "tied", "worse")]


def check_evidence():
    ledgers = table("source-to-verifier-hashes")
    old = read_json("provenance/development-hashes.json")
    selected = defaultdict(list)
    for row in table("retrieval-list"):
        selected[row["protocol"], row["round"], row["condition"]].append(row["text"])
    assert len(selected) == 8 * 3 * 3 and all(len(v) == 3 for v in selected.values())
    assert len(ledgers) == len({r["candidate_sha256"] for r in ledgers}) == 144
    assert len(old) == len({r["candidate_sha256"] for r in old}) == 72
    phase_count = 0
    with ZipFile(HERE / "evidence.zip") as archive:
        assert archive.testzip() is None

        def checked(name, expected):
            data = archive.read(str(name))
            assert digest(data) == expected, str(name)
            return data

        for row in ledgers:
            folder = PurePosixPath(row["candidate_file"]).parent
            for name, key in (("candidate.spthy", "candidate_sha256"), ("prompt.txt", "prompt_sha256"),
                              ("receipt.json", "receipt_sha256")):
                checked(folder / name, row[key])
            packet = json.loads(checked(folder / "source.txt", row["packet_sha256"]))
            assert digest(packet["english_source_excerpt"].encode()) == row["source_sha256"]
            if row["plan_object_sha256"]:
                assert object_hash(packet["requirement_semantic_plan"]) == row["plan_object_sha256"]
            if row["rag_object_sha256"]:
                ctx = packet["rag_context"]
                assert object_hash(ctx) == row["rag_object_sha256"]
                condition = {"IC": "C", "R": "C", "IB": "B", "ID": "D"}[row["arm"]]
                assert selected[row["protocol"], row["round"], condition] == [r["text"] for r in ctx["references"]]
            for phase in json.loads(row["verifier_logs"]):
                rec = PurePosixPath(phase["record"])
                body = json.loads(checked(rec, phase["record_sha256"]))
                assert body["input_sha256"] == phase["input_sha256"]
                for name in ("stdout", "stderr"):
                    checked(rec.parent / (name + ".txt"), phase[name + "_sha256"])
                stage = phase["stage"]
                if stage == "trigger" or stage.startswith(("trigger-budget-branch-", "trigger-branch-")):
                    fname = stage.replace("trigger-budget-branch-", "trigger-branch-") + ".spthy"
                    checked(rec.parent.parent / fname, phase["input_sha256"])
                else:
                    assert phase["input_sha256"] == row["candidate_sha256"]
                phase_count += 1
        for row in old:
            case = row["arm"] + "__" + row["protocol"]
            d = PurePosixPath("development/cases") / case
            packet = json.loads(checked(d / "source.txt", row["packet_sha256"]))
            assert digest(packet["english_source_excerpt"].encode()) == row["source_sha256"]
            for name, key in (("candidate.spthy", "candidate_sha256"), ("prompt.txt", "prompt_sha256"),
                              ("receipt.json", "receipt_sha256")):
                checked(d / name, row[key])
            runs = PurePosixPath("development/runs") / case
            checked(runs / "result.json", row["result_sha256"])
            for tag, members in row["verification"].items():
                for name, h in members.items():
                    checked(runs / tag / name, h)
    return phase_count


def check_development():
    rubric = read_json("review/rubric.json")
    rows = table("development-criteria")
    assert len(rows) == 620 and sum(len(v) for v in rubric.values()) == 155
    agree = read_json("results/development-agreement.json")
    observed = sum(row["A"] == row["B"] for row in rows) / len(rows)
    counts = [Counter(row[k] for row in rows) for k in ("A", "B")]
    expected = sum(counts[0][k] * counts[1][k] for k in counts[0]) / len(rows)**2
    np.testing.assert_allclose([observed, (observed-expected)/(1-expected)],
                               [agree["agreement"], agree["cohen_kappa"]])
    for estimate in table("development-contrasts"):
        by_protocol = defaultdict(Counter)
        for row in rows:
            by_protocol[row["protocol"]][row["arm"]] += row[estimate["reader"]] == "retained"
        values = []
        for prot, criteria in rubric.items():
            n = by_protocol[prot]
            values.append((n["I1R0"]-n["I0R0"]+n["I1R1"]-n["I0R1"]) / (2*len(criteria)))
        check_intervals(values, estimate)


def check_holdout():
    scope = read_json("holdout/sources.json")
    rows = table("holdout-by-protocol-round")
    indexed = {(r["design"], r["protocol"], r["round"], r["arm"]): r for r in rows}
    assert len(rows) == len(indexed) == 288
    for design, generated, reuse in (("native",92,22), ("raw_sensitivity",144,48)):
        assert sum(int(r["generated"]) for r in rows if r["design"] == design) == generated
        e2 = {r["case"]:r for r in table("experiment-2") if r["design"] == design}
        e3 = [r for r in table("experiment-3") if r["design"] == design]
        assert len(e2) == len(e3) == 96
        shared = [r for r in e3 if r["reuse_E2"] == "True"]
        assert len(shared) == 48 and sum(int(r["generated"]) for r in shared) == reuse
        for r in shared:
            assert all(r[k] == e2[r["case"]][k] for k in ("packet_sha256","candidate_sha256","receipt_sha256"))
    estimates = table("holdout-contrasts")
    for estimate in estimates:
        design, metric = estimate["design"], estimate["metric"]
        pairs = PAIRS[estimate["contrast"]]
        values = []
        for protocol in scope:
            if metric == "agreement_success" and indexed[design,protocol,"1","O"]["reference_expected"] == "unconfirmed":
                continue
            rounds = []
            for rnd in ("1", "2", "3"):
                data = [(indexed[design,protocol,rnd,l],indexed[design,protocol,rnd,r]) for l,r in pairs]
                if estimate["population"] == "paired_available" and any(v["generated"] != "1" for pair in data for v in pair):
                    continue
                rounds.append(sum(int(l[metric])-int(r[metric]) for l,r in data) / len(pairs))
            if rounds:
                values.append(sum(rounds) / len(rounds))
        check_intervals(values, estimate)
    return len(estimates)


if __name__ == "__main__":
    phases = check_evidence()
    check_development()
    contrasts = check_holdout()
    print(f"Verified 72 development and 144 new drafts, {phases} new verifier records, "
          f"620 double-rated rows, 2 development and {contrasts} holdout contrasts.")
