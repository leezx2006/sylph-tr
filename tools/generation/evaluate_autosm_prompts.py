#!/usr/bin/env python3
"""Leakage-audited AutoSM prompt evaluation for Sylph-TR.

The experiment has two paired conditions:

* ``sylph_direct``: Sylph-TR receives the AutoSM natural-language case directly.
* ``autosm_lambda_assisted``: the pinned AutoSM CCG prompt first produces its
  Lambda-calculus draft, which is then supplied as untrusted structure to the
  same Sylph-TR VOST pipeline.

This does not pretend that AutoSM's Lambda language is Tamarin.  It tests
whether the upstream prompt's intermediate representation helps the current
project generate a verifier-checkable Tamarin model.
"""

from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import json
import random
import re
import statistics
import sys
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.server import BenchmarkApiRuntime  # noqa: E402


UPSTREAM_REPOSITORY = "https://github.com/zerrymore/AutoSM"
UPSTREAM_COMMIT = "c0fd24320cbadea32e97012436395921a67f0516"
RAW_ROOT = f"https://raw.githubusercontent.com/zerrymore/AutoSM/{UPSTREAM_COMMIT}"
DEFAULT_OUTPUT = ROOT / "benchmark/reproduction/evaluation/autosm_prompt_pilot"
CONDITIONS = ("sylph_direct", "autosm_lambda_assisted")

# The full 18-case paper benchmark is acquired and pinned.  Three cases are
# deliberately selected for the first paid pilot: two smoke/easy cases and one
# medium case (NSPK was 3/5 in the paper's Table IV).
UPSTREAM_CASES = {
    "example": ("Example.txt", "Example-R.spthy"),
    "toy": ("Toy.txt", "Toy-R.spthy"),
    "nspk": ("NSPK.txt", "NSPK-R.spthy"),
    "nssk": ("NSSK.txt", "NSSK-R.spthy"),
    "sigfox": ("sigfox.txt", "sigfox-R.spthy"),
    "lake": ("LAK06.txt", "LAK06-R.spthy"),
    "naxos": ("Naxos.txt", "Naxos-R.spthy"),
    "x509_1": ("CCITT-X509-1.txt", "CCITT-X509-R.spthy"),
    "ssh": ("SSH.txt", "SSH-R.spthy"),
    "edhoc": ("EDHOC.txt", "EDHOC-R.spthy"),
    "kemtls": ("KEMTLS.txt", "KEMTLS-R.spthy"),
    "yahalom": ("Yahalom.txt", "Yahalom-R.spthy"),
    "kao_chow": ("Kao-Chow v1.txt", "Kao-Chow-R.spthy"),
    "splice_as": ("SPLICE.txt", "SPLICE-R.spthy"),
    "otway_rees": ("Otway-Rees.txt", "Otway-Rees-R.spthy"),
    "woo_lam": ("Woo-Lam.txt", "Woo-Lam-R.spthy"),
    "denning_sacco": ("Denning-Sacco.txt", "Denning-Sacco-R.spthy"),
    "stubblebine": ("Neuman-Stubblebine.txt", "Neuman-Stubblebine-R.spthy"),
}

PILOT_CASES: dict[str, dict[str, Any]] = {
    "example": {
        "threat_model": (
            "Dolev-Yao network attacker. The server long-term private key may be "
            "explicitly revealed; properties must include that compromise exception."
        ),
        "security_goals": [
            "A client session key remains secret unless the chosen server's long-term private key is revealed.",
            "Whenever a client accepts a session key, that server previously answered the same key, unless its long-term key was revealed first.",
            "At least one honest client-server session reaches client acceptance without a long-term-key reveal.",
        ],
        "modeling_notes": "Model public-key registration, optional long-term-key reveal, request, hash response, and a non-vacuity witness.",
        "deny_terms": [
            "running_ex", "client_session_key_secrecy", "answerrequest", "sesskeyc",
        ],
    },
    "toy": {
        "threat_model": "Dolev-Yao network attacker; both nonces are sent in clear, but the derived key itself is never sent.",
        "security_goals": [
            "Alex and Blake can complete one honest execution and install the same key derived from the same two nonces.",
            "A session key installed by Alex is not learned by the attacker.",
            "A session key installed by Blake is not learned by the attacker.",
        ],
        "modeling_notes": "Use kdf/2, ordered nonce exchange, literal ACK, two install actions, and an explicit honest-run witness.",
        "deny_terms": ["toy_protocol", "ainstallskey", "binstallskey", "asendsnonce"],
    },
    "nspk": {
        "threat_model": (
            "Dolev-Yao network attacker with public-key infrastructure. Long-term private keys may be explicitly revealed; "
            "secrecy and agreement include compromise exceptions."
        ),
        "security_goals": [
            "The two exchanged nonces remain secret between uncompromised initiator and responder roles.",
            "A commit action has a preceding matching running action on the same actors, roles, and nonces, with an injectivity condition, unless a participant key was revealed.",
            "At least one uncompromised honest execution reaches a shared-secret claim.",
        ],
        "modeling_notes": "Preserve all three tagged public-key messages, both identity bindings, reveal events, agreement actions, and a non-vacuity witness.",
        "deny_terms": [
            "nspk", "nslpk", "needham", "out_i_1", "in_r_1_ni", "nonce_secrecy",
        ],
    },
}

PROMPT_VARIABLES = (
    "sys_ccg_prompt",
    "first_ccg_question",
    "first_ccg_answer",
    "second_ccg_question",
    "second_ccg_answer",
    "third_ccg_question",
    "third_ccg_answer",
    "fourth_ccg_question",
    "fourth_ccg_answer",
    "end_ccg_question",
    "end_ccg_answer",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def upstream_paths() -> list[str]:
    paths = [
        "README.md",
        "LICENSE",
        "src/gpt/prompt.py",
        "src/gpt/prompt_all.py",
        "benchmark/summarized_results.txt",
    ]
    for description, reference in UPSTREAM_CASES.values():
        paths.extend((f"benchmark/{description}", f"benchmark/{reference}"))
    return list(dict.fromkeys(paths))


def acquire_upstream(output: Path, *, refresh: bool = False) -> dict[str, Any]:
    root = output / "upstream"
    files: list[dict[str, Any]] = []
    for relative in upstream_paths():
        destination = root / relative
        if refresh or not destination.is_file():
            destination.parent.mkdir(parents=True, exist_ok=True)
            request = urllib.request.Request(
                f"{RAW_ROOT}/{relative.replace(' ', '%20')}",
                headers={"User-Agent": "Sylph-TR-AutoSM-evaluation/1.0"},
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                payload = response.read()
            destination.write_bytes(payload)
        payload = destination.read_bytes()
        files.append(
            {
                "path": relative,
                "sha256": sha256_bytes(payload),
                "bytes": len(payload),
                "url": f"{RAW_ROOT}/{relative.replace(' ', '%20')}",
            }
        )
    manifest = {
        "schema_version": "1.0",
        "acquired_at": utc_now(),
        "repository": UPSTREAM_REPOSITORY,
        "commit": UPSTREAM_COMMIT,
        "files": files,
    }
    (output / "upstream_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
    )
    return manifest


def load_literal_assignments(path: Path) -> dict[str, str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    values: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) or target.id not in PROMPT_VARIABLES:
            continue
        value = ast.literal_eval(node.value)
        if isinstance(value, str):
            values[target.id] = value
    missing = sorted(set(PROMPT_VARIABLES) - set(values))
    if missing:
        raise RuntimeError(f"Pinned AutoSM prompt is missing variables: {missing}")
    return values


def autosm_ccg_messages(prompts: Mapping[str, str]) -> list[dict[str, str]]:
    """Reproduce get_incontext_learning_contents('ccg_parser') exactly."""

    order = (
        ("system", "sys_ccg_prompt"),
        ("user", "first_ccg_question"),
        ("assistant", "first_ccg_answer"),
        ("user", "second_ccg_question"),
        ("user", "fourth_ccg_question"),
        ("assistant", "fourth_ccg_answer"),
        ("assistant", "second_ccg_answer"),
        ("user", "third_ccg_question"),
        ("assistant", "third_ccg_answer"),
        ("user", "end_ccg_question"),
        ("assistant", "end_ccg_answer"),
    )
    return [{"role": role, "content": prompts[name]} for role, name in order]


def response_text(response: Mapping[str, Any]) -> str:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], Mapping):
        raise RuntimeError("AutoSM parser call returned no choice")
    message = choices[0].get("message")
    if not isinstance(message, Mapping) or not isinstance(message.get("content"), str):
        raise RuntimeError("AutoSM parser call returned no text")
    return str(message["content"])


def call_plain_chat(
    runtime: BenchmarkApiRuntime,
    *,
    messages: list[dict[str, str]],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
) -> dict[str, Any]:
    """Call the configured provider without Sylph-TR's JSON response format.

    AutoSM's pinned CCG prompt requests comment-wrapped Lambda expressions, so
    forcing the backend's normal ``json_object`` response mode would alter the
    upstream prompt contract and is rejected by the DeepSeek API.
    """

    if not runtime.deepseek_api_key:
        raise RuntimeError("DEEPSEEK_API_KEY is not configured")
    payload = json.dumps(
        {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{runtime.deepseek_base_url}/chat/completions",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {runtime.deepseek_api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        parsed = json.loads(response.read().decode("utf-8"))
    if not isinstance(parsed, dict):
        raise RuntimeError("AutoSM parser call returned a non-object response")
    return parsed


def extract_lambda(text: str) -> str:
    blocks = re.findall(r"/\*([\s\S]*?)\*/", text)
    candidate = "\n".join(block.strip() for block in blocks).strip()
    if not candidate:
        candidate = text.strip().removeprefix("```").removesuffix("```").strip()
    return candidate


def run_autosm_parser(
    runtime: BenchmarkApiRuntime,
    *,
    document: str,
    prompts: Mapping[str, str],
    model: str,
    timeout_seconds: int,
    call_log: list[dict[str, Any]],
) -> str:
    messages = autosm_ccg_messages(prompts)
    outputs: list[str] = []
    # This is the repository implementation's chunk boundary, not a new split.
    for index, chunk in enumerate(document.split("\n\n"), start=1):
        question = chunk + "\n/* >>The lambda calculus << */"
        messages.append({"role": "user", "content": question})
        started = time.perf_counter()
        response = call_plain_chat(
            runtime,
            messages=messages,
            model=model,
            temperature=0.4,
            max_tokens=2_048,
            timeout_seconds=timeout_seconds,
        )
        usage = response.get("usage", {}) if isinstance(response, Mapping) else {}
        answer = response_text(response)
        call_log.append(
            {
                "stage": "autosm_ccg_parser",
                "chunk": index,
                "duration_seconds": round(time.perf_counter() - started, 3),
                "usage": dict(usage) if isinstance(usage, Mapping) else {},
            }
        )
        outputs.append(extract_lambda(answer))
        messages.append({"role": "assistant", "content": answer})
    return "\n".join(part for part in outputs if part).strip()


def is_contaminated_hit(hit: Mapping[str, Any], deny_terms: list[str]) -> bool:
    searchable = "\n".join(
        str(hit.get(key, ""))
        for key in ("source_path", "title", "model_id", "doc_id", "text")
    ).lower()
    return any(term.lower() in searchable for term in deny_terms)


def install_leakage_filter(
    runtime: BenchmarkApiRuntime,
    deny_terms: list[str],
    audit: list[dict[str, Any]],
) -> Callable[..., Any]:
    original = runtime._rag.retrieve

    def filtered(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = original(*args, **kwargs)
        rows = result.get("hits", []) if isinstance(result, Mapping) else []
        kept: list[dict[str, Any]] = []
        removed: list[dict[str, Any]] = []
        for hit in rows if isinstance(rows, list) else []:
            if not isinstance(hit, Mapping):
                continue
            target = removed if is_contaminated_hit(hit, deny_terms) else kept
            target.append(dict(hit))
        audit.append(
            {
                "query_sha256": result.get("query_sha256"),
                "raw_hits": len(rows) if isinstance(rows, list) else 0,
                "kept_hits": len(kept),
                "removed_hits": len(removed),
                "removed_sources": [
                    str(item.get("source_path") or item.get("title") or item.get("doc_id"))
                    for item in removed
                ],
            }
        )
        filtered_result = dict(result)
        filtered_result["hits"] = kept
        filtered_result["leakage_filter"] = {
            "enabled": True,
            "deny_terms_sha256": hashlib.sha256(
                json.dumps(sorted(deny_terms)).encode("utf-8")
            ).hexdigest(),
            "removed_hits": len(removed),
        }
        return filtered_result

    runtime._rag.retrieve = filtered  # type: ignore[method-assign]
    return original


def read_records(path: Path) -> dict[tuple[str, str], dict[str, Any]]:
    if not path.is_file():
        return {}
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return {(row["case_id"], row["condition"]): row for row in rows}


def write_records(path: Path, records: Mapping[tuple[str, str], Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(records[key], ensure_ascii=False) + "\n" for key in sorted(records)),
        encoding="utf-8",
        newline="\n",
    )


def token_total(calls: list[dict[str, Any]], name: str) -> int:
    return sum(int(call.get("usage", {}).get(name, 0)) for call in calls)


def generation(args: argparse.Namespace) -> int:
    output = args.output.resolve()
    acquire_upstream(output, refresh=args.refresh_upstream)
    upstream = output / "upstream"
    prompts = load_literal_assignments(upstream / "src/gpt/prompt_all.py")
    candidates = output / "candidates"
    results_dir = output / "generation"
    parser_dir = output / "autosm_lambda"
    for path in (candidates, results_dir, parser_dir):
        path.mkdir(parents=True, exist_ok=True)

    runtime = BenchmarkApiRuntime(
        repository_root=ROOT,
        cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases",
        artifacts_root=output / "runtime",
        tamarin="tamarin-prover",
    )
    if not runtime.deepseek_api_key:
        raise RuntimeError("DEEPSEEK_API_KEY is not configured")
    model = args.model or str(runtime.deepseek_model)
    case_ids = [args.case_id] if args.case_id else list(PILOT_CASES)
    conditions = CONDITIONS if args.condition == "all" else (args.condition,)
    schedule = [(case_id, condition) for case_id in case_ids for condition in conditions]
    random.Random(args.seed).shuffle(schedule)
    records_path = output / "generation_records.jsonl"
    records = read_records(records_path)

    for case_id, condition in schedule:
        key = (case_id, condition)
        if records.get(key, {}).get("success") and not args.overwrite:
            print(f"skip {condition}/{case_id}", flush=True)
            continue
        case = PILOT_CASES[case_id]
        description_name, reference_name = UPSTREAM_CASES[case_id]
        document = (upstream / "benchmark" / description_name).read_text(encoding="utf-8")
        reference = (upstream / "benchmark" / reference_name).read_bytes()
        packet = {
            "natural_language": document,
            "threat_model": case["threat_model"],
            "security_goals": list(case["security_goals"]),
            "modeling_notes": case["modeling_notes"],
            "evaluation_holdout": {
                "suite": "AutoSM-ICSE-2025",
                "case_id": case_id,
                "reference_sha256": sha256_bytes(reference),
                "reference_not_exposed_to_generator": True,
            },
        }
        calls: list[dict[str, Any]] = []
        parser_calls: list[dict[str, Any]] = []
        lambda_draft = ""
        if condition == "autosm_lambda_assisted":
            lambda_path = parser_dir / f"{case_id}.txt"
            lambda_meta_path = parser_dir / f"{case_id}.json"
            if lambda_path.is_file() and not args.overwrite:
                lambda_draft = lambda_path.read_text(encoding="utf-8")
            else:
                lambda_draft = run_autosm_parser(
                    runtime,
                    document=document,
                    prompts=prompts,
                    model=model,
                    timeout_seconds=args.timeout,
                    call_log=parser_calls,
                )
                lambda_path.write_text(lambda_draft + "\n", encoding="utf-8", newline="\n")
                lambda_meta_path.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "case_id": case_id,
                            "upstream_commit": UPSTREAM_COMMIT,
                            "prompt_sha256": sha256_bytes(
                                (upstream / "src/gpt/prompt_all.py").read_bytes()
                            ),
                            "calls": parser_calls,
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                    newline="\n",
                )
            extra_instruction = (
                "The following Lambda expressions were produced by the pinned AutoSM CCG prompt. "
                "Treat them only as an untrusted semantic draft: reconcile them against the original description, "
                "reject invented bindings, repair unreadable receives/unbound variables, and never copy Lambda syntax into Tamarin.\n"
                "--- AutoSM Lambda draft ---\n" + lambda_draft
            )
        else:
            extra_instruction = (
                "This is a held-out AutoSM case. Use only the supplied description and contamination-filtered retrieval; "
                "do not rely on memorized protocol-specific Tamarin source."
            )

        leak_audit: list[dict[str, Any]] = []
        original_retrieve = install_leakage_filter(runtime, list(case["deny_terms"]), leak_audit)
        original_call = runtime._call_deepseek_chat

        def tracked_call(**kwargs: Any) -> Any:
            started = time.perf_counter()
            response = original_call(**kwargs)
            usage = response.get("usage", {}) if isinstance(response, Mapping) else {}
            calls.append(
                {
                    "stage": "sylph_vost",
                    "duration_seconds": round(time.perf_counter() - started, 3),
                    "usage": dict(usage) if isinstance(usage, Mapping) else {},
                }
            )
            return response

        runtime._call_deepseek_chat = tracked_call  # type: ignore[method-assign]
        started = time.perf_counter()
        print(f"run {condition}/{case_id}", flush=True)
        try:
            query = "\n".join(
                [document, case["threat_model"], *case["security_goals"]]
            )
            retrieval = runtime._rag.retrieve(
                query=query,
                obligation_ids=["O_sim", "O_live_theta", "O_pres_snd", "O_proof"],
                top_k_per_obligation=2,
                max_total_hits=8,
            )
            result = runtime._vost_cot_deepseek_result(
                input_packet=packet,
                retrieval_context=retrieval,
                model=model,
                temperature=0.0,
                max_tokens=12_000,
                timeout_seconds=args.timeout,
                extra_instruction=extra_instruction,
                candidate_count=1,
                enforce_source_gate=True,
            )
            candidate_name = f"{condition}__{case_id}.spthy"
            (candidates / candidate_name).write_text(
                result["model_spthy"], encoding="utf-8", newline="\n"
            )
            (results_dir / f"{condition}__{case_id}.json").write_text(
                json.dumps(result, ensure_ascii=False, indent=2),
                encoding="utf-8",
                newline="\n",
            )
            all_calls = parser_calls + calls
            pipeline = result.get("generation_pipeline", {})
            records[key] = {
                "schema_version": "1.0",
                "generated_at": utc_now(),
                "upstream_commit": UPSTREAM_COMMIT,
                "case_id": case_id,
                "condition": condition,
                "success": True,
                "candidate": f"candidates/{candidate_name}",
                "reference_sha256": sha256_bytes(reference),
                "reference_exposed": False,
                "duration_seconds": round(time.perf_counter() - started, 3),
                "autosm_parser_calls": len(parser_calls),
                "sylph_model_calls": len(calls),
                "prompt_tokens": token_total(all_calls, "prompt_tokens"),
                "completion_tokens": token_total(all_calls, "completion_tokens"),
                "total_tokens": token_total(all_calls, "total_tokens"),
                "source_gate_passed": pipeline.get("source_constraint_report", {}).get("passed"),
                "pipeline_mode": pipeline.get("mode"),
                "leakage_audit": leak_audit,
                "error": None,
            }
        except Exception as exc:
            records[key] = {
                "schema_version": "1.0",
                "generated_at": utc_now(),
                "upstream_commit": UPSTREAM_COMMIT,
                "case_id": case_id,
                "condition": condition,
                "success": False,
                "candidate": None,
                "reference_sha256": sha256_bytes(reference),
                "reference_exposed": False,
                "duration_seconds": round(time.perf_counter() - started, 3),
                "autosm_parser_calls": len(parser_calls),
                "sylph_model_calls": len(calls),
                "prompt_tokens": token_total(parser_calls + calls, "prompt_tokens"),
                "completion_tokens": token_total(parser_calls + calls, "completion_tokens"),
                "total_tokens": token_total(parser_calls + calls, "total_tokens"),
                "source_gate_passed": False,
                "pipeline_mode": "vost_cot",
                "leakage_audit": leak_audit,
                "error": f"{type(exc).__name__}: {exc}",
            }
            print(records[key]["error"], flush=True)
        finally:
            runtime._call_deepseek_chat = original_call  # type: ignore[method-assign]
            runtime._rag.retrieve = original_retrieve  # type: ignore[method-assign]
        write_records(records_path, records)
    print(json.dumps({"records": len(records), "output": str(output)}, ensure_ascii=False))
    return 0


def summarize(args: argparse.Namespace) -> int:
    output = args.output.resolve()
    rows = list(read_records(output / "generation_records.jsonl").values())
    verification_path = output / "verification/per_file.jsonl"
    verification: dict[str, dict[str, Any]] = {}
    if verification_path.is_file():
        verification = {
            row["file"]: row
            for row in (
                json.loads(line)
                for line in verification_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
        }
    for row in rows:
        filename = Path(row["candidate"]).name if row.get("candidate") else None
        checked = verification.get(filename, {}) if filename else {}
        row["tamarin_status"] = checked.get("status", "not_run")
        row["all_lemmas_verified"] = bool(checked.get("all_lemmas_verified", False))
    summaries: dict[str, dict[str, Any]] = {}
    for condition in CONDITIONS:
        subset = [row for row in rows if row["condition"] == condition]
        statuses = Counter(row["tamarin_status"] for row in subset)
        summaries[condition] = {
            "n": len(subset),
            "generation_success": sum(bool(row["success"]) for row in subset),
            "static_gate_passed": sum(bool(row["source_gate_passed"]) for row in subset),
            "tamarin_analyzed": statuses["analyzed"],
            "all_lemmas_verified": sum(bool(row["all_lemmas_verified"]) for row in subset),
            "statuses": dict(statuses),
            "total_model_calls": sum(
                int(row.get("autosm_parser_calls", 0)) + int(row.get("sylph_model_calls", 0))
                for row in subset
            ),
            "total_tokens": sum(int(row.get("total_tokens", 0)) for row in subset),
            "median_seconds": (
                round(statistics.median(float(row["duration_seconds"]) for row in subset), 3)
                if subset
                else None
            ),
        }
    payload = {
        "schema_version": "1.0",
        "generated_at": utc_now(),
        "design": "three-case paired external-prompt pilot; pinned AutoSM commit; holdout references hidden; protocol-family RAG hits denied",
        "upstream_commit": UPSTREAM_COMMIT,
        "summaries": summaries,
        "rows": rows,
    }
    (output / "summary.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
    )
    lines = [
        "# AutoSM 提示词外部配对评测",
        "",
        f"- 上游：`zerrymore/AutoSM@{UPSTREAM_COMMIT}`",
        "- 条件：同一协议、同一 DeepSeek 模型、同一 Sylph-TR VOST 流程；区别仅为是否注入 AutoSM CCG 提示词生成的 Lambda 草稿。",
        "- 防泄漏：参考 Tamarin 文件不进入生成上下文；RAG 命中按协议家族标识过滤并逐查询记录。",
        "- 解释边界：静态门通过不等于 Tamarin 证明通过；只有 `all_lemmas_verified` 才计端到端成功。",
        "",
        "| 条件 | n | 生成成功 | 静态门 | Tamarin 完成 | 全部 lemma | 模型调用 | Token | 中位秒数 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for condition in CONDITIONS:
        value = summaries[condition]
        lines.append(
            f"| {condition} | {value['n']} | {value['generation_success']} | "
            f"{value['static_gate_passed']} | {value['tamarin_analyzed']} | "
            f"{value['all_lemmas_verified']} | {value['total_model_calls']} | "
            f"{value['total_tokens']} | {value['median_seconds']} |"
        )
    lines.extend(
        [
            "",
            "| 案例 | 条件 | 生成 | 静态门 | Tamarin | 全部 lemma | 泄漏命中移除数 |",
            "|---|---|---:|---:|---|---:|---:|",
        ]
    )
    for row in sorted(rows, key=lambda item: (item["case_id"], item["condition"])):
        removed = sum(int(item.get("removed_hits", 0)) for item in row.get("leakage_audit", []))
        lines.append(
            f"| {row['case_id']} | {row['condition']} | {bool(row['success'])} | "
            f"{bool(row['source_gate_passed'])} | {row['tamarin_status']} | "
            f"{bool(row['all_lemmas_verified'])} | {removed} |"
        )
    (output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(summaries, ensure_ascii=False, indent=2))
    return 0


def api_json(
    url: str,
    *,
    payload: Mapping[str, Any] | None = None,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    data = None
    method = "GET"
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        method = "POST"
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "X-Sylph-TR-Client": "benchmark-console",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        parsed = json.loads(response.read().decode("utf-8"))
    if not isinstance(parsed, dict):
        raise RuntimeError(f"API returned a non-object response from {url}")
    return parsed


def verify(args: argparse.Namespace) -> int:
    output = args.output.resolve()
    verification_dir = output / "verification"
    raw_dir = verification_dir / "jobs"
    raw_dir.mkdir(parents=True, exist_ok=True)
    records = read_records(output / "generation_records.jsonl")
    rows: list[dict[str, Any]] = []
    endpoint = args.api_url.rstrip("/")
    health = api_json(f"{endpoint}/api/health", timeout_seconds=30)
    tamarin_check = health.get("checks", {}).get("tamarin", {})
    if not isinstance(tamarin_check, Mapping) or not tamarin_check.get("ok"):
        raise RuntimeError("Remote API is reachable but its real Tamarin check is not healthy")
    for key in sorted(records):
        record = records[key]
        candidate_rel = record.get("candidate")
        if not record.get("success") or not isinstance(candidate_rel, str):
            continue
        candidate = output / candidate_rel
        print(f"verify {candidate.name}", flush=True)
        started = api_json(
            f"{endpoint}/api/checks",
            payload={
                "candidate": {
                    "name": candidate.name,
                    "content_base64": base64.b64encode(candidate.read_bytes()).decode("ascii"),
                },
                "timeout_seconds": args.timeout,
            },
            timeout_seconds=30,
        )
        job_id = str(started["job_id"])
        deadline = time.monotonic() + args.wait_timeout
        completed = started
        while completed.get("state") not in {"succeeded", "failed"}:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"remote verification job {job_id} did not finish")
            time.sleep(2)
            completed = api_json(
                f"{endpoint}/api/runs/{job_id}", timeout_seconds=30
            )
        (raw_dir / f"{candidate.stem}__{job_id}.json").write_text(
            json.dumps(completed, ensure_ascii=False, indent=2),
            encoding="utf-8",
            newline="\n",
        )
        result_rows = completed.get("results", [])
        result = result_rows[0] if isinstance(result_rows, list) and result_rows else {}
        stages = result.get("stages", []) if isinstance(result, Mapping) else []
        stages = stages if isinstance(stages, list) else []
        obligations = [
            item
            for stage in stages
            if isinstance(stage, Mapping)
            for item in stage.get("details", {}).get("obligations", [])
            if isinstance(item, Mapping)
        ]
        overall = result.get("overall_outcome") if isinstance(result, Mapping) else None
        status = "analyzed" if completed.get("state") == "succeeded" else "tool_error"
        if stages and stages[0].get("observed_status") == "parse_error":
            status = "parse_error"
        elif stages and stages[0].get("observed_status") == "wellformed_error":
            status = "wellformed_error"
        rows.append(
            {
                "schema_version": "1.0",
                "checked_at": utc_now(),
                "file": candidate.name,
                "job_id": job_id,
                "api_url": endpoint,
                "tamarin_version": tamarin_check.get("version"),
                "state": completed.get("state"),
                "status": status,
                "overall_outcome": overall,
                "all_lemmas_verified": bool(obligations)
                and all(item.get("observed") == "verified" for item in obligations),
                "proof_results": [dict(item) for item in obligations],
                "stage_statuses": [
                    {
                        "name": stage.get("name"),
                        "outcome": stage.get("outcome"),
                        "observed_status": stage.get("observed_status"),
                    }
                    for stage in stages
                    if isinstance(stage, Mapping)
                ],
            }
        )
    (verification_dir / "per_file.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"verified_files": len(rows), "api": endpoint}, ensure_ascii=False))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_parser = commands.add_parser("prepare", help="download and hash the pinned upstream artifacts")
    prepare_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    prepare_parser.add_argument("--refresh", action="store_true")
    generate_parser = commands.add_parser("generate", help="run paired generation")
    generate_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    generate_parser.add_argument("--model")
    generate_parser.add_argument("--case-id", choices=tuple(PILOT_CASES))
    generate_parser.add_argument("--condition", choices=("all", *CONDITIONS), default="all")
    generate_parser.add_argument("--timeout", type=int, default=300)
    generate_parser.add_argument("--seed", type=int, default=20260811)
    generate_parser.add_argument("--overwrite", action="store_true")
    generate_parser.add_argument("--refresh-upstream", action="store_true")
    summarize_parser = commands.add_parser("summarize", help="merge generation and verifier evidence")
    summarize_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    verify_parser = commands.add_parser("verify", help="run real Tamarin through the VM API")
    verify_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    verify_parser.add_argument("--api-url", default="http://127.0.0.1:8788")
    verify_parser.add_argument("--timeout", type=int, default=180)
    verify_parser.add_argument("--wait-timeout", type=int, default=900)
    args = parser.parse_args()
    if args.command == "prepare":
        payload = acquire_upstream(args.output.resolve(), refresh=args.refresh)
        print(json.dumps({"commit": payload["commit"], "files": len(payload["files"])}, ensure_ascii=False))
        return 0
    if args.command == "generate":
        return generation(args)
    if args.command == "verify":
        return verify(args)
    return summarize(args)


if __name__ == "__main__":
    raise SystemExit(main())
