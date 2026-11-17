"""Command-line interface for Sylph-TR."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .benchmark.pipeline import BenchmarkPipeline, summarize_run, write_run_reports
from .benchmark.schema import CaseValidationError, expand_case_variants, load_cases
from .benchmark.stages import (
    ExecutabilityStage,
    PropertyVerificationStage,
    SyntaxWellformedStage,
)
from .benchmark.semantic import SemanticFidelityStage
from .verification.checker import (
    CheckConfig,
    CheckStatus,
    discover_spthy_files,
    evaluate,
    get_tamarin_version,
    resolve_tamarin_binary,
    summarize,
    write_reports,
)
from .verification.environment import collect_toolchain_fingerprint
from .verification.proofs import ProofConfig


def _percentage(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.2f}%"


def _add_check_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("inputs", nargs="+", help=".spthy 文件或包含这些文件的目录")
    parser.add_argument(
        "--tamarin",
        help="tamarin-prover 可执行文件；默认读取 TAMARIN_PROVER 或 PATH",
    )
    parser.add_argument("--timeout", type=float, default=60.0, help="每个文件超时秒数，默认 60")
    parser.add_argument(
        "--jobs",
        type=int,
        default=max(1, min(4, os.cpu_count() or 1)),
        help="并发检测数，默认最多 4",
    )
    parser.add_argument(
        "--output-dir",
        default="tamarin_check_results",
        help="报告目录，默认 tamarin_check_results",
    )
    parser.add_argument(
        "--all-spthy",
        action="store_true",
        help="模块化项目中也检测被入口覆盖的 .spthy 片段",
    )
    parser.add_argument("--non-recursive", action="store_true", help="目录输入不递归")
    parser.add_argument(
        "--entry-name",
        default="main.spthy",
        help="模块化项目入口文件名，默认 main.spthy",
    )
    parser.add_argument(
        "--extra-arg",
        action="append",
        default=[],
        help="额外传递给 Tamarin 的单个参数，可重复使用",
    )
    parser.add_argument("--no-logs", action="store_true", help="不保存逐文件 stdout/stderr 日志")
    parser.add_argument(
        "--fail-on-invalid",
        action="store_true",
        help="若存在 parse_error 或 wellformed_error，则退出码为 1",
    )
    parser.add_argument(
        "--fail-on-unknown",
        action="store_true",
        help="若存在 timeout 或 tool_error，则退出码为 2",
    )


def _add_benchmark_run_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("cases", nargs="+", help="案例目录或 oracle.yaml 文件")
    parser.add_argument(
        "--candidates",
        help=(
            "生成模型目录；支持 <case_id>.spthy、<case_id>/main.spthy 或 "
            "<case_id>/reference.spthy。省略时自检参考模型"
        ),
    )
    parser.add_argument(
        "--include-variants",
        action="store_true",
        help="自检参考模型时同时评测 variants.yaml 中的漏洞变体",
    )
    parser.add_argument(
        "--tamarin",
        help="tamarin-prover 可执行文件；默认读取 TAMARIN_PROVER 或 PATH",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="每次 Tamarin 调用的超时秒数",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=max(1, min(4, os.cpu_count() or 1)),
        help="并发案例数，默认最多 4",
    )
    parser.add_argument(
        "--output-dir",
        default="artifacts/benchmark-run",
        help="统一报告目录，默认 artifacts/benchmark-run",
    )
    parser.add_argument(
        "--extra-arg",
        action="append",
        default=[],
        help="额外传递给 Tamarin 的单个参数，可重复使用",
    )
    parser.add_argument(
        "--max-output-chars",
        type=int,
        default=1_000_000,
        help="每个 lemma、每个输出流最多保留的字符数，默认 1000000",
    )
    parser.add_argument("--no-logs", action="store_true", help="不保存逐案例 stage 日志")
    parser.add_argument(
        "--fail-on-case-failure",
        action="store_true",
        help="任一案例不符合 oracle 时返回退出码 1",
    )
    parser.add_argument(
        "--fail-on-unknown",
        action="store_true",
        help="任一案例出现 timeout、tool_error 或未知结论时返回退出码 2",
    )


def _add_benchmark_serve_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认仅本机")
    parser.add_argument("--port", type=int, default=8788, help="监听端口，默认 8788")
    parser.add_argument(
        "--repository-root",
        default=".",
        help="Sylph-TR 仓库根目录，默认当前目录",
    )


    parser.add_argument(
        "--cases",
        default="benchmarks/sylph_tr_legacy/cases",
        help="服务端固定 benchmark 语料目录",
    )
    parser.add_argument(
        "--artifacts-dir",
        default="artifacts/benchmark-api",
        help="API 运行产物目录",
    )
    parser.add_argument(
        "--tamarin",
        help="tamarin-prover 可执行文件；默认读取 TAMARIN_PROVER 或 PATH",
    )
    parser.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="额外允许访问 API 的前端 Origin，可重复使用",
    )


def _add_benchmark_doctor_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repository-root", default=".")
    parser.add_argument("--cases", default="benchmarks/sylph_tr_legacy/cases")
    parser.add_argument("--artifacts-dir", default="artifacts/benchmark-api")
    parser.add_argument("--tamarin")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--allowed-origin", action="append", default=[])
    parser.add_argument("--json", action="store_true", dest="as_json")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sylph-tr",
        description="Sylph-TR：面向 Tamarin 代码生成、验证与评测的专用 LLM 工程。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    check_parser = commands.add_parser(
        "check",
        help="检查 Tamarin 模型的语法和良构性",
        description="批量检测 Tamarin .spthy 的语法通过率和良构率，不执行 lemma 证明。",
    )
    _add_check_arguments(check_parser)

    benchmark_parser = commands.add_parser(
        "benchmark",
        help="校验案例契约或运行分层端到端 benchmark",
    )
    benchmark_commands = benchmark_parser.add_subparsers(
        dest="benchmark_command",
        required=True,
    )
    validate_parser = benchmark_commands.add_parser(
        "validate",
        help="只校验 benchmark 案例结构与 oracle",
    )
    validate_parser.add_argument("cases", nargs="+", help="案例目录或 oracle.yaml 文件")
    run_parser = benchmark_commands.add_parser(
        "run",
        help="运行语法/良构、隐藏可达性、安全性质和语义契约四个 stage",
    )
    _add_benchmark_run_arguments(run_parser)
    serve_parser = benchmark_commands.add_parser(
        "serve",
        help="启动供 Benchmark Console 使用的受限 HTTP API",
    )
    _add_benchmark_serve_arguments(serve_parser)
    doctor_parser = benchmark_commands.add_parser("doctor", help="probe deployment readiness without model calls or proofs")
    _add_benchmark_doctor_arguments(doctor_parser)

    refinement_parser = commands.add_parser(
        "refinement",
        help="管理并调用论文的 Tamarin 到 I/O specification refinement artifact",
    )
    refinement_commands = refinement_parser.add_subparsers(
        dest="refinement_command",
        required=True,
    )
    refinement_fetch = refinement_commands.add_parser(
        "fetch",
        help="从固定 Zenodo 版本下载并校验上游 artifact",
    )
    refinement_fetch.add_argument(
        "--artifact-root",
        default="third_party/protocol-verification-refinement/upstream",
    )
    refinement_fetch.add_argument(
        "--component",
        action="append",
        choices=("specification-generator", "dh"),
        help="要下载的组件，可重复；默认只下载 specification-generator",
    )
    refinement_fetch.add_argument("--force", action="store_true", help="替换校验失败的已有组件")

    refinement_status = refinement_commands.add_parser(
        "status",
        help="重新计算本地 artifact 内容哈希并报告状态",
    )
    refinement_status.add_argument(
        "--artifact-root",
        default="third_party/protocol-verification-refinement/upstream",
    )

    refinement_profile = refinement_commands.add_parser(
        "profile",
        help="输出固定 Tamigloo profile；可选检查一个 .spthy 模型",
    )
    refinement_profile.add_argument(
        "model",
        nargs="?",
        help="可选的 Tamarin .spthy 文件；省略时只输出 machine-readable profile",
    )

    for name, help_text in (
        ("prepare", "为已验证的 .spthy 模型生成 Tamigloo 配置和哈希绑定"),
        ("generate", "准备任务并执行上游 I/O specification generator"),
    ):
        job_parser = refinement_commands.add_parser(name, help=help_text)
        job_parser.add_argument("model", help="输入 Tamarin .spthy 文件")
        job_parser.add_argument("--output-dir", required=True, help="任务、配置和生成结果目录")
        job_parser.add_argument("--module", required=True, help="生成代码使用的模块名（不能含空白）")
        job_parser.add_argument("--verifier", choices=("gobra", "verifast"), default="gobra")
        job_parser.add_argument("--gobra-jar")
        job_parser.add_argument("--make-go-mod", action="store_true")
        job_parser.add_argument("--triggers", default="Lhs")
        if name == "generate":
            job_parser.add_argument(
                "--artifact-root",
                default="third_party/protocol-verification-refinement/upstream",
            )
            job_parser.add_argument("--stack", default="stack", help="Haskell Stack 可执行文件")
            job_parser.add_argument("--timeout", type=float, default=1800.0)
            job_parser.add_argument(
                "--allow-profile-mismatch",
                action="store_true",
                help="仍交给上游解析不满足 structural preflight 的模型",
            )
    return parser


def _run_check(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        print("错误：--timeout 必须大于 0。", file=sys.stderr)
        return 2
    if args.jobs <= 0:
        print("错误：--jobs 必须大于 0。", file=sys.stderr)
        return 2

    try:
        tamarin = resolve_tamarin_binary(args.tamarin)
        files = discover_spthy_files(
            args.inputs,
            recursive=not args.non_recursive,
            all_spthy=args.all_spthy,
            entry_name=args.entry_name,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    if not files:
        print("错误：没有发现 .spthy 文件。", file=sys.stderr)
        return 2

    config = CheckConfig(
        tamarin=tamarin,
        timeout_seconds=args.timeout,
        extra_args=tuple(args.extra_arg),
    )
    version = get_tamarin_version(tamarin)
    print(f"Tamarin: {version}")
    print(f"文件数: {len(files)}")

    results = evaluate(files, config, jobs=args.jobs)
    summary = summarize(results)
    write_reports(
        args.output_dir,
        results,
        summary,
        tamarin_version=version,
        config=config,
        write_logs=not args.no_logs,
    )

    for result in results:
        mark = "PASS" if result.status == CheckStatus.PASSED.value else "FAIL"
        if result.is_unknown:
            mark = "UNKN"
        print(f"[{mark}] {result.status:20s} {Path(result.path)}")

    print("\n汇总")
    print(f"  总文件:                 {summary.total_files}")
    print(f"  可评分文件:             {summary.scorable_files}")
    print(f"  未知/基础设施失败:      {summary.unknown_files}")
    print(f"  语法通过:               {summary.parse_passed}")
    print(f"  良构通过:               {summary.wellformed_passed}")
    print(f"  PR（全部输入）:         {_percentage(summary.pr)}")
    print(f"  PR（仅可评分）:         {_percentage(summary.pr_scorable)}")
    print(f"  WFR（全部输入）:        {_percentage(summary.wfr_overall)}")
    print(f"  WFR（仅可评分）:        {_percentage(summary.wfr_scorable)}")
    print(f"  WFR（条件于已解析）:    {_percentage(summary.wfr_given_parse)}")
    print(f"  SSR:                    {_percentage(summary.ssr)}")
    print(f"报告目录: {Path(args.output_dir).resolve()}")

    if args.fail_on_unknown and summary.unknown_files:
        return 2
    if args.fail_on_invalid and (summary.parse_errors or summary.wellformed_errors):
        return 1
    return 0


def _load_benchmark_cases(inputs: list[str]) -> list:
    try:
        return load_cases(inputs)
    except CaseValidationError as exc:
        print("案例契约校验失败：", file=sys.stderr)
        for error in exc.errors:
            print(f"  - {error}", file=sys.stderr)
        raise


def _run_benchmark_validate(args: argparse.Namespace) -> int:
    try:
        cases = _load_benchmark_cases(args.cases)
    except CaseValidationError:
        return 2
    print(f"案例契约有效：{len(cases)} 个")
    for case in cases:
        print(
            f"[OK] {case.case_id}: model={case.reference_model.name}, "
            f"reachability={len(case.reachability_obligations)}, "
            f"properties={len(case.property_obligations)}, "
            f"semantic={len(case.semantic_constraints)}, "
            f"variants={len(case.variants)}"
        )
    return 0


def _run_benchmark(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        print("错误：--timeout 必须大于 0。", file=sys.stderr)
        return 2
    if args.jobs <= 0:
        print("错误：--jobs 必须大于 0。", file=sys.stderr)
        return 2
    if args.max_output_chars <= 0:
        print("错误：--max-output-chars 必须大于 0。", file=sys.stderr)
        return 2
    try:
        cases = _load_benchmark_cases(args.cases)
        if args.include_variants and args.candidates:
            raise ValueError("--include-variants 不能与 --candidates 同时使用")
        if args.include_variants:
            cases = expand_case_variants(cases)
        tamarin = resolve_tamarin_binary(args.tamarin)
        pipeline = BenchmarkPipeline(
            [
                SyntaxWellformedStage(
                    CheckConfig(
                        tamarin=tamarin,
                        timeout_seconds=args.timeout,
                        extra_args=tuple(args.extra_arg),
                        max_output_chars=args.max_output_chars,
                    )
                ),
                ExecutabilityStage(
                    ProofConfig(
                        tamarin=tamarin,
                        timeout_seconds=args.timeout,
                        extra_args=tuple(args.extra_arg),
                        max_output_chars=args.max_output_chars,
                    )
                ),
                PropertyVerificationStage(
                    ProofConfig(
                        tamarin=tamarin,
                        timeout_seconds=args.timeout,
                        extra_args=tuple(args.extra_arg),
                        max_output_chars=args.max_output_chars,
                    )
                ),
                SemanticFidelityStage(),
            ]
        )
        results = pipeline.run(
            cases,
            candidates_dir=args.candidates,
            jobs=args.jobs,
        )
    except (CaseValidationError, FileNotFoundError, ValueError) as exc:
        if not isinstance(exc, CaseValidationError):
            print(f"错误：{exc}", file=sys.stderr)
        return 2

    toolchain = collect_toolchain_fingerprint(tamarin)
    version = str(toolchain["tamarin_version_full"]).splitlines()[0]
    summary = summarize_run(results)
    write_run_reports(
        args.output_dir,
        results,
        summary,
        toolchain=toolchain,
        timeout_seconds=args.timeout,
        extra_args=args.extra_arg,
        candidates_dir=args.candidates,
        write_logs=not args.no_logs,
    )

    print(f"Tamarin: {version}")
    print(f"案例数: {len(results)}")
    for result in results:
        stages = ", ".join(
            f"{stage.name}={stage.observed_status}" for stage in result.stages
        )
        print(f"[{result.overall_outcome.upper():7s}] {result.case_id}: {stages}")

    print("\n端到端汇总")
    print(f"  通过案例:               {summary.passed_cases}/{summary.total_cases}")
    print(
        f"  参考模型通过:           "
        f"{summary.reference_passed}/{summary.reference_cases}"
    )
    if summary.variant_cases:
        print(
            f"  漏洞变体识别:           "
            f"{summary.variant_passed}/{summary.variant_cases}"
        )
    print(f"  语法通过率 PR:          {_percentage(summary.pr)}")
    print(f"  良构通过率 WFR:         {_percentage(summary.wfr)}")
    print(f"  可执行率 ER:            {_percentage(summary.er)}")
    print(
        f"  可达性 obligations:     "
        f"{summary.reachability_verified}/{summary.reachability_total}"
    )
    print(f"  性质结果准确率 VRA:     {_percentage(summary.vra)}")
    print(f"  正向证明成功率 PSR:     {_percentage(summary.psr)}")
    print(f"  攻击发现率 ADR:         {_percentage(summary.adr)}")
    print(f"  语义契约得分 SC:        {_percentage(summary.sc)}")
    print(
        f"  性质 oracle 匹配:       "
        f"{summary.property_correct}/{summary.property_total}"
    )
    print(
        f"  语义约束匹配:           "
        f"{summary.semantic_correct}/{summary.semantic_total}"
    )
    print(f"  全链通过率:             {_percentage(summary.pipeline_pass_rate)}")
    print(f"  第二层跳过:             {summary.executability_skipped}")
    print(f"  未知案例:               {summary.unknown_cases}")
    print(f"报告目录: {Path(args.output_dir).resolve()}")

    if args.fail_on_unknown and summary.unknown_cases:
        return 2
    if args.fail_on_case_failure and summary.failed_cases:
        return 1
    return 0


def _run_benchmark_serve(args: argparse.Namespace) -> int:
    if not 1 <= args.port <= 65535:
        print("错误：--port 必须在 1 到 65535 之间。", file=sys.stderr)
        return 2

    repository_root = Path(args.repository_root).resolve()
    cases_path = Path(args.cases)
    if not cases_path.is_absolute():
        cases_path = repository_root / cases_path
    artifacts_dir = Path(args.artifacts_dir)
    if not artifacts_dir.is_absolute():
        artifacts_dir = repository_root / artifacts_dir

    from .benchmark.server import (
        allowed_origins_from_environment,
        serve_benchmark_api,
    )

    try:
        serve_benchmark_api(
            host=args.host,
            port=args.port,
            repository_root=repository_root,
            cases_path=cases_path,
            artifacts_root=artifacts_dir,
            tamarin=args.tamarin,
            allowed_origins=allowed_origins_from_environment(args.allowed_origin),
        )
    except (OSError, ValueError) as exc:
        print(f"错误：Benchmark API 启动失败：{exc}", file=sys.stderr)
        return 2
    return 0


def _run_benchmark_doctor(args: argparse.Namespace) -> int:
    from .benchmark.doctor import deployment_doctor, render_doctor
    from .benchmark.server import allowed_origins_from_environment

    root = Path(args.repository_root).resolve()
    cases = Path(args.cases); cases = cases if cases.is_absolute() else root / cases
    artifacts = Path(args.artifacts_dir); artifacts = artifacts if artifacts.is_absolute() else root / artifacts
    report = deployment_doctor(
        repository_root=root, cases_path=cases, artifacts_root=artifacts,
        tamarin=args.tamarin, host=args.host, port=args.port,
        allowed_origins=allowed_origins_from_environment(args.allowed_origin),
    )
    print(render_doctor(report, as_json=args.as_json))
    return int(report["exit_code"])


def _run_refinement(args: argparse.Namespace) -> int:
    from .refinement import (
        ArtifactError,
        artifact_status,
        fetch_artifact,
        inspect_tamigloo_profile,
        prepare_io_spec_job,
        run_io_spec_generator,
        tamigloo_refinement_profile,
    )

    try:
        if args.refinement_command == "fetch":
            report = fetch_artifact(
                args.artifact_root,
                components=tuple(args.component or ("specification-generator",)),
                force=args.force,
            )
        elif args.refinement_command == "status":
            report = artifact_status(args.artifact_root)
        elif args.refinement_command == "profile":
            if args.model:
                model = Path(args.model).resolve()
                if not model.is_file() or model.suffix.lower() != ".spthy":
                    raise ValueError(f"model must be an existing .spthy file: {model}")
                report = inspect_tamigloo_profile(model.read_text(encoding="utf-8"))
            else:
                report = tamigloo_refinement_profile()
        elif args.refinement_command in {"prepare", "generate"}:
            report = prepare_io_spec_job(
                args.model,
                args.output_dir,
                module=args.module,
                verifier=args.verifier,
                gobra_jar=args.gobra_jar,
                make_go_mod=args.make_go_mod,
                triggers=args.triggers,
            )
            if args.refinement_command == "generate":
                report = run_io_spec_generator(
                    args.artifact_root,
                    report,
                    stack=args.stack,
                    timeout_seconds=args.timeout,
                    allow_profile_mismatch=args.allow_profile_mismatch,
                )
        else:  # pragma: no cover - argparse constrains this value
            raise AssertionError(f"unsupported refinement command: {args.refinement_command}")
    except (ArtifactError, OSError, ValueError) as exc:
        print(f"错误：refinement 操作失败：{exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report.get("ok", report.get("passed", True)) else 2


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "check":
        return _run_check(args)
    if args.command == "benchmark":
        if args.benchmark_command == "validate":
            return _run_benchmark_validate(args)
        if args.benchmark_command == "run":
            return _run_benchmark(args)
        if args.benchmark_command == "serve":
            return _run_benchmark_serve(args)
        if args.benchmark_command == "doctor":
            return _run_benchmark_doctor(args)
    if args.command == "refinement":
        return _run_refinement(args)
    raise AssertionError(f"unsupported command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
