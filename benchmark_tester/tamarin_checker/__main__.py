"""Command-line interface for the Tamarin benchmark tester."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .checker import (
    CheckConfig,
    CheckStatus,
    discover_spthy_files,
    evaluate,
    get_tamarin_version,
    resolve_tamarin_binary,
    summarize,
    write_reports,
)


def _percentage(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.2f}%"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tamarin_checker",
        description="批量检测 Tamarin .spthy 的语法通过率（PR）和良构率（WFR）。",
    )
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
        help="目录中存在 main.spthy 时仍检测所有模块片段；默认只检测入口文件",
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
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
    print(f"  总文件:              {summary.total_files}")
    print(f"  可评分文件:          {summary.scorable_files}")
    print(f"  未知/基础设施失败:   {summary.unknown_files}")
    print(f"  语法通过:            {summary.parse_passed}")
    print(f"  良构通过:            {summary.wellformed_passed}")
    print(f"  PR:                  {_percentage(summary.pr)}")
    print(f"  WFR（全体可评分）:   {_percentage(summary.wfr_overall)}")
    print(f"  WFR（条件于已解析）: {_percentage(summary.wfr_given_parse)}")
    print(f"  SSR:                 {_percentage(summary.ssr)}")
    print(f"报告目录: {Path(args.output_dir).resolve()}")

    if args.fail_on_unknown and summary.unknown_files:
        return 2
    if args.fail_on_invalid and (summary.parse_errors or summary.wellformed_errors):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
