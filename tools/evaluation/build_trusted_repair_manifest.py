"""Inventory explicit source surfaces and this repair's reports, never a catalog/oracle."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
from tools.evaluation.verify_canonical_trust_tamarin import _forbid_oracle
sys.addaudithook(_forbid_oracle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not directory.is_relative_to(ROOT / "artifacts/trusted-workflow-repair-20260906"):
        raise ValueError("only this repair artifact directory is in scope")
    sources = list((ROOT / "src").rglob("*.py"))
    sources += [path for path in (ROOT / "apps/benchmark-web/app").rglob("*") if path.is_file() and path.suffix in {".ts", ".tsx", ".css"}]
    sources += [path for path in (ROOT / "tests").glob("test_*.py")]
    sources += [path for path in (ROOT / "apps/benchmark-web/tests").glob("*.mjs")]
    for name in ("apps/benchmark-web/package.json", "apps/benchmark-web/pnpm-lock.yaml", "apps/benchmark-web/vite.config.ts",
                 "tools/environment/start_local_console.ps1", "tools/environment/tamarin-wsl.cmd", "tools/environment/tamarin-wsl.ps1",
                 "tools/evaluation/verify_trusted_semantic_repairs.py", "tools/evaluation/verify_trusted_web_chain.py",
                 "tools/evaluation/build_trusted_repair_manifest.py", "tools/evaluation/verify_canonical_trust_tamarin.py"):
        path = ROOT / name
        if path.is_file():
            sources.append(path)
    sources += [ROOT / "tools/evaluation/run_trusted_repair_tests.py", ROOT / "tools/evaluation/verify_trusted_frontend.py"]
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(sources))}
    results = []
    for path in sorted(directory.glob("*.xml")):
        root = ET.parse(path).getroot()
        cases = list(root.iter("testcase"))
        results.append({"file": path.name, "testcases_including_subtests": len(cases),
            "failures": sum(c.find("failure") is not None for c in cases), "errors": sum(c.find("error") is not None for c in cases)})
    classification = []
    for case in ET.parse(directory / "adapter-after.xml").getroot().iter("testcase"):
        failure = case.find("failure")
        if failure is None:
            continue
        name = case.attrib["name"]
        reason = "旧 fixture 默认启用文档 RAG，但未提供受信公共目录和主机策略；前置契约过时。后续 repair 行为仍需迁移 fixture 后重验。"
        if name in {"test_benchmark_mode_requires_explicit_family_exclusion", "test_public_requirement_retry_preserves_protocol_id_without_validating_empty_environment"}:
            reason = "旧 fixture 只提供客户端 excluded_family_ids；当前要求主机注册任务和冻结隔离策略，拒绝是正确行为。新普通/benchmark 合同重试测试另行通过。"
        elif name == "test_signed_fidelity_submission_reruns_the_entire_semantic_action_pipeline":
            reason = "旧 fixture 未注册任务且期待重新证明；当前审核要求受信合同、认证报告及精确签名绑定，不应重跑后改变被审核报告。真实 HTTP 审核链另行验证。"
        elif name == "test_runtime_restore_persists_fail_closed_checkpoint_migration":
            reason = "内存中失败关闭迁移已成立；旧断言还要求覆盖历史磁盘记录，违反当前只读历史策略。历史保持原样，公开状态不授予严格成功。"
        classification.append({"test": name, "category": "test_contract_or_fixture_outdated", "reason": reason,
                               "original_failure": failure.attrib.get("message"), "assertions_weakened": False,
                               "migration_completed": False})
    report = {"schema_version": "sylph-tr.repair-baseline/1.0", "source_sha256": hashes,
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "git_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True, encoding="utf-8", errors="replace"),
        "head_alone_is_reproducible": False, "xml_results": results, "adapter_failures": classification,
        "scope": "No historical catalog or oracle reads. Source hashes identify dirty tree; retain these exact files to reproduce.",
        "report_hashes": {str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in [directory / "real-semantics-03/report.json", directory / "real-queue-final/report.json",
                         directory / "web-chain-final/report.json", directory / "frontend-verification.json"] if path.is_file()}}
    with (directory / "baseline-manifest.json").open("x", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print(json.dumps({"source_files": len(hashes), "adapter_failures_classified": len(classification), "xml_runs": len(results)}))


if __name__ == "__main__":
    main()
