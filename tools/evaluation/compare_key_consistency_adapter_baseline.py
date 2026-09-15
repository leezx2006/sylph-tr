"""Isolated before/after adapter regression; never edits the working tree.

The before image reverses ONLY this task's three compiler edits, in memory.
All earlier uncommitted user changes remain present in both test processes.
This is diagnostic instrumentation, not a production compatibility mode.
"""
from __future__ import annotations

import hashlib
import importlib.abc
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from uuid import uuid4
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("baseline reconstruction is ambiguous; refusing to run")
    return source.replace(old, new, 1)


def before_sources():
    result = {}
    name = "sylph_tr.generation.semantic_action_plan"
    source = (ROOT / "src/sylph_tr/generation/semantic_action_plan.py").read_text(encoding="utf-8")
    source = replace_once(source,
        'if kind in {"injective_agreement", "noninjective_agreement", "session_key_consistency"} and (',
        'if kind in {"injective_agreement", "noninjective_agreement"} and (')
    start, end = source.index('        if kind == "session_key_consistency" and any('), source.index('        if kind == "secrecy" and secret is None:')
    source = source[:start] + source[end:]
    source = replace_once(source,
        'if kind not in {"injective_agreement", "noninjective_agreement", "session_key_consistency"}:\n                raise SemanticActionError("requirement.agreement_correspondence", path, "only authentication or key agreement supports explicit local-field correspondence")',
        'if kind not in {"injective_agreement", "noninjective_agreement"}:\n                raise SemanticActionError("requirement.agreement_correspondence", path, "only authentication agreement supports explicit local-field correspondence")')
    source = replace_once(source,
        'elif kind in {"injective_agreement", "noninjective_agreement", "session_key_consistency"} and events[running]["arguments"] != events[commit]["arguments"]:',
        'elif kind in {"injective_agreement", "noninjective_agreement"} and events[running]["arguments"] != events[commit]["arguments"]:')
    result[name] = source
    name = "sylph_tr.generation.protocol_dsl"
    source = (ROOT / "src/sylph_tr/generation/protocol_dsl.py").read_text(encoding="utf-8")
    start, end = source.index('def _validate_session_key_property('), source.index('def validate_protocol_dsl(')
    source = source[:start] + source[end:]
    source = replace_once(source,
        '        if prop.get("kind") == "session_key_consistency":\n            _validate_session_key_property(\n                prop, action_signatures, path=f"security_properties[{index}]", issues=issues,\n            )\n', '')
    start, end = source.index('            # For session_key_consistency, validation requires fully paired'), source.index('            formula = compile_event_relation_formula(')
    source = source[:start] + source[end:]
    result[name] = source
    name = "sylph_tr.generation.requirement_semantic_plan"
    source = (ROOT / "src/sylph_tr/generation/requirement_semantic_plan.py").read_text(encoding="utf-8")
    result[name] = replace_once(source,
        'if (kind not in {"injective_agreement", "noninjective_agreement", "session_key_consistency"}',
        'if (kind not in {"injective_agreement", "noninjective_agreement"}')
    return result


def child(mode, output):
    if mode == "before":
        sources = before_sources()

        class Loader(importlib.abc.Loader):
            def create_module(self, spec):
                return None

            def exec_module(self, module):
                path = ROOT / "src" / (module.__name__.replace(".", "/") + ".py")
                module.__file__ = str(path)
                exec(compile(sources[module.__name__], str(path), "exec"), module.__dict__)

        class Finder(importlib.abc.MetaPathFinder):
            def find_spec(self, fullname, path=None, target=None):
                if fullname in sources:
                    return importlib.util.spec_from_loader(fullname, Loader())
                return None

        sys.meta_path.insert(0, Finder())
        with (output / "before-source-identities.json").open("x", encoding="utf-8") as handle:
            json.dump({name: hashlib.sha256(source.encode()).hexdigest() for name, source in sources.items()}, handle, indent=2)
    import pytest
    return pytest.main(["tests/integration/test_semantic_action_server_adapter.py", "-q", "--tb=short",
                        f"--junitxml={output / (mode + '.xml')}"])


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        return child(sys.argv[2], Path(sys.argv[3]))
    output = ROOT / "artifacts/key-consistency-fix-20260905" / ("adapter-baseline-" + uuid4().hex[:8])
    output.mkdir(parents=True, exist_ok=False)
    summaries = {}
    for mode in ("before", "after"):
        print(f"{mode}: running isolated adapter tests; output={output}", flush=True)
        with (output / (mode + ".log")).open("x", encoding="utf-8") as handle:
            completed = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--child", mode, str(output)],
                                       cwd=ROOT, stdout=handle, stderr=subprocess.STDOUT, timeout=180)
        tree = ET.parse(output / (mode + ".xml"))
        failures = {}
        for case in tree.findall(".//testcase"):
            failure = case.find("failure")
            if failure is not None:
                failures[case.attrib["name"]] = failure.attrib.get("message")
        summaries[mode] = {"exit_code": completed.returncode, "failures": failures,
                           "tests": tree.find("testsuite").attrib["tests"]}
        print(f"{mode}: failures={len(failures)} exit={completed.returncode}", flush=True)
    summaries["same_failure_names"] = set(summaries["before"]["failures"]) == set(summaries["after"]["failures"])
    summaries["same_failure_messages"] = summaries["before"]["failures"] == summaries["after"]["failures"]
    with (output / "comparison.json").open("x", encoding="utf-8") as handle:
        json.dump(summaries, handle, ensure_ascii=False, indent=2)
    print(json.dumps({"output": str(output), "same_failure_names": summaries["same_failure_names"],
                      "same_failure_messages": summaries["same_failure_messages"]}), flush=True)
    return 0 if summaries["same_failure_names"] and summaries["same_failure_messages"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
