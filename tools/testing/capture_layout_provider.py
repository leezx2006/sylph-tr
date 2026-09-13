"""Offline actual request capture with fixed provider responses; no LLM call."""
import argparse
from itertools import count
import json
from pathlib import Path
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("refusing to overwrite prior capture")
    sys.path[:0] = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests")]
    from tools.maintenance.check_repository_layout import no_hidden_oracle
    sys.addaudithook(no_hidden_oracle)
    from sylph_tr.runtime.api import server
    from sylph_tr.runtime.workflow import runtime_semantic_admission
    identities = count(1)
    runtime_semantic_admission.uuid = SimpleNamespace(uuid4=lambda: SimpleNamespace(hex=f"{next(identities):024x}" + "0" * 8))
    original = server.BenchmarkApiRuntime._call_generation_chat
    calls = []
    def capture(self, **kwargs):
        calls.append(json.loads(json.dumps(kwargs, ensure_ascii=False)))
        return original(self, **kwargs)
    server.BenchmarkApiRuntime._call_generation_chat = capture
    import pytest
    code = pytest.main(["tests/integration/test_sketch_guidance_delivery.py", "-k", "actual_http_payload", "-q", "--tb=short"])
    report = {"external_response": "fixed test double; zero paid calls", "pytest_exit": code, "requests": calls}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
    same = None
    if args.compare:
        prior = json.loads(args.compare.read_text(encoding="utf-8"))
        same = calls == prior["requests"]
    print(json.dumps({"requests": len(calls), "all_requests_identical_to_prior": same, "pytest_exit": code}))
    return code or (1 if same is False else 0)


if __name__ == "__main__":
    raise SystemExit(main())
