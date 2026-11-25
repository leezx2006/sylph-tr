"""Freeze current dirty sources plus checked RAG/proof assets; exclude LoRA assets."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools/reproducibility"))
from release_support import inspect, confined_file, sha256_file, tree_digest
from tools.deployment.build_linux_bundle import archive_bundle, paper_assets, transient_index
from deploy.linux4090.install_toolchains import ARCHIVES

EXCLUDED = ("benchmarks/lora-v7/", ".local/lora/", ".venv-lora/")
TOKEN = re.compile(rb"\bsk-[A-Za-z0-9_-]{20,}\b")


def stage_bundle(stage: Path):
    if stage.exists():
        raise ValueError("Use a new staging directory; no previous delivery is overwritten")
    report = inspect(ROOT)
    errors = [r for r in report["errors"] if not transient_index(r.get("path", ""))]
    if errors:
        raise ValueError("Source preflight failed: " + json.dumps(errors))
    original = report["files"]
    report["files"] = [r for r in original if not r["path"].startswith(EXCLUDED) and not transient_index(r["path"])]
    report["profile_excluded_paths"] = [r["path"] for r in original if r not in report["files"]]
    report["file_count"] = len(report["files"])
    report["bytes"] = sum(r["bytes"] for r in report["files"])
    report["source_tree_sha256"] = tree_digest(report["files"])
    report["profile"] = "no-lora"
    stage.mkdir(parents=True)
    selected = {}

    def add(source, relative, group, expected=None):
        if relative in selected:
            if expected and selected[relative]["sha256"] != expected:
                raise ValueError("Conflicting source/asset identity")
            return
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        before = expected or sha256_file(source)
        shutil.copyfile(source, destination)
        if sha256_file(destination) != before or sha256_file(source) != before:
            raise ValueError("Input changed while copying: " + relative)
        if destination.stat().st_size <= 8 * 1024 * 1024 and TOKEN.search(destination.read_bytes()):
            raise ValueError("Credential-like string detected (contents withheld): " + relative)
        selected[relative] = {"path": relative, "sha256": before, "bytes": destination.stat().st_size, "group": group}

    for r in report["files"]:
        add(confined_file(ROOT, r["path"]), r["path"], "source", r["sha256"])
    release_name = ".local/rag-remediation-20261017/release-C-final.json"
    release = json.loads((ROOT / release_name).read_text(encoding="utf8"))
    for r in release["artifacts"].values():
        add(confined_file(ROOT, r["path"]), r["path"], "rag_seed", r["sha256"])
    add(ROOT / release_name, release_name, "rag_seed")
    seed, files = paper_assets(ROOT)
    for name, digest in files.items():
        add(confined_file(ROOT, name), name, "paper_rag", digest)
    for name, digest in ARCHIVES.items():
        add(ROOT / ".cache/toolchains" / name, ".local/deployment-toolchains/" + name, "proof_toolchain", digest)
    latest = ROOT / "artifacts/interpretation-selected-repair-20261020-235056/18协议自然语言解译-人工修正版.zip"
    add(latest, "handoff/18-protocols-review-only.zip", "review_only_material")

    def generated(relative, body):
        path = stage / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body, ensure_ascii=False, indent=2) + "\n", encoding="utf8", newline="\n")
        selected[relative] = {"path": relative, "bytes": path.stat().st_size,
                              "sha256": sha256_file(path), "group": "deployment_metadata"}

    generated("release-snapshot.json", report)
    generated(".local/deployment-rag/paper-seed.json", seed)
    manifest = {"schema_version": "sylph-tr.linux-deployment-bundle/1", "profile": "no-lora",
                "target": "Ubuntu 22.04/24.04 x86_64; NVIDIA optional for this CPU/API profile",
                "source_tree_sha256": report["source_tree_sha256"],
                "files": sorted(selected.values(), key=lambda r: r["path"]),
                "lora_weights_included": False, "lora_runtime_enabled": False,
                "credentials_copied": False, "target_installation_verified": False,
                "proof_or_acceptance_authority": False}
    (stage / "BUNDLE-MANIFEST.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                                               encoding="utf8", newline="\n")
    # Recheck the entire original selected source set after asset assembly.
    changed = [r["path"] for r in report["files"] if sha256_file(ROOT / r["path"]) != r["sha256"]]
    if changed:
        raise ValueError("Concurrent source changes require a new snapshot: " + json.dumps(changed))
    print(json.dumps({"stage": str(stage), "files": len(selected),
                      "bytes": sum(r["bytes"] for r in selected.values()),
                      "source_tree_sha256": report["source_tree_sha256"], "lora_assets": 0}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--archive-only", action="store_true")
    args = parser.parse_args()
    if not args.archive_only:
        stage_bundle(args.stage.resolve())
    if args.output:
        archive_bundle(args.stage.resolve(), args.output.resolve())
