from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from sylph_tr.training import AdapterSmokeModel, build_manifest, export_preference_rows, export_sft_rows, validate_dataset


ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=ROOT / "data" / "training" / "smoke.jsonl")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "artifacts" / "training-smoke")
    parser.add_argument("--steps", type=int, default=50)
    args = parser.parse_args()
    rows = [json.loads(line) for line in args.data.read_text(encoding="utf-8").splitlines() if line.strip()]
    validation = validate_dataset(rows)
    if not validation["passed"]:
        raise SystemExit(json.dumps(validation, ensure_ascii=False, indent=2))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifest = build_manifest(rows, validation)
    (args.output_dir / "dataset-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (args.output_dir / "sft.jsonl").write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in export_sft_rows(rows)), encoding="utf-8")
    (args.output_dir / "preference.jsonl").write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in export_preference_rows(rows)), encoding="utf-8")
    model = AdapterSmokeModel()
    probes = [{"id": row["id"], "expected": row["task"], "base": model.predict(json.dumps({"instruction": row["instruction"], "input": row["input"]}, sort_keys=True))} for row in rows if row["split"] == "train"]
    training = model.train(rows, steps=args.steps)
    checkpoint = model.save(args.output_dir / "adapter-smoke.json")
    reloaded = AdapterSmokeModel.load(args.output_dir / "adapter-smoke.json")
    for row, probe in zip((row for row in rows if row["split"] == "train"), probes):
        text = json.dumps({"instruction": row["instruction"], "input": row["input"]}, sort_keys=True)
        probe["adapter"] = reloaded.predict(text)
    report = {"schema_version": "1.0", "status": "smoke_completed_not_production_adapter",
        "evaluation_scope": "training_set_self_check_not_held_out_protocol_generation",
        "production_adapter_loaded": False,
        "input_dataset": {"path": str(args.data), "sha256": hashlib.sha256(args.data.read_bytes()).hexdigest()},
        "environment": {"runtime": "python-standard-library", "hardware": "cpu",
            "full_training_blocker": "production Transformer QLoRA training and adapter serving are not implemented; isolated licensed datasets and hardware/backend validation are required"},
        "training": training, "checkpoint": {"path": str(args.output_dir / "adapter-smoke.json"), "sha256": checkpoint["adapter_sha256"], "reloaded": True}, "probes": probes, "base_accuracy": sum(row["base"] == row["expected"] for row in probes) / len(probes), "adapter_accuracy": sum(row["adapter"] == row["expected"] for row in probes) / len(probes)}
    (args.output_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
