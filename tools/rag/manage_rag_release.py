"""Create, verify or atomically select a local RAG release; no service restart."""
import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.deployment import create_release, load_release


def _is_pointer_line(line):
    return line.lstrip("\ufeff \t").partition("=")[0].strip() == "SYLPH_TR_RAG_RELEASE"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "verify", "activate", "rollback"))
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--vector-store", type=Path)
    parser.add_argument("--public-snapshot", type=Path)
    parser.add_argument("--model-cache", type=Path)
    parser.add_argument("--recovered-manifest", type=Path)
    parser.add_argument("--environment-file", type=Path, default=ROOT / ".env")
    args = parser.parse_args()
    if args.action == "create":
        if not all((args.vector_store, args.public_snapshot, args.model_cache)):
            parser.error("create requires vector store, public snapshot and model cache")
        manifest = create_release(ROOT, vector_store=args.vector_store.resolve(), public_snapshot=args.public_snapshot.resolve(),
            model_cache=args.model_cache.resolve(), output=args.release.resolve(),
            recovered_manifest=args.recovered_manifest.resolve() if args.recovered_manifest else None)
        print(json.dumps({"release_sha256": manifest["release_sha256"], "release": str(args.release.resolve())}))
        return 0
    # Rollback validates its destination even when the outgoing release is
    # corrupt. It need not load that corrupt cohort to restore a good pointer.
    release = None if args.action == "rollback" else load_release(ROOT, filename=str(args.release.resolve()))
    selected_pointer = None
    if args.action in {"activate", "rollback"}:
        # Only the non-secret pointer changes; all other .env bytes are kept.
        env = args.environment_file.resolve()
        if not env.is_relative_to(ROOT):
            raise ValueError("environment file must stay in the repository")
        with env.open(encoding="utf-8", newline="") if env.exists() else nullcontext(None) as stream:
            raw = stream.read() if stream else ""
        lines = raw.splitlines(keepends=True)
        newline = "\r\n" if "\r\n" in raw else "\n"
        setting = "SYLPH_TR_RAG_RELEASE=" + str(args.release.resolve()).replace("\\", "/") + newline
        backup_id = hashlib.sha256((str(env) + "\n" + str(args.release.resolve())).encode()).hexdigest()[:16]
        backup = args.release.resolve().parent / f"previous-rag-pointer-{backup_id}.json"
        backup_record = None
        if args.action == "rollback":
            backup_record = json.loads(backup.read_text(encoding="utf-8"))
            previous = backup_record["previous_setting"]
            setting = backup_record.get("previous_line", previous + newline if previous else "")
            if previous:
                previous_value = previous.split("=", 1)[1].strip().strip("\"'")
                if previous_value:
                    load_release(ROOT, filename=previous_value)
        old = [line for line in lines if _is_pointer_line(line)]
        if len(old) > 1:
            raise ValueError("ambiguous duplicate RAG release settings; pointer was not changed")
        updated = [setting if _is_pointer_line(line) else line for line in lines]
        if not old:
            if updated and not updated[-1].endswith(("\n", "\r")):
                updated[-1] += newline
            updated.append(setting)
        if args.action == "activate" and not backup.exists():
            backup.write_text(json.dumps({"previous_setting": old[0].strip() if old else None,
                "previous_line": old[0] if old else "",
                "inserted_separator": bool(not old and raw and not raw.endswith(("\n", "\r"))),
                "original_sha256": hashlib.sha256(raw.encode()).hexdigest()}), encoding="utf-8")
        result = "".join(updated)
        if backup_record and backup_record.get("inserted_separator") and result.endswith(newline):
            without_separator = result[:-len(newline)]
            if hashlib.sha256(without_separator.encode()).hexdigest() == backup_record.get("original_sha256"):
                result = without_separator
        temporary = env.with_name(".env.rag-next")
        temporary.write_text(result, encoding="utf-8", newline="")
        os.replace(temporary, env)
        selected_pointer = setting.partition("=")[2].strip().strip("\"'") or None
    print(json.dumps({"release_sha256": release["release_sha256"] if release else None, "verified": True, "action": args.action,
                      "selected_release_pointer": selected_pointer,
                      "restart_required_for_loaded_runtime": args.action != "verify"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
