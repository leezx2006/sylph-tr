"""Pre-install identity check, compatible with Ubuntu 22.04's Python 3.10."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(data)
    return h.hexdigest()


def verify(root=ROOT):
    manifest = json.loads((root / "BUNDLE-MANIFEST.json").read_text(encoding="utf8"))
    if manifest.get("profile") != "no-lora":
        raise ValueError("This entry requires a no-lora bundle")
    seen = set()
    for row in manifest["files"]:
        name = row["path"]
        if not name or name.startswith("/") or "\\" in name or ":" in name or any(
                p in ("", ".", "..") for p in name.split("/")) or name in seen:
            raise ValueError("Unsafe or duplicate manifest path")
        seen.add(name)
        path = root / name
        current = path
        while current != root:
            if current.is_symlink():
                raise ValueError("Linked bundle member: " + name)
            current = current.parent
        if not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("Escaping bundle member")
        if path.stat().st_size != row["bytes"] or digest(path) != row["sha256"]:
            raise ValueError("Bundle byte identity mismatch: " + name)
        if row.get("group") in ("base_model", "v7_release") or name.startswith(".local/lora/"):
            raise ValueError("LoRA runtime asset present in no-lora bundle")
    result = {"verified": True, "files": len(seen), "profile": "no-lora",
              "model_calls": 0, "proof_or_acceptance_authority": False}
    print(json.dumps(result))
    return result


if __name__ == "__main__":
    try:
        verify()
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2)
