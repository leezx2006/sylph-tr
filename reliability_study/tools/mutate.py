"""Create controlled semantic mutants from the minimal Tamarin seed model."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


MUTATIONS = {
    "plaintext_leak": (
        "Out(senc(m,k))",
        "Out(m)",
        "Remove encryption while keeping the secrecy lemma unchanged.",
    ),
    "long_term_key_leak": (
        "[ Out(senc(m,k)) ]",
        "[ Out(senc(m,k)), Out(k) ]",
        "Leak the encryption key on the public network.",
    ),
    "vacuous_secret_event": (
        "--[ Secret(m) ]->",
        "--[ SecretGenerated(m) ]->",
        "Disconnect the secrecy lemma from the event produced by the protocol.",
    ),
    "replay_state": (
        "[ Out(senc(m,k)) ]",
        "[ StI(I,R,k,m), Out(senc(m,k)) ]",
        "Reproduce the linear initiator state, enabling unbounded sends.",
    ),
    "missing_fresh_source": (
        "[ Fr(~k), Fr(~m) ]",
        "[ Fr(~k) ]",
        "Use a fresh variable without generating it.",
    ),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()

    original = args.seed.read_text(encoding="utf-8")
    args.out_dir.mkdir(parents=True, exist_ok=True)
    manifest = []
    for mutation_id, (needle, replacement, description) in MUTATIONS.items():
        if needle not in original:
            raise SystemExit(f"Mutation anchor not found for {mutation_id}: {needle}")
        output = original.replace(needle, replacement, 1)
        target = args.out_dir / f"{mutation_id}.spthy"
        target.write_text(output, encoding="utf-8")
        manifest.append({"id": mutation_id, "file": target.name, "description": description})

    manifest_path = args.manifest or args.out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"mutants": len(manifest), "out_dir": str(args.out_dir)}, indent=2))


if __name__ == "__main__":
    main()
