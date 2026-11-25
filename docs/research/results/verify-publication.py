"""Check report bytes and local links using a Git checkout or a downloaded source archive."""
import argparse
import hashlib
import json
import posixpath
import re
import subprocess
import sys
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlsplit


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MANIFEST = HERE / "SHA256SUMS.txt"
PREFIX = HERE.relative_to(ROOT).as_posix() + "/"
CATALOG = "docs/research/experiment-reports/"
CATALOG_MANIFEST = CATALOG + "manifest.json"
EXTRA = (
    "README.md",
    "docs/research/autosm18-three-experiments-zh.md",
    "benchmark/reproduction/evaluation/current_rag_ab/REPORT.md",
    "benchmarks/lora-v7/README.md",
    "benchmarks/lora-v7/evidence/original-record.md",
    CATALOG + "README.md",
    CATALOG + "AUDIT.md",
    CATALOG + "coverage.json",
    CATALOG_MANIFEST,
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def git_files(staged):
    if staged:
        data = git("ls-files", "-sz")
    else:
        data = git("ls-tree", "-rz", "HEAD")
    files = {}
    for line in data.split(b"\0"):
        if not line:
            continue
        meta, path = line.split(b"\t", 1)
        fields = meta.split()
        if fields[0] == b"160000":
            continue
        files[path.decode()] = (fields[1] if staged else fields[2]).decode()
    return files


def blobs(files, names):
    process = subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        for name in sorted(names):
            oid = files[name]
            process.stdin.write(oid.encode() + b"\n")
            process.stdin.flush()
            _, kind, length = process.stdout.readline().split()
            if kind != b"blob":
                raise ValueError(name)
            blob = process.stdout.read(int(length))
            if process.stdout.read(1) != b"\n":
                raise ValueError(name)
            yield name, blob
    finally:
        process.stdin.close()
        process.stdout.close()
        if process.wait():
            raise RuntimeError("Git blob reader failed")


def local_links(text):
    text = re.sub(r"(?ms)^\s*```.*?^\s*```[^\n]*", "", text)
    pattern = r'!?\[[^\]\n]*\]\((<[^>]+>|[^)\s]+)\)|(?:href|src)\s*=\s*["\']([^"\']+)["\']'
    for m in re.finditer(pattern, text):
        ref = unescape(next(x for x in m.groups() if x)).strip("<>")
        if ref.startswith(("#", "//")):
            continue
        u = urlsplit(ref)
        if not u.scheme and u.path:
            yield unquote(u.path).replace("\\", "/")


def check_catalog(data, paths, read_files):
    catalog = json.loads(data)
    expected = {}
    for record in catalog["records"]:
        name, digest = record["path"], record["sha256"]
        if name in expected and expected[name] != digest:
            raise ValueError(f"Conflicting catalog entries for {name}")
        expected[name] = digest
    if len(catalog["records"]) != catalog["counts"]["source_records"] or len(expected) != catalog["counts"]["distinct_paths"]:
        raise ValueError("Report counts differ from the declared catalog.")
    missing = set(expected) - paths
    if missing:
        raise ValueError(f"Missing catalog files: {sorted(missing)}")
    for name, content in read_files(expected):
        if hashlib.sha256(content).hexdigest() != expected[name]:
            raise ValueError(f"Catalog checksum mismatch: {name}")
    return len(catalog["records"]), len(expected)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write-staged", action="store_true", help="prepare a manifest from staged Git blobs")
    args = ap.parse_args()
    in_git = (ROOT / ".git").exists()
    if args.write_staged and not in_git:
        raise SystemExit("The publication index is required to write a manifest.")
    if in_git:
        files = git_files(args.write_staged)
        names = {name for name in files if name.startswith((PREFIX, CATALOG + "catalog/")) or name in EXTRA}
    else:
        names = {k.relative_to(ROOT).as_posix() for k in HERE.rglob("*") if k.is_file()
                 and "__pycache__" not in k.parts} | set(EXTRA)
        names.update(k.relative_to(ROOT).as_posix() for k in (ROOT / CATALOG / "catalog").glob("*.md"))
        files = {}
    names.discard(MANIFEST.relative_to(ROOT).as_posix())
    if in_git:
        def read_files(selected):
            return blobs(files, selected)
    else:
        def read_files(selected):
            return ((n, (ROOT/n).read_bytes()) for n in sorted(selected))
    paths = set(files) if in_git else {
        n.relative_to(ROOT).as_posix() for n in ROOT.rglob("*") if n.is_file()
    }
    paths.add(MANIFEST.relative_to(ROOT).as_posix())
    dirs = {p.as_posix() for n in paths for p in Path(n).parents}
    sums, bad, link_count = {}, [], 0
    for name, data in read_files(names):
        sums[name] = hashlib.sha256(data).hexdigest()
        if name == CATALOG_MANIFEST:
            catalog_bytes = data
        if name.startswith((PREFIX, CATALOG)) and name.endswith(".md"):
            for rel in local_links(data.decode("utf-8-sig")):
                dest = posixpath.normpath(posixpath.join(posixpath.dirname(name),rel))
                if dest not in paths and dest not in dirs:
                    bad.append((name,rel))
                link_count += 1
    if bad:
        for name, rel in bad[:40]:
            print(f"{name} -> {rel}", file=sys.stderr)
        raise SystemExit(f"{len(bad)} unresolved relative report links.")
    records, documents = check_catalog(catalog_bytes, paths, read_files)
    if args.write_staged:
        MANIFEST.write_bytes("".join(f"{sums[n]}  {n}\n" for n in sorted(sums)).encode())
    else:
        data = git("show", "HEAD:" + MANIFEST.relative_to(ROOT).as_posix()) if in_git else MANIFEST.read_bytes()
        expected = dict(reversed(line.split("  ", 1)) for line in data.decode().splitlines())
        if expected != sums:
            raise SystemExit("The published checksum list does not match this checkout.")
    print(f"Verified {len(sums)} published files and {link_count} relative report links.")
    print(f"Verified {records} source records resolving to {documents} distinct catalog files by SHA-256.")


if __name__ == "__main__":
    main()
