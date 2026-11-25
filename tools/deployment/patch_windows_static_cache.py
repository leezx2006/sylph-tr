"""Normalize static asset cache keys in the bundled Windows web server."""

from pathlib import Path
import argparse


def patch_static_cache(bundle: Path) -> bool:
    original = bundle.read_text(encoding="utf-8")
    before = "relativePath: path.relative(base, batch[j]),"
    after = 'relativePath: path.relative(base, batch[j]).split(path.sep).join("/"),'
    if original.count(after) == 1 and before not in original:
        return False
    if original.count(before) != 1 or after in original:
        raise ValueError(f"Unexpected static cache implementation: {bundle}")
    bundle.write_text(original.replace(before, after), encoding="utf-8")
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("bundles", nargs="+", type=Path)
    args = parser.parse_args()
    for bundle in args.bundles:
        changed = patch_static_cache(bundle)
        print(f"{'Updated' if changed else 'Already normalized'}: {bundle}")
