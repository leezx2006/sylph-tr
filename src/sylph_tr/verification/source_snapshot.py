"""Byte-bound execution snapshots, including a confined relative include tree."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import tempfile
from typing import Iterator


def validate_bound_arguments(arguments: tuple[str, ...], *, proof: bool) -> None:
    """Reject extra input/oracle/output selectors outside the bound contract."""
    # GHC resource knobs are a closed, final RTS block, never arbitrary flags
    # or another input/oracle selector. These only tune the child runtime;
    # run_bounded still enforces its independent wall/CPU/address-space caps.
    if '+RTS' in arguments:
        start = arguments.index('+RTS')
        block = arguments[start + 1:-1]
        if (arguments[-1] != '-RTS' or not block
                or any(not isinstance(arg, str) or not re.fullmatch(r'-(?:N[1-4]|M[1-8]G|xr[1-8]G)', arg)
                       for arg in block)):
            raise ValueError('unsupported verifier parameter: invalid bounded RTS block')
        keys = [re.match(r'-([A-Za-z]+)', arg).group(1) for arg in block]
        if len(keys) != len(set(keys)):
            raise ValueError('unsupported verifier parameter: repeated RTS resource setting')
        arguments = arguments[:start]
    control = re.compile(r"^--(?:derivcheck-timeout|heuristic|stop-on-trace|bound|auto-sources)(?:=[A-Za-z0-9_.:+-]+)?$")
    for argument in arguments:
        if not isinstance(argument, str) or not (control.fullmatch(argument)
                or argument == "--quit-on-warning" or (not proof and argument == "--prove")):
            raise ValueError("unsupported verifier parameter: inputs, external oracles and proof targets must stay bound")


def source_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SourceSnapshot:
    def __init__(self, source: Path, directory: Path):
        self.original = source.resolve()
        self.root = self.original.parent
        self.directory = directory
        self.files: dict[Path, bytes] = {}
        self._collect(self.original)
        for path, body in self.files.items():
            destination = directory / path.relative_to(self.root)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(body)
        self.path = directory / self.original.name
        self.sha256 = hashlib.sha256(self.files[self.original]).hexdigest()
        self.manifest = {path.relative_to(self.root).as_posix(): hashlib.sha256(body).hexdigest()
                         for path, body in self.files.items()}
        self.bundle_sha256 = hashlib.sha256(json.dumps(self.manifest, sort_keys=True,
            separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
        self.verify()

    def _collect(self, path: Path) -> None:
        if path in self.files:
            return
        body = path.read_bytes()
        self.files[path] = body
        # Includes outside the bundle are deliberately unsupported: otherwise
        # evidence would silently depend on mutable unbound host files.
        text = body.decode("utf-8")
        for directive in re.findall(r'(?m)^\s*#\s*include\b([^\r\n]*)', text):
            match = re.fullmatch(r'\s*"([^"\r\n]+)"\s*(?://[^\r\n]*)?', directive)
            if match is None:
                raise ValueError("unsupported model include syntax; dependency binding is required")
            include = match.group(1)
            relative = Path(include)
            candidate = path.parent / relative
            resolved = candidate.resolve()
            if relative.is_absolute() or not resolved.is_relative_to(self.root):
                raise ValueError("model include escapes the bound source bundle")
            self._collect(resolved)

    def verify(self) -> None:
        for path, body in self.files.items():
            if path.read_bytes() != body:
                raise ValueError("Model bytes changed during execution; evidence rejected")
            if (self.directory / path.relative_to(self.root)).read_bytes() != body:
                raise ValueError("Executed snapshot bytes changed; evidence rejected")


@contextmanager
def bound_source_snapshot(source: Path) -> Iterator[SourceSnapshot]:
    # The system temp location keeps Windows proof cwd short and outside the
    # repository. No public path is executed after the bytes have been frozen.
    with tempfile.TemporaryDirectory(prefix="sylph-proof-") as directory:
        snapshot = SourceSnapshot(source, Path(directory))
        yield snapshot
        snapshot.verify()
