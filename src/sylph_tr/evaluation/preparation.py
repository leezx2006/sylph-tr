"""Safe, isolated preparation of candidate Tamarin projects."""

from __future__ import annotations

import hashlib
import re
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterator, Sequence


INCLUDE_RE = re.compile(r'(?m)^[ \t]*#include[ \t]+"([^"\r\n]+)"[ \t]*$')
ENTRY_END_RE = re.compile(r"(?m)^[ \t]*end[ \t]*(?://[^\r\n]*)?$")
ACTION_BLOCK_RE = re.compile(r"--\[(.*?)\]->", re.DOTALL)
FACT_START_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\s*\(")


@contextmanager
def _temporary_case_directory() -> Iterator[str]:
    """Allow WSL a bounded interval to release its completed process cwd."""
    temporary = tempfile.TemporaryDirectory(prefix="sylph-tr-case-")
    owned = Path(temporary.name).resolve()
    if owned.parent != Path(tempfile.gettempdir()).resolve() or not owned.name.startswith("sylph-tr-case-"):
        raise RuntimeError("unexpected temporary case directory")
    try:
        yield temporary.name
    finally:
        for delay in (0, 0.1, 0.25, 0.5, 1, 2):
            if delay:
                time.sleep(delay)
            try:
                temporary.cleanup()
                break
            except PermissionError:
                if delay == 2:
                    raise


class CandidatePreparationError(ValueError):
    """A deterministic candidate packaging or safety failure."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class CandidateSource:
    entry_path: Path
    project_root: Path


@dataclass(frozen=True)
class PreparedCandidate:
    entry_path: Path
    workdir: Path
    source_sha256: str
    project_sha256: str
    prepared_sha256: str
    included_files: tuple[str, ...]
    hidden_fragment_sha256: dict[str, str]
    action_arities: dict[str, tuple[int, ...]]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _strip_comments(source: str) -> str:
    without_blocks = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", "", without_blocks)


def _read_utf8(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise CandidatePreparationError(
            "candidate_read_error",
            f"无法按 UTF-8 读取候选文件 {path}: {exc}",
        ) from exc


def _relative_to_root(path: Path, root: Path) -> Path:
    try:
        return path.resolve().relative_to(root.resolve())
    except ValueError as exc:
        raise CandidatePreparationError(
            "unsafe_candidate_path",
            f"候选文件越出工程根目录：{path}",
        ) from exc


def _resolve_include(current: Path, raw_include: str, root: Path) -> Path:
    if "\\" in raw_include:
        raise CandidatePreparationError(
            "unsafe_include",
            f"{current}: include 必须使用 POSIX 相对路径：{raw_include!r}",
        )
    include = PurePosixPath(raw_include)
    if include.is_absolute() or ".." in include.parts or "." in include.parts:
        raise CandidatePreparationError(
            "unsafe_include",
            f"{current}: 禁止绝对路径、当前目录或路径穿越 include：{raw_include!r}",
        )
    if include.suffix.lower() != ".spthy":
        raise CandidatePreparationError(
            "unsafe_include",
            f"{current}: 候选只能 include .spthy 文件：{raw_include!r}",
        )
    target = (current.parent / Path(*include.parts)).resolve()
    _relative_to_root(target, root)
    if not target.is_file():
        raise CandidatePreparationError(
            "missing_include",
            f"{current}: include 文件不存在：{raw_include!r}",
        )
    return target


def _collect_include_graph(source: CandidateSource) -> dict[Path, str]:
    entry = source.entry_path.resolve()
    root = source.project_root.resolve()
    if not entry.is_file() or entry.suffix.lower() != ".spthy":
        raise CandidatePreparationError(
            "missing_entry",
            f"候选入口不是有效 .spthy 文件：{entry}",
        )
    _relative_to_root(entry, root)

    collected: dict[Path, str] = {}
    pending = [entry]
    while pending:
        current = pending.pop()
        if current in collected:
            continue
        text = _read_utf8(current)
        collected[current] = text
        uncommented = _strip_comments(text)
        directives = re.findall(r"(?m)^[ \t]*#include\b[^\r\n]*$", uncommented)
        matched_directives = INCLUDE_RE.findall(uncommented)
        if len(directives) != len(matched_directives):
            raise CandidatePreparationError(
                "unsafe_include",
                f"{current}: include 必须使用单行 #include \"relative/file.spthy\" 语法。",
            )
        for raw_include in matched_directives:
            target = _resolve_include(current, raw_include, root)
            if target not in collected:
                pending.append(target)
    return collected


def _project_sha256(files: dict[Path, str], root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(files, key=lambda item: _relative_to_root(item, root).as_posix()):
        relative = _relative_to_root(path, root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _matching_paren(text: str, opening: int) -> int | None:
    depth = 0
    quote: str | None = None
    for index in range(opening, len(text)):
        char = text[index]
        if quote:
            if char == quote and (index == 0 or text[index - 1] != "\\"):
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _fact_arity(arguments: str) -> int:
    if not arguments.strip():
        return 0
    depth = 0
    count = 1
    quote: str | None = None
    for index, char in enumerate(arguments):
        if quote:
            if char == quote and (index == 0 or arguments[index - 1] != "\\"):
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char in "([<{":
            depth += 1
        elif char in ")]>}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            count += 1
    return count


def collect_action_arities(files: dict[Path, str]) -> dict[str, tuple[int, ...]]:
    observed: dict[str, set[int]] = {}
    for text in files.values():
        for block in ACTION_BLOCK_RE.findall(_strip_comments(text)):
            position = 0
            while match := FACT_START_RE.search(block, position):
                opening = match.end() - 1
                closing = _matching_paren(block, opening)
                if closing is None:
                    break
                name = match.group(1)
                observed.setdefault(name, set()).add(
                    _fact_arity(block[opening + 1 : closing])
                )
                position = closing + 1
    return {name: tuple(sorted(arities)) for name, arities in sorted(observed.items())}


def _inject_fragments(entry_text: str, fragments: Sequence[tuple[str, str]]) -> str:
    matches = list(ENTRY_END_RE.finditer(entry_text))
    if len(matches) != 1 or entry_text[matches[0].end() :].strip():
        raise CandidatePreparationError(
            "invalid_theory_boundary",
            "候选入口必须包含唯一且位于文件末尾的 theory `end`。",
        )
    insertion = "\n\n".join(
        f"/* evaluator fragment: {name} */\n{text.strip()}" for name, text in fragments
    )
    match = matches[0]
    return f"{entry_text[:match.start()].rstrip()}\n\n{insertion}\n\nend\n"


@contextmanager
def prepare_candidate(
    source: CandidateSource,
    *,
    hidden_fragments: Sequence[Path] = (),
    reserved_prefix: str | None = "SylphTR_",
) -> Iterator[PreparedCandidate]:
    """Copy the include closure into a temporary directory and inject evaluator lemmas."""

    entry = source.entry_path.resolve()
    root = source.project_root.resolve()
    files = _collect_include_graph(source)
    if reserved_prefix:
        prefix_pattern = re.compile(rf"\b{re.escape(reserved_prefix)}", re.IGNORECASE)
        for path, text in files.items():
            if prefix_pattern.search(_strip_comments(text)):
                raise CandidatePreparationError(
                    "reserved_name",
                    f"候选文件 {path} 使用了评测器保留前缀 {reserved_prefix!r}。",
                )

    fragment_texts: list[tuple[str, str]] = []
    fragment_hashes: dict[str, str] = {}
    for fragment in hidden_fragments:
        resolved = fragment.resolve()
        if not resolved.is_file():
            raise CandidatePreparationError(
                "missing_hidden_fragment",
                f"评测器隐藏 lemma 文件不存在：{resolved}",
            )
        text = _read_utf8(resolved)
        fragment_texts.append((resolved.name, text))
        fragment_hashes[resolved.name] = sha256_file(resolved)

    entry_relative = _relative_to_root(entry, root)
    source_hash = sha256_file(entry)
    project_hash = _project_sha256(files, root)
    action_arities = collect_action_arities(files)

    with _temporary_case_directory() as temp:
        workdir = Path(temp).resolve()
        for original, text in files.items():
            relative = _relative_to_root(original, root)
            destination = workdir / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(text, encoding="utf-8", newline="\n")

        prepared_entry = workdir / entry_relative
        if fragment_texts:
            prepared_entry.write_text(
                _inject_fragments(
                    prepared_entry.read_text(encoding="utf-8"),
                    fragment_texts,
                ),
                encoding="utf-8",
                newline="\n",
            )

        included = tuple(
            sorted(
                _relative_to_root(path, root).as_posix()
                for path in files
                if path != entry
            )
        )
        yield PreparedCandidate(
            entry_path=prepared_entry,
            workdir=prepared_entry.parent,
            source_sha256=source_hash,
            project_sha256=project_hash,
            prepared_sha256=sha256_file(prepared_entry),
            included_files=included,
            hidden_fragment_sha256=fragment_hashes,
            action_arities=action_arities,
        )
