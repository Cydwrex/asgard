"""Module F: YARA rule scanning with ``yara-python`` (optional dependency).

Rules come from one rule file or a folder of ``.yar`` / ``.yara`` files. Each
file is compiled into its own namespace (its relative path), ``include``
directives are refused so that the rule-set hash covers every rule that ran,
and the hash of the rule set is recorded with every match.

Files are read through the platform adapter's read-only open and handed to YARA
as bytes, so YARA never opens evidence files itself.

Limits (also shown in the UI and docs):

* Files larger than :data:`MAX_SCAN_BYTES` are not scanned (reported).
* A per-file timeout stops runaway rules; the file is reported as an error.
* A match means "a rule matched", not "the file is malicious".
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from asgard.core.canonical import canonical_json
from asgard.core.ports import PlatformAdapter
from asgard.core.walker import error_code_for

RULE_EXTENSIONS = (".yar", ".yara")
MAX_SCAN_BYTES = 256 * 1024 * 1024
MAX_RULE_FILES = 1000
MAX_STRINGS_PER_MATCH = 20
DEFAULT_TIMEOUT_S = 60


def availability() -> tuple[bool, str]:
    """Whether ``yara-python`` can be imported here, and why not."""
    try:
        import yara
    except Exception as exc:  # ImportError or a broken native library
        return False, (
            "YARA scanning needs the optional package yara-python "
            f"(pip install 'asgard[yara]'): {type(exc).__name__}: {exc}"
        )
    return True, f"yara-python {yara.__version__} (YARA {yara.YARA_VERSION})"


class RuleCompileError(ValueError):
    """The rules could not be read or compiled; nothing was scanned."""


@dataclass(frozen=True, slots=True)
class RuleFile:
    """One rule source file: its namespace (relative path) and SHA-256."""

    namespace: str
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class RuleSet:
    """Compiled rules plus what identifies them."""

    files: tuple[RuleFile, ...]
    sha256: str
    rule_count: int
    compiled: Any = field(repr=False, compare=False)

    @classmethod
    def load(cls, source: str | os.PathLike[str]) -> RuleSet:
        """Read and compile a rule file or every rule file under a folder.

        Raises :class:`RuleCompileError` with YARA's message on any problem.
        """
        import yara

        root = os.path.abspath(os.fspath(source))
        paths = _rule_paths(root)
        sources: dict[str, str] = {}
        files: list[RuleFile] = []
        for path in paths:
            namespace = (
                os.path.relpath(path, root).replace(os.sep, "/")
                if os.path.isdir(root)
                else os.path.basename(path)
            )
            try:
                with open(path, "rb") as handle:
                    raw = handle.read()
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise RuleCompileError(f"{namespace}: cannot read rule file: {exc}") from None
            sources[namespace] = text
            files.append(RuleFile(namespace, path, hashlib.sha256(raw).hexdigest()))
        try:
            compiled = yara.compile(sources=sources, includes=False)
        except yara.SyntaxError as exc:
            raise RuleCompileError(f"rule syntax error: {exc}") from None
        except yara.Error as exc:
            raise RuleCompileError(f"rules could not be compiled: {exc}") from None
        digest = hashlib.sha256(
            canonical_json([[f.namespace, f.sha256] for f in files]).encode()
        ).hexdigest()
        count = sum(1 for _ in compiled)
        return cls(tuple(files), digest, count, compiled)


def _rule_paths(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    if not os.path.isdir(root):
        raise RuleCompileError(f"{root} does not exist")
    found: list[str] = []
    for folder, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            if name.lower().endswith(RULE_EXTENSIONS):
                found.append(os.path.join(folder, name))
                if len(found) > MAX_RULE_FILES:
                    raise RuleCompileError(f"more than {MAX_RULE_FILES} rule files")
    if not found:
        raise RuleCompileError(f"no .yar or .yara files under {root}")
    return found


@dataclass(frozen=True, slots=True)
class YaraMatch:
    """One rule that matched a file."""

    rule: str
    namespace: str
    tags: tuple[str, ...]
    meta: Mapping[str, Any]
    strings: tuple[Mapping[str, Any], ...]  # identifier, offset, length (first few)

    def as_row(self) -> dict[str, Any]:
        """Values for ``yara_matches`` (without file record and rule-set hash)."""
        return {
            "rule_name": self.rule,
            "namespace": self.namespace,
            "tags": " ".join(self.tags) or None,
            "meta_json": canonical_json({"meta": dict(self.meta), "strings": list(self.strings)}),
        }


@dataclass(frozen=True, slots=True)
class YaraScanResult:
    """Matches for one file, or why it was not scanned."""

    matches: tuple[YaraMatch, ...] = ()
    error: str | None = None
    skipped: str | None = None

    @property
    def scanned(self) -> bool:
        """True when YARA ran over the whole file."""
        return self.error is None and self.skipped is None


class YaraScanner:
    """Scans files with a compiled :class:`RuleSet`."""

    def __init__(
        self,
        adapter: PlatformAdapter,
        rules: RuleSet,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        max_bytes: int = MAX_SCAN_BYTES,
    ) -> None:
        self._adapter = adapter
        self._rules = rules
        self._timeout = timeout_s
        self._max = max_bytes

    def scan(self, path: str) -> YaraScanResult:
        """Scan one file. Never raises for file or rule problems."""
        import yara

        try:
            size = os.lstat(path).st_size
            if size > self._max:
                return YaraScanResult(skipped=f"larger than {self._max} bytes")
            with self._adapter.open_readonly(path) as stream:
                data = stream.read(self._max + 1)
        except OSError as exc:
            return YaraScanResult(error=f"{error_code_for(exc)}: {exc.strerror or exc}")
        if len(data) > self._max:  # grew after the size check; never scan only a part
            return YaraScanResult(skipped=f"larger than {self._max} bytes")
        try:
            found = self._rules.compiled.match(data=data, timeout=self._timeout)
        except yara.TimeoutError:
            return YaraScanResult(error=f"TIMEOUT: rules ran longer than {self._timeout} s")
        except yara.Error as exc:
            return YaraScanResult(error=f"YARA_ERROR: {exc}")
        return YaraScanResult(tuple(_match(m) for m in found))


def _match(found: Any) -> YaraMatch:
    strings: list[dict[str, Any]] = []
    for string in found.strings:
        for instance in string.instances:
            if len(strings) >= MAX_STRINGS_PER_MATCH:
                break
            strings.append(
                {"identifier": string.identifier, "offset": instance.offset,
                 "length": instance.matched_length}
            )  # fmt: skip
    return YaraMatch(
        str(found.rule),
        str(found.namespace),
        tuple(str(t) for t in found.tags),
        {str(k): _plain(v) for k, v in dict(found.meta).items()},
        tuple(strings),
    )


def _plain(value: Any) -> Any:
    return value if isinstance(value, str | int | float | bool) or value is None else str(value)


def summarize(results: Sequence[YaraScanResult]) -> dict[str, int]:
    """Counts used in run summaries."""
    return {
        "scanned": sum(1 for r in results if r.scanned),
        "matched_files": sum(1 for r in results if r.matches),
        "matches": sum(len(r.matches) for r in results),
        "skipped": sum(1 for r in results if r.skipped),
        "errors": sum(1 for r in results if r.error),
    }
