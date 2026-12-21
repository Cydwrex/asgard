"""Read-only directory walker that produces :class:`FileRecord` objects.

Safety rules:

* Nothing is ever written, renamed or ``touch``-ed. Files are opened through
  :meth:`PlatformAdapter.open_readonly`.
* Symbolic links and Windows junctions are never followed, so link loops
  cannot occur and the scan never leaves the chosen tree.
* FIFOs, sockets and device nodes are recorded but never opened (opening a
  FIFO would block forever).
* Every failure becomes a record with ``ReadStatus.ERROR`` and a stable error
  code; a failed entry is never silently dropped or reported as OK.
* A file whose size or modification time changes while it is hashed is
  reported as ``CHANGED_DURING_READ`` and its hashes are discarded.
* A file that is swapped for another object between listing and opening (for
  example replaced by a link or a FIFO) is reported as ``CHANGED_DURING_READ``
  and never read: the open refuses links and the opened file must be the one
  that was listed.
* Names that are not valid Unicode are stored with visible escapes
  (see :mod:`asgard.core.text`); the scan still opens the real file.
"""

from __future__ import annotations

import errno
import fnmatch
import os
import stat
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace

from asgard.core.enums import EntryType, HashAlgorithm, ReadStatus, SymlinkPolicy
from asgard.core.errors import FileAccessError, NotRegularFileError
from asgard.core.hashing import DEFAULT_ALGORITHMS, hash_stream, normalise_algorithms
from asgard.core.models import FileMetadata, FileRecord, ScanSummary
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import (
    CancellationToken,
    ProgressCallback,
    ProgressEvent,
    no_progress,
)
from asgard.core.text import has_unsafe_text, safe_text

_WINDOWS_SHARING_VIOLATIONS = {32, 33}  # ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """User-selectable scan behaviour."""

    algorithms: tuple[HashAlgorithm, ...] = DEFAULT_ALGORITHMS
    symlink_policy: SymlinkPolicy = SymlinkPolicy.RECORD
    exclude_patterns: tuple[str, ...] = ()
    hash_files: bool = True
    # Called with (first chunk of content, file name); returns a MIME type or None.
    # Injected by the metadata module so the core stays free of third-party code.
    mime_detector: Callable[[bytes, str], str | None] | None = None

    def normalised(self) -> ScanOptions:
        """Return a copy with deduplicated, ordered algorithms."""
        return replace(self, algorithms=normalise_algorithms(self.algorithms))


def error_code_for(exc: OSError) -> str:
    """Map an ``OSError`` to a short, platform-neutral code stored with the record."""
    if isinstance(exc, NotRegularFileError):  # raised by the platform adapters
        return "NOT_A_REGULAR_FILE"
    winerror = getattr(exc, "winerror", None)
    if winerror in _WINDOWS_SHARING_VIOLATIONS:
        return "FILE_LOCKED"
    if isinstance(exc, PermissionError):
        return "PERMISSION_DENIED"
    if isinstance(exc, FileNotFoundError):
        return "VANISHED"
    if exc.errno is not None and exc.errno in errno.errorcode:
        return f"OS_{errno.errorcode[exc.errno]}"
    return "OS_ERROR"


def _join_rel(parent: str, name: str) -> str:
    return name if not parent else f"{parent}/{name}"


def _entry_type(mode: int) -> EntryType:
    if stat.S_ISLNK(mode):
        return EntryType.SYMLINK
    if stat.S_ISDIR(mode):
        return EntryType.DIRECTORY
    if stat.S_ISREG(mode):
        return EntryType.FILE
    return EntryType.OTHER


def _is_junction(path: str) -> bool:
    isjunction = getattr(os.path, "isjunction", None)  # Python 3.12+, Windows only in effect
    return bool(isjunction(path)) if isjunction is not None else False


@dataclass(slots=True)
class _Counters:
    files: int = 0
    directories: int = 0
    symlinks: int = 0
    errors: int = 0
    skipped: int = 0
    bytes_hashed: int = 0
    entries: int = 0
    extra: dict[str, int] = field(default_factory=dict)


class TreeScanner:
    """Walks a file or directory tree and yields one record per entry.

    Usage::

        scanner = TreeScanner(adapter, ScanOptions())
        records = list(scanner.scan("/evidence/case1"))
        print(scanner.summary)
    """

    def __init__(
        self,
        adapter: PlatformAdapter,
        options: ScanOptions | None = None,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> None:
        self._adapter = adapter
        self._options = (options or ScanOptions()).normalised()
        self._cancel = cancel or CancellationToken()
        self._progress = progress
        self._c = _Counters()

    @property
    def options(self) -> ScanOptions:
        """The normalised options used for this scan."""
        return self._options

    @property
    def summary(self) -> ScanSummary:
        """Counters for the entries yielded so far."""
        c = self._c
        return ScanSummary(c.files, c.directories, c.symlinks, c.errors, c.skipped, c.bytes_hashed)

    # ------------------------------------------------------------------ public

    def scan(self, root: str | os.PathLike[str]) -> Iterator[FileRecord]:
        """Yield records for ``root`` and, if it is a directory, everything below it.

        Records come in a deterministic depth-first order (names sorted).
        Raises :class:`FileAccessError` only if ``root`` itself cannot be
        examined; problems below the root become ERROR records.
        """
        root_path = os.path.abspath(os.fspath(root))
        try:
            root_st = os.lstat(root_path)
        except OSError as exc:
            raise FileAccessError(root_path, error_code_for(exc), str(exc)) from exc

        if not stat.S_ISDIR(root_st.st_mode) or _is_junction(root_path):
            # A single file (or link / special file) chosen directly.
            yield self._emit(self._examine(root_path, os.path.basename(root_path), root_st))
            return

        yield from self._walk_directory(root_path)

    # ----------------------------------------------------------------- walking

    def _walk_directory(self, root_path: str) -> Iterator[FileRecord]:
        stack: list[str] = [""]  # relative directory paths still to list
        while stack:
            self._cancel.raise_if_cancelled()
            rel_dir = stack.pop()
            abs_dir = os.path.join(root_path, *rel_dir.split("/")) if rel_dir else root_path
            try:
                with os.scandir(abs_dir) as it:
                    names = sorted(entry.name for entry in it)
            except OSError as exc:
                if rel_dir:  # the directory record itself was already emitted as OK
                    yield self._emit(
                        FileRecord(
                            rel_path=rel_dir + "/",
                            entry_type=EntryType.DIRECTORY,
                            read_status=ReadStatus.ERROR,
                            error_code=error_code_for(exc),
                            error_message=f"directory could not be listed: {exc.strerror}",
                        )
                    )
                    continue
                raise FileAccessError(abs_dir, error_code_for(exc), str(exc)) from exc

            subdirs: list[str] = []
            for name in names:
                rel = _join_rel(rel_dir, name)
                if self._excluded(rel, name):
                    continue
                full = os.path.join(abs_dir, name)
                try:
                    st = os.lstat(full)
                except OSError as exc:
                    yield self._emit(self._error_record(rel, EntryType.OTHER, exc))
                    continue
                record = self._examine(full, rel, st)
                yield self._emit(record)
                if record.entry_type is EntryType.DIRECTORY and record.is_ok:
                    subdirs.append(rel)
            # push in reverse so the alphabetically first directory is listed next
            stack.extend(reversed(subdirs))

    def _excluded(self, rel_path: str, name: str) -> bool:
        return any(
            fnmatch.fnmatchcase(rel_path, pat) or fnmatch.fnmatchcase(name, pat)
            for pat in self._options.exclude_patterns
        )

    # --------------------------------------------------------------- one entry

    def _examine(self, full: str, rel: str, st: os.stat_result) -> FileRecord:
        kind = _entry_type(st.st_mode)
        if kind is EntryType.DIRECTORY and _is_junction(full):
            kind = EntryType.SYMLINK  # treat NTFS junctions like links: never descend

        try:
            metadata = self._adapter.read_metadata(full, st)
        except OSError as exc:
            return self._error_record(rel, kind, exc)

        if kind is EntryType.SYMLINK:
            return self._symlink_record(full, rel, metadata)
        if kind is EntryType.DIRECTORY:
            return FileRecord(rel, kind, ReadStatus.OK, metadata)
        if kind is EntryType.OTHER:
            return FileRecord(
                rel,
                kind,
                ReadStatus.SKIPPED_SPECIAL,
                metadata,
                error_code="SPECIAL_FILE",
                error_message="special file (FIFO, socket or device) was not opened",
            )
        if not self._options.hash_files:
            return FileRecord(rel, kind, ReadStatus.OK, metadata)
        return self._hash_file(full, rel, st, metadata)

    def _symlink_record(self, full: str, rel: str, metadata: FileMetadata) -> FileRecord:
        if self._options.symlink_policy is SymlinkPolicy.SKIP:
            return FileRecord(
                rel,
                EntryType.SYMLINK,
                ReadStatus.SKIPPED_SYMLINK,
                metadata,
                error_code="SYMLINK_SKIPPED",
                error_message="symbolic link skipped by policy",
            )
        try:
            target = os.readlink(full)
        except OSError as exc:
            return self._error_record(rel, EntryType.SYMLINK, exc, metadata)
        return FileRecord(rel, EntryType.SYMLINK, ReadStatus.OK, metadata, symlink_target=target)

    def _hash_file(
        self, full: str, rel: str, before: os.stat_result, metadata: FileMetadata
    ) -> FileRecord:
        def count(n: int) -> None:
            self._c.bytes_hashed += n

        head: list[bytes] = []
        try:
            with self._adapter.open_readonly(full) as stream:
                if not _same_file(before, _fstat(stream)):
                    return self._changed(rel, metadata, "file was replaced after it was listed")
                digests, size_read = hash_stream(
                    stream,
                    self._options.algorithms,
                    cancel=self._cancel,
                    on_bytes=count,
                    on_first_chunk=head.append,
                )
            after = os.lstat(full)
        except OSError as exc:
            return self._error_record(rel, EntryType.FILE, exc, metadata)

        if (
            after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or size_read != before.st_size
            or not _same_file(before, after)
        ):
            return self._changed(
                rel,
                metadata,
                "file changed while it was being hashed "
                f"(size {before.st_size} -> {after.st_size}, read {size_read} bytes)",
            )
        return FileRecord(
            rel,
            EntryType.FILE,
            ReadStatus.OK,
            metadata,
            hashes=digests,
            mime_type=self._detect_mime(head[0] if head else b"", os.path.basename(full)),
        )

    @staticmethod
    def _changed(rel: str, metadata: FileMetadata, message: str) -> FileRecord:
        return FileRecord(
            rel,
            EntryType.FILE,
            ReadStatus.ERROR,
            metadata,
            error_code="CHANGED_DURING_READ",
            error_message=message,
        )

    def _detect_mime(self, head: bytes, name: str) -> str | None:
        detector = self._options.mime_detector
        if detector is None:
            return None
        try:
            return detector(head, name)
        except Exception:  # a sniffing bug must never turn a good hash into a failure
            return None

    @staticmethod
    def _error_record(
        rel: str, kind: EntryType, exc: OSError, metadata: FileMetadata | None = None
    ) -> FileRecord:
        return FileRecord(
            rel,
            kind,
            ReadStatus.ERROR,
            metadata,
            error_code=error_code_for(exc),
            error_message=exc.strerror or str(exc),
        )

    # ------------------------------------------------------------- bookkeeping

    def _emit(self, record: FileRecord) -> FileRecord:
        record = _storable(record)
        c = self._c
        c.entries += 1
        if record.read_status is ReadStatus.ERROR:
            c.errors += 1
        elif record.read_status in (ReadStatus.SKIPPED_SPECIAL, ReadStatus.SKIPPED_SYMLINK):
            c.skipped += 1
        if record.entry_type is EntryType.FILE and record.is_ok:
            c.files += 1
        elif record.entry_type is EntryType.DIRECTORY and record.is_ok:
            c.directories += 1
        elif record.entry_type is EntryType.SYMLINK:
            c.symlinks += 1
        self._progress(ProgressEvent(c.entries, c.bytes_hashed, record.rel_path))
        return record


def _fstat(stream: object) -> os.stat_result | None:
    fileno = getattr(stream, "fileno", None)
    if fileno is None:
        return None
    try:
        return os.fstat(fileno())
    except (OSError, ValueError):
        return None


def _same_file(a: os.stat_result, b: os.stat_result | None) -> bool:
    """False only when both identities are known and differ."""
    if b is None or not (a.st_ino and b.st_ino):
        return True
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _storable(record: FileRecord) -> FileRecord:
    """Escape names that are not valid Unicode; keep the original for re-opening."""
    texts = (record.rel_path, record.symlink_target or "", record.error_message or "")
    if not any(has_unsafe_text(t) for t in texts):
        return record
    return replace(
        record,
        rel_path=safe_text(record.rel_path),
        raw_rel_path=record.rel_path if has_unsafe_text(record.rel_path) else None,
        symlink_target=None if record.symlink_target is None else safe_text(record.symlink_target),
        error_message=None if record.error_message is None else safe_text(record.error_message),
    )


def scan_tree(
    root: str | os.PathLike[str],
    adapter: PlatformAdapter,
    options: ScanOptions | None = None,
    *,
    cancel: CancellationToken | None = None,
    progress: ProgressCallback = no_progress,
) -> tuple[list[FileRecord], ScanSummary]:
    """Convenience wrapper: scan everything and return records plus summary."""
    scanner = TreeScanner(adapter, options, cancel=cancel, progress=progress)
    records = list(scanner.scan(root))
    return records, scanner.summary


def index_by_path(records: Iterable[FileRecord]) -> dict[str, FileRecord]:
    """Map ``rel_path`` to record (paths are unique within one scan)."""
    return {r.rel_path: r for r in records}
