"""Module C: hash evidence before and after handling and judge its integrity.

Workflow for one evidence file:

1. **Pre** - metadata snapshot and hashes of the source, read-only.
2. **Copy** (only in ``verified_copy`` mode) - the source is streamed into a
   new file in the destination folder, the copy is made read-only and hashed
   again on its own; it must match the pre hashes.
3. **Post** - the source is hashed again. Equal pre/post hashes show the
   handling did not change the content.

The module never writes to a source and never touches the database;
persisting, auditing and sealing happen in
:mod:`asgard.services.evidence_service`.
"""

from __future__ import annotations

import contextlib
import os
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from asgard.core.enums import AccessMode, HashAlgorithm, IntegrityStatus
from asgard.core.hashing import CHUNK_SIZE, hash_stream, normalise_algorithms
from asgard.core.models import FileMetadata
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, ProgressEvent, no_progress
from asgard.core.timeutil import utc_now_iso
from asgard.core.walker import error_code_for


@dataclass(frozen=True, slots=True)
class HashObservation:
    """Hashes and metadata of one file at one moment, or why they are missing."""

    path: str
    at: str
    hashes: Mapping[HashAlgorithm, str] = field(default_factory=dict)
    size: int | None = None
    metadata: FileMetadata | None = None
    error_code: str | None = None
    error_message: str | None = None

    @property
    def ok(self) -> bool:
        """True when the file was read completely and hashed."""
        return self.error_code is None and bool(self.hashes)

    def as_dict(self) -> dict[str, Any]:
        """Plain mapping for the audit log and reports."""
        return {
            "path": self.path,
            "at": self.at,
            "hashes": {a.value: h for a, h in sorted(self.hashes.items())},
            "size": self.size,
            "metadata": metadata_dict(self.metadata),
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


@dataclass(frozen=True, slots=True)
class EvidenceResult:
    """Outcome of handling one evidence file."""

    source_path: str
    access_mode: AccessMode
    pre: HashObservation
    post: HashObservation | None
    copy: HashObservation | None
    status: IntegrityStatus
    reason: str

    @property
    def copy_path(self) -> str | None:
        """Path of the working copy (``verified_copy`` mode only)."""
        return None if self.copy is None else self.copy.path


def metadata_dict(metadata: FileMetadata | None) -> dict[str, Any] | None:
    """JSON-friendly view of :class:`FileMetadata`."""
    if metadata is None:
        return None
    return {
        "size": metadata.size,
        "mtime_ns": metadata.mtime_ns,
        "atime_ns": metadata.atime_ns,
        "ctime_ns": metadata.ctime_ns,
        "birthtime_ns": metadata.birthtime_ns,
        "mode": metadata.mode,
        "owner": metadata.owner,
        "group": metadata.group,
        "readonly": metadata.readonly,
        "unsupported": list(metadata.unsupported),
    }


def collect_evidence_files(
    paths: Iterable[str | os.PathLike[str]],
) -> tuple[list[str], list[tuple[str, str]]]:
    """Expand files and folders into a sorted list of regular files.

    Folders are walked recursively without following links. Returns the files
    and the skipped paths with a reason (links, special files, missing paths).
    Duplicates are removed.
    """
    files: set[str] = set()
    skipped: list[tuple[str, str]] = []

    def consider(path: str) -> None:
        try:
            st = os.lstat(path)
        except OSError as exc:
            skipped.append((path, error_code_for(exc)))
            return
        if stat.S_ISLNK(st.st_mode):
            skipped.append((path, "SYMLINK_NOT_FOLLOWED"))
        elif stat.S_ISREG(st.st_mode):
            files.add(path)
        elif not stat.S_ISDIR(st.st_mode):
            skipped.append((path, "SPECIAL_FILE"))

    for raw in paths:
        path = os.path.abspath(os.fspath(raw))
        if os.path.isdir(path) and not os.path.islink(path):
            for root, dirs, names in os.walk(path, followlinks=False):
                dirs.sort()
                for name in sorted(names):
                    consider(os.path.join(root, name))
        else:
            consider(path)
    return sorted(files), skipped


def judge(
    reference: HashObservation, *others: HashObservation | None
) -> tuple[IntegrityStatus, str]:
    """Compare later observations with the reference (pre) hashes.

    Any unreadable side makes the result INCOMPLETE: it is never reported as
    verified. Different hashes on a readable side are a MISMATCH.
    """
    if not reference.ok:
        return IntegrityStatus.INCOMPLETE, f"pre hash failed: {reference.error_code}"
    for obs in others:
        if obs is None:
            return IntegrityStatus.INCOMPLETE, "a later hash was not taken"
        if not obs.ok:
            return IntegrityStatus.INCOMPLETE, f"{obs.path}: {obs.error_code}"
    for obs in others:
        assert obs is not None
        common = set(reference.hashes) & set(obs.hashes)
        if not common:
            return IntegrityStatus.INCOMPLETE, "no common hash algorithm to compare"
        for algo in sorted(common):
            if reference.hashes[algo] != obs.hashes[algo]:
                return IntegrityStatus.MISMATCH, f"{algo.value} differs for {obs.path}"
    return IntegrityStatus.VERIFIED, "all hashes match"


class EvidenceAnalyzer:
    """Read-only hashing of evidence files and verified copies."""

    def __init__(
        self,
        adapter: PlatformAdapter,
        algorithms: Iterable[HashAlgorithm],
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> None:
        self._adapter = adapter
        self._algorithms = normalise_algorithms(algorithms)
        self._cancel = cancel
        self._progress = progress
        self._bytes = 0
        self._done = 0

    @property
    def algorithms(self) -> tuple[HashAlgorithm, ...]:
        """Algorithms used for every observation."""
        return self._algorithms

    def examine(
        self,
        source: str,
        mode: AccessMode = AccessMode.IN_PLACE,
        copy_dir: str | None = None,
        *,
        total: int | None = None,
    ) -> EvidenceResult:
        """Run the pre / (copy) / post workflow for one file."""
        source = os.path.abspath(source)
        pre = self._observe(source)
        copy: HashObservation | None = None
        if mode is AccessMode.VERIFIED_COPY:
            if copy_dir is None:
                raise ValueError("verified_copy mode needs a destination folder")
            if pre.ok:
                copy = self._copy(source, copy_dir)
        post = self._observe(source)
        checks = (post, copy) if mode is AccessMode.VERIFIED_COPY else (post,)
        status, reason = judge(pre, *checks)
        self._done += 1
        self._progress(ProgressEvent(self._done, self._bytes, source, total))
        return EvidenceResult(source, mode, pre, post, copy, status, reason)

    def observe(
        self, path: str, *, total: int | None = None, count: bool = False
    ) -> HashObservation:
        """Metadata snapshot plus hashes of ``path``; errors are returned, not raised.

        ``count=True`` reports the file as one finished entry to the progress callback
        (used by re-verification, where one observation is the whole work per file).
        """
        obs = self._observe(path)
        if count:
            self._done += 1
            self._progress(ProgressEvent(self._done, self._bytes, path, total))
        return obs

    def _observe(self, path: str) -> HashObservation:
        if self._cancel is not None:
            self._cancel.raise_if_cancelled()
        try:
            before = os.lstat(path)
        except OSError as exc:
            return self._failed(path, error_code_for(exc), exc.strerror or str(exc))
        if not stat.S_ISREG(before.st_mode):
            return self._failed(path, "NOT_A_REGULAR_FILE", "only regular files are evidence")
        try:
            metadata = self._adapter.read_metadata(path, before)
        except OSError as exc:
            return self._failed(path, error_code_for(exc), exc.strerror or str(exc))
        try:
            with self._adapter.open_readonly(path) as stream:
                digests, size = hash_stream(
                    stream, self._algorithms, cancel=self._cancel, on_bytes=self._count
                )
            after = os.lstat(path)
        except OSError as exc:
            return self._failed(path, error_code_for(exc), exc.strerror or str(exc), metadata)
        if after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
            return self._failed(
                path, "CHANGED_DURING_READ", "file changed while it was being hashed", metadata
            )
        return HashObservation(path, utc_now_iso(), digests, size, metadata)

    def _copy(self, source: str, copy_dir: str) -> HashObservation:
        """Stream ``source`` into a new file under ``copy_dir`` and hash the copy."""
        target = ""
        created = False
        try:
            os.makedirs(copy_dir, exist_ok=True)
            target = _free_name(copy_dir, os.path.basename(source))
            with self._adapter.open_readonly(source) as src:  # noqa: SIM117 - see created
                with open(target, "xb") as dst:  # never overwrite an existing file
                    created = True
                    while True:
                        if self._cancel is not None:
                            self._cancel.raise_if_cancelled()
                        chunk = src.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        dst.write(chunk)
                    dst.flush()
                    os.fsync(dst.fileno())
            os.chmod(target, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        except BaseException as exc:
            # A partial copy must not be left behind looking like a finished one.
            if created:
                with contextlib.suppress(OSError):
                    os.remove(target)
            if not isinstance(exc, OSError):
                raise
            where = target or copy_dir
            return self._failed(where, error_code_for(exc), exc.strerror or str(exc))
        return self._observe(target)

    def _count(self, n: int) -> None:
        self._bytes += n

    @staticmethod
    def _failed(
        path: str, code: str, message: str, metadata: FileMetadata | None = None
    ) -> HashObservation:
        return HashObservation(
            path, utc_now_iso(), {}, None, metadata, error_code=code, error_message=message
        )


def _free_name(folder: str, name: str) -> str:
    """First ``name``, ``name (2)``, ... that does not exist in ``folder``."""
    stem, ext = os.path.splitext(name)
    candidate = os.path.join(folder, name)
    n = 2
    while os.path.lexists(candidate):
        candidate = os.path.join(folder, f"{stem} ({n}){ext}")
        n += 1
    return candidate
