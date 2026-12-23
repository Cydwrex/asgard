"""Enumerations shared by every Asgard module.

Values are stored verbatim in the database, so they must never be renamed;
add new members instead.
"""

from __future__ import annotations

from enum import StrEnum


class HashAlgorithm(StrEnum):
    """Supported cryptographic hash algorithms (names match :mod:`hashlib`)."""

    SHA256 = "sha256"
    SHA512 = "sha512"


class EntryType(StrEnum):
    """Kind of file-system entry, determined without following symlinks."""

    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"
    OTHER = "other"  # FIFO, socket, device node, ...


class ReadStatus(StrEnum):
    """Outcome of reading one entry. Anything but OK is *not* a successful analysis."""

    OK = "ok"
    ERROR = "error"
    SKIPPED_SYMLINK = "skipped_symlink"
    SKIPPED_SPECIAL = "skipped_special"


class ChangeType(StrEnum):
    """Classification of a path when two snapshots are compared."""

    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    UNCHANGED = "unchanged"
    METADATA_CHANGED = "metadata_changed"
    ERROR = "error"  # at least one side could not be read; never reported as unchanged


class RunType(StrEnum):
    """Kind of analysis run recorded in ``analysis_runs``."""

    BASELINE = "baseline"
    INTEGRITY_COMPARE = "integrity_compare"
    VERSION_COMPARE = "version_compare"
    EVIDENCE = "evidence"
    METADATA = "metadata"
    SIGNATURE = "signature"
    YARA = "yara"
    RISK = "risk"


class RiskLevel(StrEnum):
    """Combined risk level of one file."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"  # nothing could be checked; never reported as low


class RunStatus(StrEnum):
    """Lifecycle state of an analysis run."""

    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    CANCELLED = "cancelled"
    FAILED = "failed"


class IntegrityStatus(StrEnum):
    """Result of a before/after evidence hash comparison."""

    VERIFIED = "verified"
    MISMATCH = "mismatch"
    INCOMPLETE = "incomplete"


class AccessMode(StrEnum):
    """How evidence is handled: analysed where it is, or through a verified copy."""

    IN_PLACE = "in_place"
    VERIFIED_COPY = "verified_copy"


class ReportFormat(StrEnum):
    """Export formats of the reporting layer."""

    PDF = "pdf"
    JSON = "json"
    CSV = "csv"


class SymlinkPolicy(StrEnum):
    """How the walker treats symbolic links. Links are never followed."""

    RECORD = "record"  # record the link and its target path, do not hash the target
    SKIP = "skip"  # leave links out of the snapshot entirely
