"""Module C: evidence hashing, verified copies and the integrity judgement."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path

import pytest

from asgard.core.enums import AccessMode, HashAlgorithm, IntegrityStatus
from asgard.core.errors import OperationCancelledError
from asgard.core.progress import CancellationToken, ProgressEvent
from asgard.modules.evidence import (
    EvidenceAnalyzer,
    HashObservation,
    collect_evidence_files,
    judge,
)
from asgard.platform import get_platform_adapter

ALGOS = (HashAlgorithm.SHA256, HashAlgorithm.SHA512)


def _analyzer(**kwargs: object) -> EvidenceAnalyzer:
    return EvidenceAnalyzer(get_platform_adapter(), ALGOS, **kwargs)  # type: ignore[arg-type]


def test_in_place_examination_verifies_unchanged_file(sample_tree: Path) -> None:
    result = _analyzer().examine(str(sample_tree / "a.txt"))
    assert result.status is IntegrityStatus.VERIFIED
    assert result.pre.hashes[HashAlgorithm.SHA256] == hashlib.sha256(b"alpha").hexdigest()
    assert result.post is not None and result.post.hashes == result.pre.hashes
    assert result.copy is None
    assert result.pre.metadata is not None and result.pre.metadata.size == 5
    # The source is never modified.
    assert (sample_tree / "a.txt").read_bytes() == b"alpha"


def test_verified_copy_is_byte_identical_and_read_only(sample_tree: Path, tmp_path: Path) -> None:
    dest = tmp_path / "copies"
    result = _analyzer().examine(str(sample_tree / "b.bin"), AccessMode.VERIFIED_COPY, str(dest))
    assert result.status is IntegrityStatus.VERIFIED
    assert result.copy is not None and result.copy_path is not None
    copy = Path(result.copy_path)
    assert copy.read_bytes() == (sample_tree / "b.bin").read_bytes()
    assert result.copy.hashes == result.pre.hashes
    assert not os.stat(copy).st_mode & stat.S_IWUSR


def test_copy_never_overwrites_an_existing_file(sample_tree: Path, tmp_path: Path) -> None:
    dest = tmp_path / "copies"
    dest.mkdir()
    (dest / "a.txt").write_bytes(b"keep me")
    result = _analyzer().examine(str(sample_tree / "a.txt"), AccessMode.VERIFIED_COPY, str(dest))
    assert (dest / "a.txt").read_bytes() == b"keep me"
    assert result.copy_path is not None and result.copy_path.endswith("a (2).txt")


def test_verified_copy_requires_destination(sample_tree: Path) -> None:
    with pytest.raises(ValueError):
        _analyzer().examine(str(sample_tree / "a.txt"), AccessMode.VERIFIED_COPY, None)


def test_missing_file_is_incomplete_never_verified(tmp_path: Path) -> None:
    result = _analyzer().examine(str(tmp_path / "nope.bin"))
    assert result.status is IntegrityStatus.INCOMPLETE
    assert result.pre.error_code == "VANISHED"
    assert not result.pre.ok


def test_judge_reports_mismatch_and_incomplete() -> None:
    pre = HashObservation("x", "t0", {HashAlgorithm.SHA256: "aa"})
    same = HashObservation("x", "t1", {HashAlgorithm.SHA256: "aa"})
    other = HashObservation("x", "t1", {HashAlgorithm.SHA256: "bb"})
    failed = HashObservation("x", "t1", {}, error_code="PERMISSION_DENIED")
    disjoint = HashObservation("x", "t1", {HashAlgorithm.SHA512: "cc"})
    assert judge(pre, same)[0] is IntegrityStatus.VERIFIED
    assert judge(pre, other)[0] is IntegrityStatus.MISMATCH
    assert judge(pre, failed)[0] is IntegrityStatus.INCOMPLETE
    assert judge(pre, None)[0] is IntegrityStatus.INCOMPLETE
    assert judge(pre, disjoint)[0] is IntegrityStatus.INCOMPLETE
    assert judge(failed, same)[0] is IntegrityStatus.INCOMPLETE


def test_collect_expands_folders_and_skips_links(sample_tree: Path) -> None:
    if sys.platform != "win32":
        os.symlink(sample_tree / "a.txt", sample_tree / "link.txt")
    files, skipped = collect_evidence_files(
        [sample_tree, sample_tree / "a.txt", sample_tree / "missing"]
    )
    names = [Path(f).relative_to(sample_tree).as_posix() for f in files]
    assert names == ["a.txt", "b.bin", "empty.txt", "sub/c.txt", "sub/deeper/d.txt"]
    reasons = {Path(p).name: r for p, r in skipped}
    assert reasons["missing"] == "VANISHED"
    if sys.platform != "win32":
        assert reasons["link.txt"] == "SYMLINK_NOT_FOLLOWED"


def test_progress_and_cancellation(sample_tree: Path) -> None:
    events: list[ProgressEvent] = []
    analyzer = _analyzer(progress=events.append)
    analyzer.examine(str(sample_tree / "a.txt"), total=2)
    assert events[-1].entries_done == 1 and events[-1].total_entries == 2
    token = CancellationToken()
    token.cancel()
    with pytest.raises(OperationCancelledError):
        _analyzer(cancel=token).examine(str(sample_tree / "a.txt"))


def test_observation_serialises_for_audit(sample_tree: Path) -> None:
    obs = _analyzer().observe(str(sample_tree / "a.txt"))
    data = obs.as_dict()
    assert data["hashes"]["sha256"] == hashlib.sha256(b"alpha").hexdigest()
    assert data["metadata"]["size"] == 5
    assert data["error_code"] is None
