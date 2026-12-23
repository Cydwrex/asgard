"""Whole analyses with file names that are not valid Unicode, and evidence copy safety."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from asgard.core.enums import AccessMode, ChangeType, IntegrityStatus, RunStatus
from asgard.core.errors import OperationCancelledError
from asgard.core.hashing import DEFAULT_ALGORITHMS
from asgard.core.progress import CancellationToken
from asgard.modules.evidence import EvidenceAnalyzer
from asgard.platform import get_platform_adapter
from asgard.services.evidence_service import EvidenceService
from asgard.services.integrity_service import IntegrityService
from asgard.services.metadata_service import MetadataService
from asgard.storage.database import Database
from asgard.storage.verify import verify_database

RAW_NAME = b"\xff\xfe eski-ad.txt"  # Latin-5 / binary name, not UTF-8


@pytest.fixture
def odd_tree(sample_tree: Path) -> Path:
    if sys.platform != "linux":
        pytest.skip("only Linux file systems accept names that are not UTF-8")
    with open(os.path.join(os.fsencode(sample_tree), RAW_NAME), "wb") as fh:
        fh.write(b"content")
    return sample_tree


def test_integrity_analysis_survives_undecodable_names(odd_tree: Path, db: Database) -> None:
    service = IntegrityService(db)
    baseline = service.create_baseline(odd_tree, "before")
    assert baseline.run.status is RunStatus.COMPLETED
    outcome = service.compare_with_baseline(baseline.run.run_id, odd_tree)
    assert outcome.comparison is not None
    item = next(i for i in outcome.comparison.items if "eski-ad" in i.rel_path)
    assert item.rel_path == "\\xff\\xfe eski-ad.txt"
    assert item.change_type is ChangeType.UNCHANGED

    with open(os.path.join(os.fsencode(odd_tree), RAW_NAME), "ab") as fh:
        fh.write(b" changed")
    again = service.compare_with_baseline(baseline.run.run_id, odd_tree)
    assert again.comparison is not None
    item = next(i for i in again.comparison.items if "eski-ad" in i.rel_path)
    assert item.change_type is ChangeType.MODIFIED
    assert verify_database(db).ok


def test_metadata_and_evidence_handle_undecodable_names(odd_tree: Path, db: Database) -> None:
    meta = MetadataService(db).analyze(odd_tree)
    assert meta.run.status is RunStatus.COMPLETED
    evidence = EvidenceService(db).acquire([odd_tree])
    assert evidence.run.status is RunStatus.COMPLETED
    again = EvidenceService(db).reverify(evidence.run.run_id)
    odd = [i for i in again.items if "eski-ad" in i.source_path]
    assert odd and odd[0].status is IntegrityStatus.VERIFIED  # found again on disk
    assert verify_database(db).ok


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges")
def test_copy_folder_linked_into_evidence_is_rejected(
    sample_tree: Path, tmp_path: Path, db: Database
) -> None:
    link = tmp_path / "looks-outside"
    link.symlink_to(sample_tree / "sub", target_is_directory=True)
    with pytest.raises(ValueError, match="inside"):
        EvidenceService(db).acquire([sample_tree], mode=AccessMode.VERIFIED_COPY, copy_dir=link)


def test_cancelled_copy_leaves_no_partial_file(sample_tree: Path, tmp_path: Path) -> None:
    big = sample_tree / "big.bin"
    big.write_bytes(os.urandom(3 * 1024 * 1024))
    cancel = CancellationToken()
    analyzer = EvidenceAnalyzer(get_platform_adapter(), DEFAULT_ALGORITHMS, cancel=cancel)
    pre = analyzer.observe(str(big))
    assert pre.ok
    cancel.cancel()
    copies = tmp_path / "copies"
    with pytest.raises(OperationCancelledError):
        analyzer._copy(str(big), str(copies))
    assert not any(copies.iterdir())
