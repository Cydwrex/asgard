"""Command line, self-check, logging and bundled resources (phase 8)."""

from __future__ import annotations

import io
import logging
import sys
import threading
from pathlib import Path

import pytest

from asgard import __version__
from asgard.app import main, parse_args
from asgard.logsetup import LOGGER_NAME, install_exception_hooks, setup_logging
from asgard.resources import FONT_FILES, font_path, sample_rules_path
from asgard.selfcheck import run_self_check


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"Asgard {__version__}"


def test_qt_options_pass_through() -> None:
    args = parse_args(["-style", "fusion", "--self-check"])
    assert args.self_check and not args.no_gui_check


def test_self_check_passes_without_gui() -> None:
    out = io.StringIO()
    assert run_self_check(out, gui=False) == 0
    text = out.getvalue()
    assert "Self-check passed." in text
    assert "[FAIL]" not in text
    for name in ("hashing", "database integrity", "signature verifier", "reports", "fonts"):
        assert name in text


def test_self_check_reports_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    import asgard.selfcheck as selfcheck

    def broken(_work: Path) -> str:
        raise RuntimeError("simulated missing data file")

    monkeypatch.setattr(selfcheck, "_fonts", broken)
    out = io.StringIO()
    assert run_self_check(out, gui=False) == 1
    assert "[FAIL] bundled fonts: RuntimeError: simulated missing data file" in out.getvalue()
    assert "Self-check FAILED: 1" in out.getvalue()


def test_self_check_command_line(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--self-check", "--no-gui-check"]) == 0
    assert "Self-check passed." in capsys.readouterr().out


def test_log_file_and_exception_hooks(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "asgard.log"
    old_hook, old_thread_hook = sys.excepthook, threading.excepthook
    seen: list[tuple[str, str]] = []
    try:
        assert setup_logging(log_file) == log_file
        install_exception_hooks(lambda summary, where: seen.append((summary, where)), log_file)
        try:
            raise ValueError("boom")
        except ValueError as exc:
            sys.excepthook(type(exc), exc, exc.__traceback__)
        worker = threading.Thread(target=lambda: 1 / 0)
        worker.start()
        worker.join()
    finally:
        sys.excepthook, threading.excepthook = old_hook, old_thread_hook
        for handler in logging.getLogger(LOGGER_NAME).handlers:
            handler.flush()
    text = log_file.read_text(encoding="utf-8")
    assert "starting" in text and "ValueError: boom" in text and "ZeroDivisionError" in text
    assert seen == [("ValueError: boom", str(log_file)),
                    ("ZeroDivisionError: division by zero", str(log_file))]  # fmt: skip


def test_unwritable_log_folder_falls_back_to_stderr(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("not a folder")
    assert setup_logging(blocker / "asgard.log") is None


def test_bundled_resources_exist() -> None:
    for kind in FONT_FILES:
        assert font_path(kind).is_file() and font_path(kind).stat().st_size > 100_000
    assert (font_path("regular").parent / "Inter-OFL.txt").is_file()
    assert (sample_rules_path() / "samples.yar").is_file()


def test_pdf_uses_bundled_fonts() -> None:
    from asgard.reporting.pdf_exporter import _FONT_SETS, find_fonts

    assert _FONT_SETS[0][0] == str(font_path("regular"))
    assert find_fonts().unicode


def test_sample_rules_compile() -> None:
    yara_scan = pytest.importorskip("asgard.modules.yara_scan")
    if not yara_scan.availability()[0]:
        pytest.skip(yara_scan.availability()[1])
    rules = yara_scan.RuleSet.load(sample_rules_path())
    assert rules.rule_count == 5
