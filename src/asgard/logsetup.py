"""Log file and handling of unexpected errors.

Analyses already report expected problems (unreadable files, bad rules) in
their results. This module catches what nobody expected: the error is written
to a rotating log file with its traceback, and the GUI shows a message instead
of disappearing silently.
"""

from __future__ import annotations

import logging
import sys
import threading
from collections.abc import Callable
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType

from platformdirs import user_log_dir

from asgard import __version__
from asgard.config.settings import APP_DIR_NAME

LOGGER_NAME = "asgard"
MAX_LOG_BYTES = 1_000_000
LOG_BACKUPS = 5

Notifier = Callable[[str, str], None]  # (summary, log path)


def default_log_path() -> Path:
    """Per-user log file, e.g. ``~/.local/state/Asgard/log/asgard.log`` on Linux."""
    return Path(user_log_dir(APP_DIR_NAME, appauthor=False)) / "asgard.log"


def setup_logging(path: Path | None = None, level: int = logging.INFO) -> Path | None:
    """Attach a rotating file handler to the ``asgard`` logger; returns the file used.

    A log folder that cannot be created never stops the application: logging
    then goes to stderr only and ``None`` is returned.
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    for old in list(logger.handlers):
        logger.removeHandler(old)
        old.close()
    target = path or default_log_path()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = RotatingFileHandler(
            target, maxBytes=MAX_LOG_BYTES, backupCount=LOG_BACKUPS, encoding="utf-8"
        )
        used: Path | None = target
    except OSError:
        handler = logging.StreamHandler(sys.stderr)
        used = None
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.info("Asgard %s starting (Python %s, %s)", __version__, sys.version.split()[0],
                sys.platform)  # fmt: skip
    return used


def install_exception_hooks(notify: Notifier | None = None, log_path: Path | None = None) -> None:
    """Log uncaught exceptions of the main and worker threads, then call ``notify``."""
    logger = logging.getLogger(LOGGER_NAME)
    where = str(log_path) if log_path else "standard error"

    def handle(kind: type[BaseException], value: BaseException, tb: TracebackType | None) -> None:
        if issubclass(kind, KeyboardInterrupt):
            sys.__excepthook__(kind, value, tb)
            return
        logger.critical("Unexpected error", exc_info=(kind, value, tb))
        if notify is not None:
            try:
                notify(f"{kind.__name__}: {value}", where)
            except Exception:  # the notifier itself must not raise from a hook
                logger.exception("could not show the error message")

    def handle_thread(args: threading.ExceptHookArgs) -> None:
        if args.exc_value is not None:
            handle(args.exc_type, args.exc_value, args.exc_traceback)

    sys.excepthook = handle
    threading.excepthook = handle_thread
