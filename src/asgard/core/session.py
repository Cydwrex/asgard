"""Analysis session: unique id, timing and environment of one analysis run."""

from __future__ import annotations

import getpass
import platform
import socket
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any

from asgard import __version__
from asgard.core.timeutil import utc_now_iso


def current_actor() -> str:
    """Operating-system user running the analysis (best effort)."""
    try:
        return getpass.getuser()
    except Exception:  # getuser() can raise on exotic setups; never block an analysis
        return "unknown"


@dataclass(frozen=True, slots=True)
class EnvironmentInfo:
    """Facts about the machine recorded with every run and report."""

    os_name: str
    os_version: str
    os_release: str
    hostname: str
    machine: str
    python_version: str
    app_version: str

    @classmethod
    def collect(cls) -> EnvironmentInfo:
        """Gather information about the current host."""
        return cls(
            os_name=platform.system(),
            os_version=platform.version(),
            os_release=platform.release(),
            hostname=socket.gethostname(),
            machine=platform.machine(),
            python_version=sys.version.split()[0],
            app_version=__version__,
        )

    def as_dict(self) -> dict[str, Any]:
        """Plain mapping for JSON storage."""
        return {
            "os_name": self.os_name,
            "os_version": self.os_version,
            "os_release": self.os_release,
            "hostname": self.hostname,
            "machine": self.machine,
            "python_version": self.python_version,
            "app_version": self.app_version,
        }


@dataclass(frozen=True, slots=True)
class AnalysisSession:
    """Identity of one analysis. ``run_id`` is a random UUID4 string."""

    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    started_at: str = field(default_factory=utc_now_iso)
    actor: str = field(default_factory=current_actor)
    environment: EnvironmentInfo = field(default_factory=EnvironmentInfo.collect)
