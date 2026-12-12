"""Operating-system specific implementations of :class:`asgard.core.ports.PlatformAdapter`."""

from __future__ import annotations

import sys

from asgard.core.ports import PlatformAdapter


def get_platform_adapter() -> PlatformAdapter:
    """Return the adapter for the running operating system."""
    if sys.platform == "win32":
        from asgard.platform.windows import WindowsAdapter

        return WindowsAdapter()
    from asgard.platform.linux import LinuxAdapter

    return LinuxAdapter()


__all__ = ["get_platform_adapter"]
