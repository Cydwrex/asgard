"""Time helpers. Asgard stores every timestamp in UTC."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Current time as an aware UTC datetime."""
    return datetime.now(UTC)


def to_iso(moment: datetime) -> str:
    """ISO 8601 with microseconds and a ``Z`` suffix, e.g. ``2026-12-12T14:31:22.123456Z``."""
    if moment.tzinfo is None:
        raise ValueError("naive datetimes are not allowed; use UTC")
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def utc_now_iso() -> str:
    """Shortcut for ``to_iso(utc_now())``."""
    return to_iso(utc_now())


def ns_to_iso(ns: int | None) -> str | None:
    """Convert a file-system timestamp in nanoseconds since the epoch to ISO 8601 UTC."""
    if ns is None:
        return None
    seconds, remainder = divmod(ns, 1_000_000_000)
    moment = datetime.fromtimestamp(seconds, UTC).replace(microsecond=remainder // 1000)
    return to_iso(moment)
