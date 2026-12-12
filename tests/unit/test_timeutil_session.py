"""Time helpers and analysis session identity."""

from __future__ import annotations

import uuid
from datetime import datetime

import pytest

from asgard.core.session import AnalysisSession, EnvironmentInfo
from asgard.core.timeutil import ns_to_iso, to_iso, utc_now_iso


def test_iso_format_is_utc_with_microseconds() -> None:
    stamp = utc_now_iso()
    assert stamp.endswith("Z") and len(stamp) == 27


def test_naive_datetime_is_rejected() -> None:
    with pytest.raises(ValueError):
        to_iso(datetime(2026, 1, 1))  # intentionally naive


def test_ns_to_iso() -> None:
    assert ns_to_iso(None) is None
    assert ns_to_iso(1_000_000_000_123_456_789) == "2001-09-09T01:46:40.123456Z"


def test_each_session_gets_a_unique_uuid4() -> None:
    first, second = AnalysisSession(), AnalysisSession()
    assert first.run_id != second.run_id
    assert uuid.UUID(first.run_id).version == 4


def test_environment_is_collected() -> None:
    env = EnvironmentInfo.collect().as_dict()
    assert env["os_name"] and env["python_version"] and env["app_version"]
