"""Module B: Software Version Comparison (tree diff plus PE structure diff)."""

from asgard.modules.version_compare.comparator import VersionComparator, VersionComparison
from asgard.modules.version_compare.pe_analyzer import (
    PEInfo,
    SectionInfo,
    analyze_pe,
    diff_pe,
    looks_like_pe,
    parse_pe,
)

__all__ = [
    "PEInfo",
    "SectionInfo",
    "VersionComparator",
    "VersionComparison",
    "analyze_pe",
    "diff_pe",
    "looks_like_pe",
    "parse_pe",
]
