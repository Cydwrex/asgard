"""Module F: rule loading and scanning with yara-python."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from asgard.modules.yara_scan import (
    RuleCompileError,
    RuleSet,
    YaraScanner,
    availability,
    summarize,
)
from asgard.platform import get_platform_adapter

AVAILABLE, REASON = availability()
pytestmark = pytest.mark.skipif(not AVAILABLE, reason=REASON)

RULES = Path(__file__).resolve().parent.parent / "fixtures" / "yara"
PE = Path(__file__).resolve().parent.parent / "fixtures" / "pe"


def _scanner(rules: RuleSet, **kwargs: int) -> YaraScanner:
    return YaraScanner(get_platform_adapter(), rules, **kwargs)


def test_availability_names_the_engine() -> None:
    assert "yara-python" in REASON and "YARA" in REASON


def test_documented_yara_modules_are_present(tmp_path: Path) -> None:
    import yara

    assert {"pe", "elf", "math", "hash", "dotnet"} <= set(yara.modules)
    rule = tmp_path / "modules.yar"
    rule.write_text('import "pe"\nimport "hash"\nrule m { condition: pe.is_pe }')
    result = _scanner(RuleSet.load(rule)).scan(str(PE / "lib.dll"))
    assert [m.rule for m in result.matches] == ["m"]


def test_folder_of_rules_gets_one_namespace_per_file() -> None:
    rules = RuleSet.load(RULES)
    assert [f.namespace for f in rules.files] == ["extra.yara", "lab.yar"]
    assert rules.rule_count == 3
    assert len(rules.sha256) == 64
    single = RuleSet.load(RULES / "lab.yar")
    assert [f.namespace for f in single.files] == ["lab.yar"]
    assert single.rule_count == 2


def test_ruleset_hash_follows_content_not_location(tmp_path: Path) -> None:
    copy = tmp_path / "copy"
    shutil.copytree(RULES, copy)
    assert RuleSet.load(copy).sha256 == RuleSet.load(RULES).sha256
    (copy / "extra.yara").write_text(
        (copy / "extra.yara").read_text().replace("version two", "version 2")
    )
    assert RuleSet.load(copy).sha256 != RuleSet.load(RULES).sha256


def test_bad_rules_are_refused(tmp_path: Path) -> None:
    broken = tmp_path / "broken.yar"
    broken.write_text("rule broken { condition: nonsense_identifier }")
    with pytest.raises(RuleCompileError, match="syntax error"):
        RuleSet.load(broken)
    including = tmp_path / "inc.yar"
    including.write_text('include "lab.yar"\nrule x { condition: true }')
    with pytest.raises(RuleCompileError):
        RuleSet.load(including)
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "notes.txt").write_text("no rules here")
    with pytest.raises(RuleCompileError, match=r"no \.yar"):
        RuleSet.load(empty)
    with pytest.raises(RuleCompileError, match="does not exist"):
        RuleSet.load(tmp_path / "missing")
    latin1 = tmp_path / "latin1.yar"
    latin1.write_bytes(b'rule l { strings: $a = "\xe9" condition: $a }')
    with pytest.raises(RuleCompileError, match="cannot read"):
        RuleSet.load(latin1)


def test_scan_reports_rule_meta_tags_and_strings(tmp_path: Path) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"header ASGARD-TEST-MARKER middle ASGARD-HEX end")
    result = _scanner(RuleSet.load(RULES)).scan(str(sample))
    assert result.scanned and len(result.matches) == 1
    match = result.matches[0]
    assert (match.rule, match.namespace, match.tags) == ("Asgard_Test_Marker", "lab.yar",
                                                        ("lab", "test"))  # fmt: skip
    assert match.meta["score"] == 50 and "marker" in str(match.meta["description"])
    assert {(s["identifier"], s["offset"]) for s in match.strings} == {
        ("$marker", 7), ("$hex", 33),
    }  # fmt: skip
    row = match.as_row()
    assert row["tags"] == "lab test" and '"score":50' in row["meta_json"]


def test_scan_pe_fixture_and_clean_file(tmp_path: Path) -> None:
    scanner = _scanner(RuleSet.load(RULES))
    rules = {m.rule for m in scanner.scan(str(PE / "app_v2.exe")).matches}
    assert rules == {"Asgard_Test_PE", "Asgard_Test_Greeting"}
    clean = tmp_path / "clean.txt"
    clean.write_text("nothing to see")
    result = scanner.scan(str(clean))
    assert result.scanned and result.matches == ()


def test_large_missing_and_timed_out_files_are_reported(tmp_path: Path) -> None:
    rules = RuleSet.load(RULES)
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 2048)
    skipped = _scanner(rules, max_bytes=1024).scan(str(big))
    assert not skipped.scanned and "larger than 1024" in (skipped.skipped or "")
    missing = _scanner(rules).scan(str(tmp_path / "gone.bin"))
    assert missing.error is not None and missing.error.startswith("VANISHED")

    class SlowRules:
        def match(self, **_kwargs: object) -> list[object]:
            import yara

            raise yara.TimeoutError("timeout")

    slow = RuleSet(rules.files, rules.sha256, rules.rule_count, SlowRules())
    timed_out = _scanner(slow, timeout_s=1).scan(str(big))
    assert timed_out.error is not None and timed_out.error.startswith("TIMEOUT")
    assert summarize([skipped, missing, timed_out]) == {
        "scanned": 0, "matched_files": 0, "matches": 0, "skipped": 1, "errors": 2,
    }  # fmt: skip
