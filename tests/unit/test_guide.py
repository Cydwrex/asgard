"""The user guide (docs/KULLANIM_KILAVUZU.md) and its PDF build."""

from __future__ import annotations

import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "KULLANIM_KILAVUZU.md"


def test_guide_covers_every_module_and_the_clear_button() -> None:
    text = GUIDE.read_text(encoding="utf-8")
    for heading in ("Dosya Bütünlüğü (Modül A)", "Yazılım Karşılaştırma (Modül B)",
                    "Delil Analizi (Modül C)", "Dijital İmza (Modül D)",
                    "Üstveri Analizi (Modül E)", "YARA Tarayıcı (Modül F)",
                    "Risk Değerlendirme (Modül G)", "Klasör İzleme (Modül H)",
                    "Analiz Geçmişi", "Raporlar", "Ayarlar"):  # fmt: skip
        assert heading in text, heading
    assert "Sonuçları temizle" in text
    assert text.count("```") % 2 == 0  # every example block is closed


def test_guide_pdf_builds(tmp_path: Path) -> None:
    module = runpy.run_path(str(ROOT / "packaging" / "build_guide.py"))
    output = module["build"](tmp_path / "guide.pdf")
    data = output.read_bytes()
    assert data.startswith(b"%PDF")
    assert data.count(b"/Type /Page") - data.count(b"/Type /Pages") >= 10
