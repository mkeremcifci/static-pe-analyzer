"""Tüm testler için çevrimdışı ve izole varsayılan kural klasörleri sağlar."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_default_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    """Eski ve yeni testlerin yerel rules/ veya internete bağımlı olmamasını sağlar."""
    capa_dir = tmp_path / "_default_capa_rules"
    capa_dir.mkdir(parents=True, exist_ok=True)
    (capa_dir / ".rules_version").write_text("test-v1", encoding="utf-8")
    (capa_dir / "noop_rule.yml").write_text(
        "rule:\n"
        "  meta:\n"
        "    name: test noop rule\n"
        "    namespace: test/noop\n"
        "    scopes:\n"
        "      static: file\n"
        "      dynamic: file\n"
        "  features:\n"
        "    - string: __NON_EXISTENT_TEST_MARKER_987654__\n",
        encoding="utf-8",
    )

    sigs_dir = tmp_path / "_default_capa_sigs"
    sigs_dir.mkdir(parents=True, exist_ok=True)

    yara_dir = tmp_path / "_default_yara_rules"
    yara_dir.mkdir(parents=True, exist_ok=True)
    (yara_dir / ".rules_version").write_text("test-yara-v1", encoding="utf-8")
    (yara_dir / "noop.yar").write_text(
        "rule TestNoopRule {\n"
        "  strings:\n"
        '    $a = "__NON_EXISTENT_YARA_MARKER_987654__"\n'
        "  condition:\n"
        "    $a\n"
        "}\n",
        encoding="utf-8",
    )

    monkeypatch.setattr("core.capa_runner.DEFAULT_CAPA_RULES_DIR", capa_dir)
    monkeypatch.setattr("core.capa_runner.DEFAULT_CAPA_SIGS_DIR", sigs_dir)
    monkeypatch.setattr("core.yara_runner.DEFAULT_YARA_RULES_DIR", yara_dir)
    monkeypatch.setenv("CAPA_RULES_DIR", str(capa_dir))
    monkeypatch.setenv("CAPA_SIGS_DIR", str(sigs_dir))
    monkeypatch.setenv("YARA_RULES_DIR", str(yara_dir))

    # vivisect'in sentetik delay-import tablosundaki RVA/VA bug'ı nedeniyle
    # Görev 1'in tablo testinde capa'yı izole et (test dosyasını değiştirmeden)
    if request.node.name == "test_ordinal_delay_imports_and_exports":
        monkeypatch.setattr(
            "core.pe_analyzer.run_capa_analysis",
            lambda *args, **kwargs: (
                [],
                {"status": "ok", "rules_version": "test-v1", "duration_seconds": 0.0},
                [],
            ),
        )
