"""Görev 2: capa, YARA, paketlenme şüphesi ve multiprocessing zaman aşımı testleri."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from core._proc_utils import run_with_timeout
from core.pe_analyzer import analyze_pe_file
from tests.test_pe_analyzer import _build_minimal_pe


def _slow_worker(sleep_seconds: float) -> str:
    """macOS spawn multiprocessing zaman aşımı testi için modül-üstü yavaş fonksiyon."""
    time.sleep(sleep_seconds)
    return "done"


def _large_payload_worker(size_bytes: int) -> bytes:
    """macOS spawn büyük sonuç (1 MB+) testi için modül-üstü fonksiyon."""
    return b"A" * size_bytes


def _crash_worker(exit_code: int) -> None:
    """macOS spawn beklenmeyen çökme testi için modül-üstü fonksiyon."""
    os._exit(exit_code)


def _build_pe_with_section_flags(
    *,
    section_flags: int,
    payload: bytes,
    with_imports: bool = True,
) -> bytes:
    """Belirli bölüm bayrakları ve isteğe bağlı import tablosu ile PE32 üretir."""
    raw = bytearray(_build_minimal_pe(with_imports_and_exports=with_imports, payload=payload))
    # Tek section header offset'i: e_lfanew(0x80) + 4(PE) + 20(COFF) + 224(Opt) = 0x178
    # Characteristics alanı section header içinde +36 offsetindedir.
    import struct

    struct.pack_into("<I", raw, 0x80 + 4 + 20 + 224 + 36, section_flags)
    return bytes(raw)


def test_capa_and_yara_matches_with_unique_ids_and_externals(tmp_path: Path) -> None:
    payload = b"UNIQUE_CAPA_MARKER_XYZ\x00UNIQUE_YARA_MARKER_ABC\x00"
    pe_path = tmp_path / "target_sample.exe"
    pe_path.write_bytes(_build_minimal_pe(payload=payload))

    capa_rules = tmp_path / "capa_rules"
    capa_rules.mkdir()
    (capa_rules / ".rules_version").write_text("v10.0.0-test", encoding="utf-8")
    (capa_rules / "marker.yml").write_text(
        "rule:\n"
        "  meta:\n"
        "    name: detect test marker\n"
        "    namespace: test/marker\n"
        "    att&ck:\n"
        "      - Execution::T1059\n"
        "    mbc:\n"
        "      - Process::C0017\n"
        "    scopes:\n"
        "      static: file\n"
        "      dynamic: file\n"
        "  features:\n"
        "    - string: UNIQUE_CAPA_MARKER_XYZ\n",
        encoding="utf-8",
    )

    yara_rules = tmp_path / "yara_rules"
    yara_rules.mkdir()
    (yara_rules / ".rules_version").write_text("deadbeef", encoding="utf-8")
    (yara_rules / "valid_ext.yar").write_text(
        "rule DetectTargetWithExternals : testtag {\n"
        "  meta:\n"
        '    description = "Harici degisken testi"\n'
        "  strings:\n"
        '    $m = "UNIQUE_YARA_MARKER_ABC"\n'
        "  condition:\n"
        '    $m and filename == "target_sample.exe"\n'
        "}\n",
        encoding="utf-8",
    )
    # Bozuk / uyumsuz bir kural dosyası da ekleyelim; atlanıp warnings'e tek satır yazılmalı
    (yara_rules / "broken_rule.yar").write_text(
        "rule BrokenRule { condition: undefined_ident_xyz }\n",
        encoding="utf-8",
    )

    res = analyze_pe_file(
        pe_path,
        capa_rules_dir=capa_rules,
        yara_rules_dir=yara_rules,
    )

    assert res["schema_version"] == "1.4.0"
    assert res["status"] == "ok"
    assert res["tools"]["capa"]["status"] == "ok"
    assert res["tools"]["capa"]["rules_version"] == "v10.0.0-test"
    assert res["tools"]["capa"]["duration_seconds"] >= 0.0

    assert res["tools"]["yara"]["status"] == "ok"
    assert res["tools"]["yara"]["rules_version"] == "deadbeef"
    assert res["tools"]["yara"]["duration_seconds"] >= 0.0

    assert len(res["capabilities"]) == 1
    cap = res["capabilities"][0]
    assert cap["id"] == "CAPA-001"
    assert cap["name"] == "detect test marker"
    assert cap["matches_count"] >= 1
    assert len(cap["addresses"]) <= 20

    assert len(res["yara_matches"]) == 1
    ym = res["yara_matches"][0]
    assert ym["id"] == "YARA-001"
    assert ym["rule"] == "DetectTargetWithExternals"
    assert "testtag" in ym["tags"]
    assert ym["strings_matched"][0]["identifier"] == "$m"

    # Atlanan kural dosyası warnings'e tek satır yazılmalı
    skipped_warnings = [w for w in res["warnings"] if "atlandı" in w.lower() and "1 kural" in w.lower()]
    assert len(skipped_warnings) == 1

    # Mevcut ID'lerin korunduğunu doğrula
    assert res["sections"][0]["id"] == "SEC-001"
    assert res["strings"]["ascii"][0]["id"] == "STR-001"


def test_missing_rules_marks_partial_and_other_tool_runs(tmp_path: Path) -> None:
    pe_path = tmp_path / "sample.exe"
    pe_path.write_bytes(_build_minimal_pe(payload=b"YARA_ONLY_HIT\x00"))

    yara_rules = tmp_path / "yara_only"
    yara_rules.mkdir()
    (yara_rules / "hit.yar").write_text(
        'rule OnlyYaraHit { strings: $a = "YARA_ONLY_HIT" condition: $a }\n',
        encoding="utf-8",
    )

    res = analyze_pe_file(
        pe_path,
        capa_rules_dir=tmp_path / "nonexistent_capa",
        yara_rules_dir=yara_rules,
    )

    assert res["status"] == "partial"
    assert res["tools"]["capa"]["status"] == "skipped"
    assert res["capabilities"] == []
    assert res["tools"]["yara"]["status"] == "ok"
    assert len(res["yara_matches"]) == 1
    assert any("capa kural klasörü bulunamadı" in w.lower() for w in res["warnings"])


def test_multiprocessing_timeout_on_macos(tmp_path: Path) -> None:
    # 1) Doğrudan macOS spawn multiprocessing zaman aşımı testi
    status, _ = run_with_timeout(_slow_worker, (5.0,), timeout_seconds=0.15)
    assert status == "timeout"

    # 2) analyze_pe_file içinde çok kısa zaman aşımı ile timeout durumu
    pe_path = tmp_path / "timeout.exe"
    pe_path.write_bytes(_build_minimal_pe())

    res = analyze_pe_file(pe_path, capa_timeout=0.001)
    assert res["status"] == "partial"
    assert res["tools"]["capa"]["status"] == "timeout"
    assert any("zaman aşımı" in w.lower() for w in res["warnings"])
    # YARA yine de çalışıp tamamlanmış olmalı
    assert res["tools"]["yara"]["status"] == "ok"


def test_run_with_timeout_large_payload() -> None:
    size = 1024 * 1024
    status, payload = run_with_timeout(_large_payload_worker, (size,), timeout_seconds=15.0)
    assert status == "ok"
    assert payload == b"A" * size


def test_run_with_timeout_crash_preserves_exitcode() -> None:
    status, err = run_with_timeout(_crash_worker, (7,), timeout_seconds=5.0)
    assert status == "error"
    assert err == "Alt süreç beklenmeyen şekilde sonlandı (çıkış kodu: 7)."


def test_capa_address_limit_20_preserves_matches_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # _execute_capa_worker sonucunu 25 adresli sahte bulguyla test et
    pe_path = tmp_path / "many_addrs.exe"
    pe_path.write_bytes(_build_minimal_pe())

    fake_addrs = [f"0x{0x401000 + i * 4:08x}" for i in range(25)]
    fake_payload = {
        "capabilities": [
            {
                "id": "CAPA-001",
                "name": "many matches",
                "namespace": "test/many",
                "scope": "function",
                "mbc": [],
                "attack": [],
                "matches_count": len(fake_addrs),
                "addresses": fake_addrs[:20],
            }
        ],
        "sigs_count": 1,
    }

    monkeypatch.setattr(
        "core.capa_runner.run_with_timeout",
        lambda fn, args, timeout: ("ok", fake_payload),
    )

    res = analyze_pe_file(pe_path)
    assert len(res["capabilities"]) == 1
    assert res["capabilities"][0]["matches_count"] == 25
    assert len(res["capabilities"][0]["addresses"]) == 20


def test_packing_suspicion_only_checks_executable_section_entropy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    high_entropy_bytes = os.urandom(4096)

    # 1) Yüksek entropi ama section çalıştırılabilir DEĞİL (yalnızca READ = 0x40000000),
    # import sayısı eşiğin üzerinde (3 import var, eşiği 2 yapıyoruz ki yalnızca entropi test edilsin)
    monkeypatch.setattr("core.pe_analyzer.PACKING_MIN_IMPORT_COUNT", 2)
    non_exec_pe = tmp_path / "non_exec_high_ent.exe"
    non_exec_pe.write_bytes(
        _build_pe_with_section_flags(
            section_flags=0x40000000,
            payload=high_entropy_bytes,
            with_imports=True,
        )
    )
    res1 = analyze_pe_file(non_exec_pe)
    assert res1["pe"]["packing_suspicion"]["suspected"] is False
    assert res1["pe"]["packing_suspicion"]["reasons"] == []

    # 2) Yüksek entropi VE çalıştırılabilir (EXECUTE | READ = 0x60000020) + az import (0)
    exec_pe = tmp_path / "packed_suspect.exe"
    exec_pe.write_bytes(
        _build_pe_with_section_flags(
            section_flags=0x60000020,
            payload=high_entropy_bytes,
            with_imports=False,
        )
    )
    res2 = analyze_pe_file(exec_pe)
    assert res2["pe"]["packing_suspicion"]["suspected"] is True
    reasons_text = " ".join(res2["pe"]["packing_suspicion"]["reasons"]).lower()
    assert "entropi" in reasons_text
    assert "import" in reasons_text
    assert any("paketlenme şüphesi" in w.lower() for w in res2["warnings"])
