"""PySide6 masaüstü arayüzü, iptal mekanizması ve güvenlik/kaçış testleri."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import PySide6
import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

os.environ.setdefault(
    "QT_QPA_PLATFORM_PLUGIN_PATH",
    str(Path(PySide6.__file__).resolve().parent / "Qt" / "plugins" / "platforms"),
)

from core._proc_utils import AnalysisCancelledError, run_with_timeout
from core.ai_reporter import prepare_ai_payload
from core.config import MAX_AI_PAYLOAD_BYTES
from ui.ai_consent_dialog import AIConsentDialog
from ui.exporters import export_html, export_json, render_html_report
from ui.main_window import MainWindow
from ui.text_utils import set_plain_tooltip


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _sleep_and_record_pid(pid_file: str, duration: float) -> str:
    """Alt süreçte PID'yi dosyaya yazar ve uzun süre uyur (iptal testi için)."""
    Path(pid_file).write_text(str(os.getpid()), encoding="utf-8")
    time.sleep(duration)
    return "done"


def _sample_analysis_result() -> dict[str, Any]:
    return {
        "schema_version": "1.4.0",
        "status": "ok",
        "error": None,
        "file": {
            "name": "test_<script>alert(1)</script>.exe",
            "size_bytes": 4096,
            "md5": "0" * 32,
            "sha256": "1" * 64,
            "type": "EXE",
        },
        "pe": {
            "architecture": "x64",
            "compile_time_utc": "2024-01-01T00:00:00Z",
            "compile_time_note": "Derlenme zamanı notu",
            "subsystem": "WINDOWS_GUI",
            "has_signature": False,
            "signature_note": "İmza tablosu bulunamadı.",
            "is_dotnet": False,
            "is_dotnet_apphost": False,
            "dotnet_apphost_target": None,
            "analysis_scope": "full",
            "packing_suspicion": {"suspected": False, "reasons": []},
            "overlay": {
                "present": False,
                "offset": None,
                "size_bytes": 0,
                "ratio": 0.0,
                "entropy": None,
                "significant": False,
            },
            "compressed_resources": {
                "present": False,
                "total_size_bytes": 0,
                "ratio": 0.0,
                "significant": False,
                "entries": [],
            },
        },
        "sections": [
            {
                "id": "SEC-001",
                "name": ".text",
                "virtual_size": 1024,
                "raw_size": 1024,
                "entropy": 6.1,
                "permissions": ["R", "X"],
            }
        ],
        "imports": [
            {
                "dll": "KERNEL32.dll",
                "is_delayed": False,
                "functions": [{"id": "IMP-001", "name": "CreateProcessW", "ordinal": None}],
            }
        ],
        "exports": [],
        "strings": {
            "ascii": [
                {
                    "id": "STR-001",
                    "value": "<a href='https://evil.example'>tikla</a>",
                    "encoding": "ascii",
                    "offset": "0x00000100",
                    "truncated": False,
                }
            ],
            "utf16": [],
            "urls": [
                {
                    "id": "IOC-001",
                    "value": "https://evil.example/payload",
                    "string_id": "STR-001",
                }
            ],
            "ips": [],
            "registry_paths": [],
            "file_paths": [],
        },
        "capabilities": [
            {
                "id": "CAPA-001",
                "name": "create process",
                "namespace": "host-interaction/process/create",
                "scope": "function",
                "mbc": [],
                "attack": ["Execution::Command [T1059]"],
                "matches_count": 1,
                "addresses": ["0x00401000"],
            }
        ],
        "yara_matches": [
            {
                "id": "YARA-001",
                "rule": "SUSP_Test_Rule",
                "namespace": "default",
                "tags": ["test"],
                "meta": {"description": "<b>Test</b>"},
                "strings_matched": [],
            }
        ],
        "tools": {
            "capa": {"status": "ok", "rules_version": "v9.4.0", "duration_seconds": 1.0},
            "yara": {"status": "ok", "rules_version": "abc123", "duration_seconds": 0.2},
        },
        "limits": {},
        "warnings": ["Dosya uyarısı: <img src=x onerror=alert(1)>"],
        "risk": "şüpheli",
        "risk_reasons": [
            {
                "rule": "OTHER_YARA_MATCH",
                "reason": "Şüpheli YARA eşleşmesi bulundu.",
                "evidence_ids": ["YARA-001"],
            }
        ],
        "recommendation": "Şüpheli göstergeler tespit edildi.",
    }


def test_core_does_not_import_ui() -> None:
    core_dir = Path(__file__).resolve().parent.parent / "core"
    for py_file in core_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("ui"), f"{py_file} ui modülünü içe aktarıyor"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.startswith("ui"), f"{py_file} ui modülünü içe aktarıyor"


def test_subprocess_cancellation_terminates_child(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    cancel_event = threading.Event()

    def _trigger_cancel() -> None:
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        cancel_event.set()

    canceller = threading.Thread(target=_trigger_cancel, daemon=True)
    canceller.start()

    started = time.monotonic()
    status, payload = run_with_timeout(
        _sleep_and_record_pid,
        (str(pid_file), 30.0),
        timeout_seconds=30.0,
        cancel_event=cancel_event,
    )
    elapsed = time.monotonic() - started
    canceller.join(timeout=2.0)

    assert status == "cancelled"
    assert payload is None
    assert elapsed < 5.0
    assert pid_file.exists()

    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    # Alt süreç gerçekten sonlanmış olmalı
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_window_tabs_risk_and_evidence_click(qapp: QApplication, tmp_path: Path) -> None:
    sample_file = tmp_path / "ornek.exe"
    sample_file.write_bytes(b"MZ" + b"\x00" * 64)
    fake_result = _sample_analysis_result()

    window = MainWindow(analyze_fn=lambda *a, **kw: fake_result)
    assert [window.tabs.tabText(i) for i in range(window.tabs.count())] == [
        "Özet",
        "Teknik detay",
        "IOC'ler",
        "Ham JSON",
    ]

    window.select_file(sample_file)
    window._on_analysis_finished(window._analysis_run_id, fake_result)

    assert "ŞÜPHELİ" in window.risk_badge.text()
    assert window.risk_reasons_list.count() == 1
    assert "OTHER_YARA_MATCH" in window.risk_reasons_list.item(0).text()

    # Risk nedenine tıklayınca kanıt içeriği sağ panelde görünmeli
    item = window.risk_reasons_list.item(0)
    window._on_evidence_item_clicked(item)
    evidence_text = window.evidence_panel.content_edit.toPlainText()
    assert "[YARA-001]" in evidence_text
    assert "SUSP_Test_Rule" in evidence_text
    window.close()


def test_narrative_verified_not_shown_as_dogrulandi(qapp: QApplication) -> None:
    fake_result = _sample_analysis_result()
    fake_result["ai_status"] = {
        "status": "ok",
        "model": "gemini-3.5-flash-lite",
        "error": None,
        "duration_seconds": 0.5,
    }
    fake_result["ai_report"] = {
        "summary": "Özet metni",
        "likely_purpose": "Amaç metni",
        "findings": [
            {
                "claim": "Süreç oluşturma yeteneği mevcut.",
                "evidence_ids": ["CAPA-001"],
                "confidence": "orta",
            }
        ],
        "unknowns": [],
        "validation": {"narrative_verified": True, "removed_findings": []},
    }

    window = MainWindow()
    window._current_result = fake_result
    window._populate_result(fake_result)

    assert "doğrulandı" not in window.ai_validation_label.text().lower()
    assert "kanıtlamaz" in window.ai_validation_label.text().lower()
    assert "yanlış" in window.ai_disclaimer_label.text().lower()

    # AI bulgusuna tıklayınca CAPA-001 kanıtı görünmeli
    ai_item = window.ai_findings_list.item(0)
    window._on_evidence_item_clicked(ai_item)
    assert "[CAPA-001]" in window.evidence_panel.content_edit.toPlainText()
    assert "create process" in window.evidence_panel.content_edit.toPlainText()
    window.close()


def test_stale_analysis_and_ai_results_ignored_on_new_file_or_cancel(
    qapp: QApplication, tmp_path: Path
) -> None:
    file_a = tmp_path / "a.exe"
    file_b = tmp_path / "b.exe"
    file_a.write_bytes(b"MZ")
    file_b.write_bytes(b"MZ")

    result_a = _sample_analysis_result()
    result_a["file"]["name"] = "a.exe"

    window = MainWindow()
    window.select_file(file_a)
    old_analysis_id = window._analysis_run_id

    # Yeni dosya seçilince eski analiz sonucu ekrana yazılmamalı
    window.select_file(file_b)
    window._on_analysis_finished(old_analysis_id, result_a)
    assert window._current_result is None
    assert window.raw_json_edit.toPlainText() == ""

    # İptal edilince de eski analiz sonucu ve eski AI sonucu yazılmamalı
    window._current_result = result_a
    old_ai_id = window._ai_run_id
    window.select_file(file_b)
    window._on_ai_finished(
        old_ai_id,
        {"status": "ok", "model": "m", "error": None, "duration_seconds": 0.1},
        {"summary": "ESKİ AI", "likely_purpose": "-", "findings": [], "unknowns": [], "validation": {"narrative_verified": True, "removed_findings": []}},
        [],
    )
    assert window._current_result is None
    assert window.ai_summary_edit.toPlainText() == ""
    window.close()


def test_consent_dialog_shows_exact_payload_and_works_without_api_key(
    qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("ui.ai_consent_dialog.load_dotenv", lambda **kw: False)
    fake_result = _sample_analysis_result()
    expected_payload, _ = prepare_ai_payload(fake_result, max_payload_bytes=MAX_AI_PAYLOAD_BYTES)

    dialog = AIConsentDialog(fake_result, max_payload_bytes=MAX_AI_PAYLOAD_BYTES)
    assert dialog.dry_run_data["contents_payload"] == expected_payload
    assert json.loads(dialog.payload_edit.toPlainText()) == expected_payload
    assert dialog.api_key_present is False
    assert dialog.approve_button.isEnabled() is False
    dialog.close()


def test_plain_text_labels_tooltips_and_escaped_html_export(
    qapp: QApplication, tmp_path: Path
) -> None:
    fake_result = _sample_analysis_result()
    window = MainWindow()
    window._current_result = fake_result
    window._populate_result(fake_result)

    assert window.file_meta_label.textFormat() == Qt.TextFormat.PlainText
    assert window.file_meta_label.openExternalLinks() is False
    assert window.recommendation_label.textFormat() == Qt.TextFormat.PlainText

    set_plain_tooltip(window.ai_btn, "<a href='https://evil.example'>link</a>")
    assert "<a href" not in window.ai_btn.toolTip()
    assert "&lt;a href" in window.ai_btn.toolTip()

    html_out = render_html_report(fake_result)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<a " not in html_out

    json_path = tmp_path / "rapor.json"
    html_path = tmp_path / "rapor.html"
    export_json(fake_result, json_path)
    export_html(fake_result, html_path)
    assert json.loads(json_path.read_text(encoding="utf-8"))["file"]["name"] == fake_result["file"]["name"]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_path.read_text(encoding="utf-8")
    window.close()


def test_analyze_pe_file_raises_when_already_cancelled(tmp_path: Path) -> None:
    from core.pe_analyzer import analyze_pe_file

    sample = tmp_path / "x.exe"
    sample.write_bytes(b"MZ")
    ev = threading.Event()
    ev.set()

    with pytest.raises(AnalysisCancelledError):
        analyze_pe_file(sample, cancel_event=ev)


def test_buttons_and_drops_locked_during_analysis_and_ai_worker(
    qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample_file = tmp_path / "slow.exe"
    sample_file.write_bytes(b"MZ" + b"\x00" * 64)
    started_ev = threading.Event()
    release_ev = threading.Event()

    def _slow_analyze(*args: Any, cancel_event: threading.Event | None = None, **kwargs: Any) -> dict[str, Any]:
        started_ev.set()
        while not release_ev.is_set():
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelledError("iptal")
            time.sleep(0.02)
        return _sample_analysis_result()

    window = MainWindow(analyze_fn=_slow_analyze)
    window.select_file(sample_file)
    window.start_analysis()

    assert started_ev.wait(timeout=2.0)
    # Analiz sürerken yalnızca İptal aktif, diğerleri ve sürükle-bırak kapalı olmalı
    assert window.cancel_btn.isEnabled() is True
    assert window.select_file_btn.isEnabled() is False
    assert window.start_btn.isEnabled() is False
    assert window.export_json_btn.isEnabled() is False
    assert window.export_html_btn.isEnabled() is False
    assert window.ai_btn.isEnabled() is False
    assert window.acceptDrops() is False

    window.cancel_analysis()
    if window._retired_workers:
        window._retired_workers[0].wait(2000)
    qapp.processEvents()

    assert window.cancel_btn.isEnabled() is False
    assert window.select_file_btn.isEnabled() is True
    assert window.start_btn.isEnabled() is True
    assert window.acceptDrops() is True

    # Şimdi AI worker çalışırken buton kilitlerini test et
    ai_started = threading.Event()
    ai_release = threading.Event()

    def _slow_ai(*args: Any, **kwargs: Any) -> tuple[dict[str, Any], dict[str, Any] | None, list[str]]:
        ai_started.set()
        ai_release.wait(timeout=2.0)
        return ({"status": "ok", "model": "m", "error": None, "duration_seconds": 0.1}, None, [])

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(
        "ui.main_window.AIConsentDialog.exec",
        lambda self: 1,
    )

    window._ai_generate_fn = _slow_ai
    window._current_result = _sample_analysis_result()
    window._update_button_states()
    window.request_ai_report()

    assert ai_started.wait(timeout=2.0)
    assert window.cancel_btn.isEnabled() is True
    assert window.select_file_btn.isEnabled() is False
    assert window.start_btn.isEnabled() is False
    assert window.export_json_btn.isEnabled() is False
    assert window.export_html_btn.isEnabled() is False
    assert window.ai_btn.isEnabled() is False
    assert window.acceptDrops() is False

    ai_release.set()
    if window._ai_worker is not None:
        window._ai_worker.wait(2000)
    qapp.processEvents()
    window.close()


def test_risk_reasons_and_findings_lists_enable_word_wrap(qapp: QApplication) -> None:
    window = MainWindow()
    assert window.risk_reasons_list.wordWrap() is True
    assert window.risk_reasons_list.textElideMode() == Qt.TextElideMode.ElideNone
    assert window.ai_findings_list.wordWrap() is True
    assert window.ai_findings_list.textElideMode() == Qt.TextElideMode.ElideNone
    window.close()


def test_rules_resolved_outside_project_cwd(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from core import config

    repo_root = Path(__file__).resolve().parent.parent
    real_config_path = Path(config.__file__).resolve()
    assert config.PROJECT_ROOT == repo_root

    fake_root = tmp_path / "fake_project"
    fake_config_path = fake_root / real_config_path.relative_to(repo_root)
    fake_config_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(real_config_path, fake_config_path)

    fake_capa_dir = fake_root / "rules" / "capa"
    fake_yara_dir = fake_root / "rules" / "yara"
    fake_capa_dir.mkdir(parents=True)
    fake_yara_dir.mkdir(parents=True)

    outside_cwd = tmp_path / "outside_cwd"
    outside_cwd.mkdir()
    monkeypatch.chdir(outside_cwd)
    monkeypatch.delenv("CAPA_RULES_DIR", raising=False)
    monkeypatch.delenv("CAPA_SIGS_DIR", raising=False)
    monkeypatch.delenv("YARA_RULES_DIR", raising=False)

    def _load_fake_config() -> Any:
        spec = importlib.util.spec_from_file_location("_fake_project_config", fake_config_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    loaded_config = _load_fake_config()
    assert loaded_config.PROJECT_ROOT == fake_root.resolve()
    assert loaded_config.DEFAULT_CAPA_RULES_DIR.name == "capa"
    assert loaded_config.DEFAULT_YARA_RULES_DIR.name == "yara"
    assert loaded_config.DEFAULT_CAPA_RULES_DIR.is_dir()
    assert loaded_config.DEFAULT_YARA_RULES_DIR.is_dir()
    assert loaded_config.DEFAULT_CAPA_RULES_DIR == fake_capa_dir.resolve()
    assert loaded_config.DEFAULT_YARA_RULES_DIR == fake_yara_dir.resolve()

    # Çalışma dizininde başka bir rules/ bulunsa bile proje kökü öncelikli olmalı
    (outside_cwd / "rules" / "capa").mkdir(parents=True)
    (outside_cwd / "rules" / "yara").mkdir(parents=True)
    reloaded_config = _load_fake_config()
    assert reloaded_config.DEFAULT_CAPA_RULES_DIR == fake_capa_dir.resolve()
    assert reloaded_config.DEFAULT_YARA_RULES_DIR == fake_yara_dir.resolve()


def test_empty_capa_and_yara_status_messages(qapp: QApplication) -> None:
    # 1) Her iki araç "ok" ve sonuç yok -> "Tarama tamamlandı, eşleşme bulunamadı."
    ok_empty = _sample_analysis_result()
    ok_empty["capabilities"] = []
    ok_empty["yara_matches"] = []
    ok_empty["tools"] = {
        "capa": {"status": "ok", "rules_version": "v9.4.0", "duration_seconds": 1.0},
        "yara": {"status": "ok", "rules_version": "abc", "duration_seconds": 0.2},
    }

    window = MainWindow()
    window._populate_result(ok_empty)
    assert window.capa_empty_label.text() == "Tarama tamamlandı, eşleşme bulunamadı."
    assert window.yara_empty_label.text() == "Tarama tamamlandı, eşleşme bulunamadı."
    assert window.capa_empty_label.isHidden() is False
    assert window.yara_empty_label.isHidden() is False
    assert window.capabilities_table.isHidden() is True
    assert window.yara_table.isHidden() is True

    # 2) Araçlar skipped / error / timeout -> "Tarama yapılamadı" ve nedeni
    failed_empty = _sample_analysis_result()
    failed_empty["capabilities"] = []
    failed_empty["yara_matches"] = []
    failed_empty["tools"] = {
        "capa": {"status": "timeout", "rules_version": "v9.4.0", "duration_seconds": 300.0},
        "yara": {"status": "error", "rules_version": "abc", "duration_seconds": 0.1},
    }
    failed_empty["warnings"] = [
        "capa analizi 300 saniyelik zaman aşımını aştığı için durduruldu.",
        "YARA taraması sırasında hata oluştu: Alt süreç çıkış kodu 1.",
    ]

    window._populate_result(failed_empty)
    assert "Tarama yapılamadı (timeout):" in window.capa_empty_label.text()
    assert "300 saniyelik zaman aşımı" in window.capa_empty_label.text()
    assert "Tarama yapılamadı (error):" in window.yara_empty_label.text()
    assert "Alt süreç çıkış kodu 1" in window.yara_empty_label.text()

    html_out = render_html_report(failed_empty)
    assert "Tarama yapılamadı (timeout):" in html_out
    assert "Tarama yapılamadı (error):" in html_out

    # 3) Skipped durumu (her iki araç için)
    skipped_empty = _sample_analysis_result()
    skipped_empty["capabilities"] = []
    skipped_empty["yara_matches"] = []
    skipped_empty["tools"] = {
        "capa": {"status": "skipped", "rules_version": None, "duration_seconds": 0.0},
        "yara": {"status": "skipped", "rules_version": None, "duration_seconds": 0.0},
    }
    skipped_empty["warnings"] = []
    window._populate_result(skipped_empty)
    assert "Tarama yapılamadı (skipped):" in window.capa_empty_label.text()
    assert "Tarama yapılamadı (skipped):" in window.yara_empty_label.text()
    window.close()


def test_html_report_and_ai_payload_include_overlay_resources_and_apphost() -> None:
    sample = _sample_analysis_result()
    sample["pe"]["is_dotnet_apphost"] = True
    sample["pe"]["dotnet_apphost_target"] = "ILSpy.dll"
    sample["pe"]["analysis_scope"] = "limited"
    sample["pe"]["overlay"] = {
        "present": True,
        "offset": 1024,
        "size_bytes": 500000,
        "ratio": 0.95,
        "entropy": 7.99,
        "significant": True,
    }
    sample["pe"]["compressed_resources"] = {
        "present": True,
        "total_size_bytes": 300000,
        "ratio": 0.60,
        "significant": True,
        "entries": [{"path": "10/101", "size_bytes": 300000, "ratio": 0.60, "entropy": 7.85}],
    }
    sample["warnings"] = [
        ".NET başlatıcısı (apphost) tespit edildi (hedef: ILSpy.dll).",
        "Dosyanın önemli bir bölümü PE overlay alanında yer alıyor.",
    ]

    html_out = render_html_report(sample)
    assert "ILSpy.dll" in html_out
    assert "500000 bayt" in html_out
    assert "300000 bayt" in html_out
    assert "PE overlay alanında yer alıyor" in html_out

    payload, _ = prepare_ai_payload(sample)
    assert payload["pe"]["is_dotnet_apphost"] is True
    assert payload["pe"]["dotnet_apphost_target"] == "<DOSYA>"
    assert "ilspy.dll" not in json.dumps(payload, ensure_ascii=False).lower()
    assert payload["pe"]["overlay"]["significant"] is True
    assert payload["pe"]["compressed_resources"]["significant"] is True
    assert any("PE overlay" in w for w in payload["warnings"])
