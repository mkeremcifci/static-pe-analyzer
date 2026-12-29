"""Arka plan analiz ve yapay zeka raporlama iş parçacıkları."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from PySide6.QtCore import QThread, Signal

from core._proc_utils import AnalysisCancelledError
from core.ai_reporter import generate_ai_report
from core.config import MAX_AI_PAYLOAD_BYTES
from core.pe_analyzer import analyze_pe_file


class AnalysisWorker(QThread):
    """PE analizini arka planda çalıştırır ve aşamaları/sonucu sinyallerle bildirir."""

    progress = Signal(int, str)
    finished_result = Signal(int, dict)
    cancelled = Signal(int)
    failed = Signal(int, str)

    def __init__(
        self,
        run_id: int,
        file_path: str | Path,
        *,
        capa_rules_dir: str | Path | None = None,
        capa_sigs_dir: str | Path | None = None,
        yara_rules_dir: str | Path | None = None,
        capa_timeout: float | None = None,
        yara_timeout: float | None = None,
        analyze_fn: Any = analyze_pe_file,
    ) -> None:
        super().__init__()
        self.run_id = run_id
        self.file_path = str(file_path)
        self.capa_rules_dir = capa_rules_dir
        self.capa_sigs_dir = capa_sigs_dir
        self.yara_rules_dir = yara_rules_dir
        self.capa_timeout = capa_timeout
        self.yara_timeout = yara_timeout
        self._analyze_fn = analyze_fn
        self.cancel_event = threading.Event()

    def request_cancel(self) -> None:
        """Çalışan analizi ve alt süreçleri iptal etmek için olayı işaretler."""
        self.cancel_event.set()

    def run(self) -> None:
        try:
            result = self._analyze_fn(
                self.file_path,
                capa_rules_dir=self.capa_rules_dir,
                capa_sigs_dir=self.capa_sigs_dir,
                yara_rules_dir=self.yara_rules_dir,
                capa_timeout=self.capa_timeout,
                yara_timeout=self.yara_timeout,
                progress_callback=lambda msg: self.progress.emit(self.run_id, msg),
                cancel_event=self.cancel_event,
            )
            if self.cancel_event.is_set():
                self.cancelled.emit(self.run_id)
                return
            self.finished_result.emit(self.run_id, result)
        except AnalysisCancelledError:
            self.cancelled.emit(self.run_id)
        except Exception as exc:
            if self.cancel_event.is_set():
                self.cancelled.emit(self.run_id)
            else:
                self.failed.emit(self.run_id, f"Analiz sırasında hata oluştu: {exc}")


class AIReportWorker(QThread):
    """Gemini API üzerinden yapay zeka raporunu arka planda üretir."""

    finished_ai = Signal(int, dict, object, list)
    failed_ai = Signal(int, str)

    def __init__(
        self,
        run_id: int,
        analysis_result: dict[str, Any],
        *,
        model: str | None = None,
        max_payload_bytes: int = MAX_AI_PAYLOAD_BYTES,
        generate_fn: Any = generate_ai_report,
    ) -> None:
        super().__init__()
        self.run_id = run_id
        self.analysis_result = analysis_result
        self.model = model
        self.max_payload_bytes = max_payload_bytes
        self._generate_fn = generate_fn

    def run(self) -> None:
        try:
            ai_status, ai_report, ai_warnings = self._generate_fn(
                self.analysis_result,
                model=self.model,
                max_payload_bytes=self.max_payload_bytes,
            )
            self.finished_ai.emit(self.run_id, ai_status, ai_report, ai_warnings)
        except Exception as exc:
            self.failed_ai.emit(self.run_id, f"Yapay zeka raporu üretilemedi: {exc}")
