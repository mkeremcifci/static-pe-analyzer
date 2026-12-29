"""PySide6 ana masaüstü penceresi."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.ai_reporter import generate_ai_report
from core.config import DEFAULT_AI_MODEL, MAX_AI_PAYLOAD_BYTES
from core.pe_analyzer import analyze_pe_file
from ui.ai_consent_dialog import AIConsentDialog
from ui.evidence_panel import EvidencePanel
from ui.exporters import export_html, export_json
from ui.text_utils import (
    configure_plain_label,
    format_empty_tool_message,
    safe_text,
    set_plain_tooltip,
)
from ui.worker import AIReportWorker, AnalysisWorker


_RISK_STYLES = {
    "yüksek": "background-color: #fee2e2; color: #991b1b; padding: 4px 10px; border-radius: 4px; font-weight: bold;",
    "şüpheli": "background-color: #fef3c7; color: #92400e; padding: 4px 10px; border-radius: 4px; font-weight: bold;",
    "belirlenemedi": "background-color: #e5e7eb; color: #374151; padding: 4px 10px; border-radius: 4px; font-weight: bold;",
    "düşük": "background-color: #dcfce7; color: #166534; padding: 4px 10px; border-radius: 4px; font-weight: bold;",
}


class MainWindow(QMainWindow):
    """PE statik analiz masaüstü uygulaması ana penceresi."""

    def __init__(
        self,
        *,
        analyze_fn: Any = analyze_pe_file,
        ai_generate_fn: Any = generate_ai_report,
    ) -> None:
        super().__init__()
        self._analyze_fn = analyze_fn
        self._ai_generate_fn = ai_generate_fn

        self._selected_file: Path | None = None
        self._current_result: dict[str, Any] | None = None
        self._analysis_run_id: int = 0
        self._ai_run_id: int = 0
        self._analysis_worker: AnalysisWorker | None = None
        self._ai_worker: AIReportWorker | None = None
        self._is_analyzing: bool = False
        self._is_ai_running: bool = False
        self._retired_workers: list[Any] = []

        self.setWindowTitle("PE Statik Analiz Aracı")
        self.resize(1220, 820)
        self.setAcceptDrops(True)

        self._build_ui()
        self._update_button_states()

    def _build_ui(self) -> None:
        central = QWidget(self)
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)

        # Üst bölüm: Dosya seçimi / sürükle-bırak ve kontroller
        drop_frame = QFrame(self)
        drop_frame.setFrameShape(QFrame.Shape.StyledPanel)
        drop_layout = QVBoxLayout(drop_frame)

        top_row = QHBoxLayout()
        self.select_file_btn = QPushButton("Dosya Seç...", self)
        self.select_file_btn.clicked.connect(self._choose_file)
        top_row.addWidget(self.select_file_btn)

        self.selected_file_label = configure_plain_label(
            QLabel(self),
            "Henüz dosya seçilmedi. Bir PE (.exe/.dll) dosyası seçin veya pencereye sürükleyip bırakın.",
        )
        self.selected_file_label.setWordWrap(True)
        top_row.addWidget(self.selected_file_label, 1)

        self.start_btn = QPushButton("Analizi Başlat", self)
        self.start_btn.clicked.connect(self.start_analysis)
        top_row.addWidget(self.start_btn)

        self.cancel_btn = QPushButton("İptal", self)
        self.cancel_btn.clicked.connect(self.cancel_analysis)
        top_row.addWidget(self.cancel_btn)
        drop_layout.addLayout(top_row)

        status_row = QHBoxLayout()
        self.stage_label = configure_plain_label(QLabel(self), "Durum: Hazır")
        status_row.addWidget(self.stage_label, 1)

        self.progress_bar = QProgressBar(self)
        self.progress_bar.setMaximumWidth(260)
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        status_row.addWidget(self.progress_bar)
        drop_layout.addLayout(status_row)

        root_layout.addWidget(drop_frame)

        # Eylem çubuğu: Dışa aktarma ve AI raporu
        action_row = QHBoxLayout()
        self.export_json_btn = QPushButton("JSON Dışa Aktar", self)
        self.export_json_btn.clicked.connect(self._on_export_json)
        action_row.addWidget(self.export_json_btn)

        self.export_html_btn = QPushButton("HTML Dışa Aktar", self)
        self.export_html_btn.clicked.connect(self._on_export_html)
        action_row.addWidget(self.export_html_btn)

        action_row.addStretch(1)

        self.ai_btn = QPushButton("Yapay Zeka Yorumu Üret (İsteğe Bağlı)", self)
        self.ai_btn.clicked.connect(self.request_ai_report)
        action_row.addWidget(self.ai_btn)
        root_layout.addLayout(action_row)

        # Ana içerik: Sol sekmeler + Sağ kanıt paneli
        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        root_layout.addWidget(splitter, 1)

        self.tabs = QTabWidget(self)
        splitter.addWidget(self.tabs)

        self.evidence_panel = EvidencePanel(self)
        splitter.addWidget(self.evidence_panel)
        splitter.setSizes([800, 400])

        self._build_summary_tab()
        self._build_technical_tab()
        self._build_iocs_tab()
        self._build_raw_json_tab()

    def _build_summary_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        # Risk ve öneri kutusu
        risk_group = QGroupBox("Risk Değerlendirmesi (Sabit Kurallar)", tab)
        risk_layout = QVBoxLayout(risk_group)

        risk_top = QHBoxLayout()
        self.risk_badge = configure_plain_label(QLabel(risk_group), "Risk: -")
        risk_top.addWidget(self.risk_badge)
        self.file_meta_label = configure_plain_label(QLabel(risk_group), "Dosya: -")
        risk_top.addWidget(self.file_meta_label, 1)
        risk_layout.addLayout(risk_top)

        self.recommendation_label = configure_plain_label(QLabel(risk_group), "Öneri: -")
        self.recommendation_label.setWordWrap(True)
        risk_layout.addWidget(self.recommendation_label)

        self.tools_status_label = configure_plain_label(QLabel(risk_group), "Araçlar: -")
        self.tools_status_label.setWordWrap(True)
        risk_layout.addWidget(self.tools_status_label)

        reasons_title = configure_plain_label(
            QLabel(risk_group), "Risk Nedenleri (kanıtı görmek için tıklayın):"
        )
        risk_layout.addWidget(reasons_title)

        self.risk_reasons_list = QListWidget(risk_group)
        self.risk_reasons_list.setMaximumHeight(130)
        self.risk_reasons_list.setWordWrap(True)
        self.risk_reasons_list.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.risk_reasons_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.risk_reasons_list.itemClicked.connect(self._on_evidence_item_clicked)
        risk_layout.addWidget(self.risk_reasons_list)

        warnings_title = configure_plain_label(QLabel(risk_group), "Uyarılar:")
        risk_layout.addWidget(warnings_title)

        self.warnings_edit = QPlainTextEdit(risk_group)
        self.warnings_edit.setReadOnly(True)
        self.warnings_edit.setMaximumHeight(90)
        risk_layout.addWidget(self.warnings_edit)

        layout.addWidget(risk_group)

        # Yapay Zeka Yorumu kutusu
        ai_group = QGroupBox("Yapay Zeka Yorumu", tab)
        ai_layout = QVBoxLayout(ai_group)

        self.ai_disclaimer_label = configure_plain_label(
            QLabel(ai_group),
            "Not: Yapay zeka metni yalnızca kanıt kimliklerinin varlığı açısından kontrol edilir; "
            "metnin doğruluğu garanti edilmez ve yanlış yorum içerebilir.",
        )
        self.ai_disclaimer_label.setWordWrap(True)
        self.ai_disclaimer_label.setStyleSheet(
            "background-color: #fef3c7; color: #78350f; padding: 6px; border-radius: 4px;"
        )
        ai_layout.addWidget(self.ai_disclaimer_label)

        self.ai_validation_label = configure_plain_label(
            QLabel(ai_group), "Yapay zeka raporu henüz üretilmedi."
        )
        self.ai_validation_label.setWordWrap(True)
        ai_layout.addWidget(self.ai_validation_label)

        self.ai_summary_edit = QPlainTextEdit(ai_group)
        self.ai_summary_edit.setReadOnly(True)
        self.ai_summary_edit.setMaximumHeight(110)
        self.ai_summary_edit.setPlaceholderText("Özet ve olası amaç burada görünecektir.")
        ai_layout.addWidget(self.ai_summary_edit)

        findings_title = configure_plain_label(
            QLabel(ai_group), "Yapay Zeka Bulguları (kanıtı görmek için tıklayın):"
        )
        ai_layout.addWidget(findings_title)

        self.ai_findings_list = QListWidget(ai_group)
        self.ai_findings_list.setWordWrap(True)
        self.ai_findings_list.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.ai_findings_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.ai_findings_list.itemClicked.connect(self._on_evidence_item_clicked)
        ai_layout.addWidget(self.ai_findings_list, 1)

        layout.addWidget(ai_group, 1)
        self.tabs.addTab(tab, "Özet")

    def _build_technical_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        self.pe_info_edit = QPlainTextEdit(tab)
        self.pe_info_edit.setReadOnly(True)
        self.pe_info_edit.setMaximumHeight(140)
        layout.addWidget(self.pe_info_edit)

        tech_tabs = QTabWidget(tab)
        layout.addWidget(tech_tabs, 1)

        self.capabilities_table = self._make_table(["ID", "Yetenek", "Ad Alanı", "Eşleşme"])
        self.capabilities_table.itemClicked.connect(self._on_table_evidence_clicked)
        self.capa_empty_label = configure_plain_label(QLabel(tab), "")
        self.capa_empty_label.setWordWrap(True)
        self.capa_empty_label.setVisible(False)
        capa_page = QWidget(tab)
        capa_layout = QVBoxLayout(capa_page)
        capa_layout.setContentsMargins(0, 0, 0, 0)
        capa_layout.addWidget(self.capa_empty_label)
        capa_layout.addWidget(self.capabilities_table, 1)
        tech_tabs.addTab(capa_page, "capa Yetenekleri")

        self.yara_table = self._make_table(["ID", "Kural", "Ad Alanı", "Etiketler"])
        self.yara_table.itemClicked.connect(self._on_table_evidence_clicked)
        self.yara_empty_label = configure_plain_label(QLabel(tab), "")
        self.yara_empty_label.setWordWrap(True)
        self.yara_empty_label.setVisible(False)
        yara_page = QWidget(tab)
        yara_layout = QVBoxLayout(yara_page)
        yara_layout.setContentsMargins(0, 0, 0, 0)
        yara_layout.addWidget(self.yara_empty_label)
        yara_layout.addWidget(self.yara_table, 1)
        tech_tabs.addTab(yara_page, "YARA Eşleşmeleri")

        self.sections_table = self._make_table(
            ["ID", "Bölüm", "Sanal Boyut", "Ham Boyut", "Entropi", "İzinler"]
        )
        self.sections_table.itemClicked.connect(self._on_table_evidence_clicked)
        tech_tabs.addTab(self.sections_table, "Bölümler")

        self.imports_table = self._make_table(["ID", "DLL", "Fonksiyon / Ordinal", "Gecikmeli"])
        self.imports_table.itemClicked.connect(self._on_table_evidence_clicked)
        tech_tabs.addTab(self.imports_table, "Import'lar")

        self.exports_table = self._make_table(["ID", "Sembol", "Ordinal", "RVA"])
        self.exports_table.itemClicked.connect(self._on_table_evidence_clicked)
        tech_tabs.addTab(self.exports_table, "Export'lar")

        self.tabs.addTab(tab, "Teknik detay")

    def _build_iocs_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        filter_row = QHBoxLayout()
        filter_row.addWidget(configure_plain_label(QLabel(tab), "Ara:"))
        self.ioc_filter_input = QLineEdit(tab)
        self.ioc_filter_input.setPlaceholderText("URL, IP, yol veya string filtrele...")
        self.ioc_filter_input.textChanged.connect(self._apply_ioc_filter)
        filter_row.addWidget(self.ioc_filter_input, 1)
        layout.addLayout(filter_row)

        self.iocs_table = self._make_table(["ID", "Tür", "Değer", "Kaynak"])
        self.iocs_table.itemClicked.connect(self._on_table_evidence_clicked)
        layout.addWidget(self.iocs_table, 1)

        self.tabs.addTab(tab, "IOC'ler")

    def _build_raw_json_tab(self) -> None:
        tab = QWidget(self)
        layout = QVBoxLayout(tab)

        self.raw_json_edit = QPlainTextEdit(tab)
        self.raw_json_edit.setReadOnly(True)
        layout.addWidget(self.raw_json_edit, 1)

        self.tabs.addTab(tab, "Ham JSON")

    def _make_table(self, headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers), self)
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        table.horizontalHeader().setStretchLastSection(True)
        return table

    # --- Sürükle-bırak ve dosya seçme ---

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile():
                    event.acceptProposedAction()
                    return
        event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:
        if event.mimeData().hasUrls():
            for url in event.mimeData().urls():
                if url.isLocalFile():
                    local_path = Path(url.toLocalFile())
                    if local_path.is_file():
                        self.select_file(local_path)
                        event.acceptProposedAction()
                        return
        event.ignore()

    def _choose_file(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "Analiz Edilecek PE Dosyasını Seç",
            "",
            "Windows PE Dosyaları (*.exe *.dll);;Tüm Dosyalar (*)",
        )
        if path_str:
            self.select_file(Path(path_str))

    def select_file(self, file_path: str | Path) -> None:
        """Yeni bir dosya seçer; devam eden eski analiz/AI işlerini geçersiz kılar."""
        self._invalidate_pending_work()
        self._selected_file = Path(file_path)
        self._current_result = None
        self._clear_results_ui()

        self.selected_file_label.setText(f"Seçili dosya: {self._selected_file}")
        self.stage_label.setText("Durum: Dosya seçildi, analiz başlatılmaya hazır.")
        self._update_button_states()

    def _invalidate_pending_work(self) -> None:
        """Aktif analiz ve AI görevlerini iptal eder, eski sonuçların yazılmasını engeller."""
        self._analysis_run_id += 1
        self._ai_run_id += 1
        self._is_analyzing = False
        self._is_ai_running = False

        if self._analysis_worker is not None:
            self._analysis_worker.request_cancel()
            if self._analysis_worker.isRunning():
                self._retire_worker(self._analysis_worker)
        self._analysis_worker = None

        if self._ai_worker is not None:
            if self._ai_worker.isRunning():
                self._retire_worker(self._ai_worker)
        self._ai_worker = None

        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)

    def _retire_worker(self, worker: Any) -> None:
        """Arka plan thread'ini Python referansında tutup bitince temizler."""
        self._retired_workers.append(worker)
        worker.finished.connect(lambda w=worker: self._cleanup_retired_worker(w))

    def _cleanup_retired_worker(self, worker: Any) -> None:
        if worker in self._retired_workers:
            self._retired_workers.remove(worker)

    # --- Analiz çalıştırma ve iptal ---

    def start_analysis(self) -> None:
        """Seçili dosya için arka plan analizini başlatır."""
        if self._selected_file is None:
            return

        self._invalidate_pending_work()
        self._current_result = None
        self._clear_results_ui()

        run_id = self._analysis_run_id
        self.stage_label.setText("Aşama: Analiz başlatılıyor...")
        self.progress_bar.setRange(0, 0)

        worker = AnalysisWorker(
            run_id,
            self._selected_file,
            analyze_fn=self._analyze_fn,
        )
        worker.progress.connect(self._on_analysis_progress)
        worker.finished_result.connect(self._on_analysis_finished)
        worker.cancelled.connect(self._on_analysis_cancelled)
        worker.failed.connect(self._on_analysis_failed)
        self._analysis_worker = worker
        self._is_analyzing = True
        self._update_button_states()
        worker.start()

    def cancel_analysis(self) -> None:
        """Çalışan analizi veya AI raporunu iptal eder ve eski sonucun yazılmasını engeller."""
        if not (self._is_analyzing or self._is_ai_running):
            return
        was_ai = self._is_ai_running and not self._is_analyzing
        self._invalidate_pending_work()
        self.stage_label.setText(
            "Durum: Yapay zeka raporu iptal edildi."
            if was_ai
            else "Durum: Analiz kullanıcı tarafından iptal edildi."
        )
        self._update_button_states()

    def _on_analysis_progress(self, run_id: int, message: str) -> None:
        if run_id != self._analysis_run_id:
            return
        self.stage_label.setText(f"Aşama: {safe_text(message)}")

    def _on_analysis_finished(self, run_id: int, result: dict[str, Any]) -> None:
        if run_id != self._analysis_run_id:
            return
        self._analysis_worker = None
        self._is_analyzing = False
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(1)

        self._current_result = result
        self._populate_result(result)
        self.stage_label.setText(
            f"Durum: Analiz tamamlandı (durum: {safe_text(result.get('status'))})."
        )
        self._update_button_states()

    def _on_analysis_cancelled(self, run_id: int) -> None:
        if run_id != self._analysis_run_id:
            return
        self._analysis_worker = None
        self._is_analyzing = False
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.stage_label.setText("Durum: Analiz iptal edildi.")
        self._update_button_states()

    def _on_analysis_failed(self, run_id: int, error_message: str) -> None:
        if run_id != self._analysis_run_id:
            return
        self._analysis_worker = None
        self._is_analyzing = False
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.stage_label.setText(safe_text(error_message))
        self._update_button_states()

    # --- Yapay zeka raporu ---

    def request_ai_report(self) -> None:
        """Gönderilecek veriyi onay penceresinde gösterir; onaylanırsa AI raporu üretir."""
        if self._current_result is None:
            return

        dialog = AIConsentDialog(
            self._current_result,
            model=DEFAULT_AI_MODEL,
            max_payload_bytes=MAX_AI_PAYLOAD_BYTES,
            parent=self,
        )
        if dialog.exec() != AIConsentDialog.DialogCode.Accepted:
            return

        self._ai_run_id += 1
        run_id = self._ai_run_id
        if self._ai_worker is not None and self._ai_worker.isRunning():
            self._retire_worker(self._ai_worker)

        self.stage_label.setText("Aşama: Yapay zeka raporu üretiliyor...")
        self.progress_bar.setRange(0, 0)

        worker = AIReportWorker(
            run_id,
            self._current_result,
            model=str(dialog.dry_run_data.get("model") or DEFAULT_AI_MODEL),
            max_payload_bytes=MAX_AI_PAYLOAD_BYTES,
            generate_fn=self._ai_generate_fn,
        )
        worker.finished_ai.connect(self._on_ai_finished)
        worker.failed_ai.connect(self._on_ai_failed)
        self._ai_worker = worker
        self._is_ai_running = True
        self._update_button_states()
        worker.start()

    def _on_ai_finished(
        self,
        run_id: int,
        ai_status: dict[str, Any],
        ai_report: dict[str, Any] | None,
        ai_warnings: list[str],
    ) -> None:
        if run_id != self._ai_run_id or self._current_result is None:
            return
        self._ai_worker = None
        self._is_ai_running = False
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(1)

        self._current_result["ai_status"] = ai_status
        self._current_result["ai_report"] = ai_report
        if ai_warnings:
            warnings = self._current_result.setdefault("warnings", [])
            for w in ai_warnings:
                if w not in warnings:
                    warnings.append(w)

        self._populate_result(self._current_result)
        self.stage_label.setText(
            f"Durum: Yapay zeka raporu tamamlandı (durum: {safe_text(ai_status.get('status'))})."
        )
        self._update_button_states()

    def _on_ai_failed(self, run_id: int, error_message: str) -> None:
        if run_id != self._ai_run_id:
            return
        self._ai_worker = None
        self._is_ai_running = False
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.stage_label.setText(safe_text(error_message))
        self._update_button_states()

    # --- UI doldurma ve kanıt seçimi ---

    def _clear_results_ui(self) -> None:
        self.risk_badge.setText("Risk: -")
        self.risk_badge.setStyleSheet("")
        self.file_meta_label.setText("Dosya: -")
        self.recommendation_label.setText("Öneri: -")
        self.tools_status_label.setText("Araçlar: -")
        self.risk_reasons_list.clear()
        self.warnings_edit.clear()
        self.ai_validation_label.setText("Yapay zeka raporu henüz üretilmedi.")
        self.ai_summary_edit.clear()
        self.ai_findings_list.clear()
        self.pe_info_edit.clear()
        self.capa_empty_label.setText("")
        self.capa_empty_label.setVisible(False)
        self.capabilities_table.setVisible(True)
        self.yara_empty_label.setText("")
        self.yara_empty_label.setVisible(False)
        self.yara_table.setVisible(True)
        for table in (
            self.capabilities_table,
            self.yara_table,
            self.sections_table,
            self.imports_table,
            self.exports_table,
            self.iocs_table,
        ):
            table.setRowCount(0)
        self.raw_json_edit.clear()
        self.evidence_panel.set_analysis_result(None)

    def _populate_result(self, result: dict[str, Any]) -> None:
        self.evidence_panel.set_analysis_result(result)

        risk = safe_text(result.get("risk"), "belirlenemedi")
        risk_labels = {
            "yüksek": "YÜKSEK",
            "şüpheli": "ŞÜPHELİ",
            "belirlenemedi": "BELİRLENEMEDİ",
            "düşük": "DÜŞÜK",
        }
        self.risk_badge.setText(f"Risk: {risk_labels.get(risk, risk.upper())}")
        self.risk_badge.setStyleSheet(_RISK_STYLES.get(risk, _RISK_STYLES["belirlenemedi"]))

        file_info = result.get("file") or {}
        self.file_meta_label.setText(
            f"Dosya: {safe_text(file_info.get('name'))} | "
            f"Tür: {safe_text(file_info.get('type'))} | "
            f"Boyut: {safe_text(file_info.get('size_bytes'))} bayt | "
            f"SHA-256: {safe_text(file_info.get('sha256'))}"
        )
        self.recommendation_label.setText(f"Öneri: {safe_text(result.get('recommendation'))}")

        tools = result.get("tools") or {}
        capa_st = safe_text((tools.get("capa") or {}).get("status"))
        yara_st = safe_text((tools.get("yara") or {}).get("status"))
        pe_scope = safe_text((result.get("pe") or {}).get("analysis_scope"))
        self.tools_status_label.setText(
            f"Araç Durumları -> capa: {capa_st} | YARA: {yara_st} | PE kapsamı: {pe_scope}"
        )

        self.risk_reasons_list.clear()
        for item in result.get("risk_reasons") or []:
            ev_ids = [str(x) for x in (item.get("evidence_ids") or [])]
            ev_label = ", ".join(ev_ids) if ev_ids else "kanıt yok"
            text = f"[{safe_text(item.get('rule'))}] {safe_text(item.get('reason'))} ({ev_label})"
            lw_item = QListWidgetItem(text)
            lw_item.setData(Qt.ItemDataRole.UserRole, (text, ev_ids))
            self.risk_reasons_list.addItem(lw_item)

        warnings = result.get("warnings") or []
        self.warnings_edit.setPlainText("\n".join(f"- {w}" for w in warnings) if warnings else "Uyarı yok.")

        self._populate_ai_section(result)
        self._populate_technical_tab(result)
        self._populate_iocs_tab(result)
        self.raw_json_edit.setPlainText(json.dumps(result, ensure_ascii=False, indent=2))

    def _populate_ai_section(self, result: dict[str, Any]) -> None:
        self.ai_findings_list.clear()
        ai_status = result.get("ai_status")
        ai_report = result.get("ai_report")

        if not isinstance(ai_report, dict):
            if isinstance(ai_status, dict):
                self.ai_validation_label.setText(
                    f"Yapay zeka durumu: {safe_text(ai_status.get('status'))} — "
                    f"{safe_text(ai_status.get('error'), 'Rapor üretilemedi.')}"
                )
            else:
                self.ai_validation_label.setText("Yapay zeka raporu henüz üretilmedi.")
            self.ai_summary_edit.clear()
            return

        validation = ai_report.get("validation") or {}
        if validation.get("narrative_verified") is True:
            self.ai_validation_label.setText(
                "Kanıt kimliği kontrolü: Tüm bulgulardaki kanıt ID'leri analiz çıktısında mevcut "
                "(bu kontrol metnin doğruluğunu kanıtlamaz)."
            )
        else:
            removed = validation.get("removed_findings") or []
            self.ai_validation_label.setText(
                f"Kanıt kimliği kontrolü: {len(removed)} iddia geçersiz veya eksik kanıt ID'si nedeniyle çıkarıldı. "
                "Yapay zeka metni yanlış olabilir."
            )

        summary_lines = [
            f"Özet: {safe_text(ai_report.get('summary'))}",
            f"Olası Amaç: {safe_text(ai_report.get('likely_purpose'))}",
        ]
        unknowns = ai_report.get("unknowns") or []
        if unknowns:
            summary_lines.append("Belirsizlikler: " + " | ".join(str(u) for u in unknowns))
        self.ai_summary_edit.setPlainText("\n".join(summary_lines))

        for finding in ai_report.get("findings") or []:
            ev_ids = [str(x) for x in (finding.get("evidence_ids") or [])]
            ev_label = ", ".join(ev_ids) if ev_ids else "-"
            text = (
                f"[{safe_text(finding.get('confidence'))}] {safe_text(finding.get('claim'))} "
                f"(Kanıtlar: {ev_label})"
            )
            lw_item = QListWidgetItem(text)
            lw_item.setData(Qt.ItemDataRole.UserRole, (text, ev_ids))
            self.ai_findings_list.addItem(lw_item)

    def _populate_technical_tab(self, result: dict[str, Any]) -> None:
        pe_info = result.get("pe")
        if isinstance(pe_info, dict):
            packing = pe_info.get("packing_suspicion") or {}
            pack_text = (
                "Evet (" + "; ".join(str(r) for r in (packing.get("reasons") or [])) + ")"
                if packing.get("suspected")
                else "Hayır"
            )
            apphost_target = pe_info.get("dotnet_apphost_target")
            apphost_text = (
                f"Evet (hedef: {apphost_target})"
                if pe_info.get("is_dotnet_apphost") and apphost_target
                else ("Evet" if pe_info.get("is_dotnet_apphost") else "Hayır")
            )
            overlay = pe_info.get("overlay") or {}
            if overlay.get("present"):
                ov_note = " — Önemli kısım incelenemedi" if overlay.get("significant") else ""
                ov_text = (
                    f"{safe_text(overlay.get('size_bytes'))} bayt "
                    f"(%{float(overlay.get('ratio', 0.0)) * 100:.2f}, "
                    f"entropi: {safe_text(overlay.get('entropy'))}){ov_note}"
                )
            else:
                ov_text = "Yok (0 bayt)"

            comp_res = pe_info.get("compressed_resources") or {}
            if comp_res.get("present"):
                cr_note = " — Önemli kısım incelenemedi" if comp_res.get("significant") else ""
                cr_text = (
                    f"{safe_text(comp_res.get('total_size_bytes'))} bayt "
                    f"(%{float(comp_res.get('ratio', 0.0)) * 100:.2f}, "
                    f"{len(comp_res.get('entries') or [])} girdi){cr_note}"
                )
            else:
                cr_text = "Yok"

            pe_lines = [
                f"Mimari: {safe_text(pe_info.get('architecture'))} | Alt Sistem: {safe_text(pe_info.get('subsystem'))}",
                f"Derlenme Zamanı (UTC): {safe_text(pe_info.get('compile_time_utc'))} — {safe_text(pe_info.get('compile_time_note'))}",
                f"İmza Tablosu: {safe_text(pe_info.get('signature_note'))}",
                f".NET (CLR): {'Evet' if pe_info.get('is_dotnet') else 'Hayır'} | .NET Başlatıcısı (Apphost): {apphost_text} | Kapsam: {safe_text(pe_info.get('analysis_scope'))}",
                f"Paketlenme Şüphesi: {pack_text}",
                f"Overlay: {ov_text}",
                f"Sıkıştırılmış Kaynaklar (.rsrc): {cr_text}",
            ]
            self.pe_info_edit.setPlainText("\n".join(pe_lines))
        else:
            err = result.get("error") or {}
            self.pe_info_edit.setPlainText(
                f"PE bilgisi yok. Hata: {safe_text(err.get('code'))} - {safe_text(err.get('message'))}"
            )

        tools = result.get("tools") or {}
        warnings = result.get("warnings") or []

        caps = result.get("capabilities") or []
        self.capabilities_table.setRowCount(len(caps))
        if caps:
            self.capa_empty_label.setText("")
            self.capa_empty_label.setVisible(False)
            self.capabilities_table.setVisible(True)
            for row, cap in enumerate(caps):
                ev_id = safe_text(cap.get("id"))
                self._set_row(
                    self.capabilities_table,
                    row,
                    [
                        ev_id,
                        safe_text(cap.get("name")),
                        safe_text(cap.get("namespace")),
                        safe_text(cap.get("matches_count"), "0"),
                    ],
                    ev_id,
                )
        else:
            self.capabilities_table.setVisible(False)
            self.capa_empty_label.setText(
                format_empty_tool_message("capa", tools.get("capa"), warnings)
            )
            self.capa_empty_label.setVisible(True)

        yaras = result.get("yara_matches") or []
        self.yara_table.setRowCount(len(yaras))
        if yaras:
            self.yara_empty_label.setText("")
            self.yara_empty_label.setVisible(False)
            self.yara_table.setVisible(True)
            for row, ym in enumerate(yaras):
                ev_id = safe_text(ym.get("id"))
                tags = ", ".join(str(t) for t in (ym.get("tags") or [])) or "-"
                self._set_row(
                    self.yara_table,
                    row,
                    [ev_id, safe_text(ym.get("rule")), safe_text(ym.get("namespace")), tags],
                    ev_id,
                )
        else:
            self.yara_table.setVisible(False)
            self.yara_empty_label.setText(
                format_empty_tool_message("yara", tools.get("yara"), warnings)
            )
            self.yara_empty_label.setVisible(True)

        secs = result.get("sections") or []
        self.sections_table.setRowCount(len(secs))
        for row, sec in enumerate(secs):
            ev_id = safe_text(sec.get("id"))
            perms = ", ".join(str(p) for p in (sec.get("permissions") or [])) or "-"
            self._set_row(
                self.sections_table,
                row,
                [
                    ev_id,
                    safe_text(sec.get("name")),
                    safe_text(sec.get("virtual_size")),
                    safe_text(sec.get("raw_size")),
                    safe_text(sec.get("entropy")),
                    perms,
                ],
                ev_id,
            )

        imp_rows: list[tuple[str, str, str, str]] = []
        for imp_dll in result.get("imports") or []:
            dll_name = safe_text(imp_dll.get("dll"))
            delayed = "Evet" if imp_dll.get("is_delayed") else "Hayır"
            for fn in imp_dll.get("functions") or []:
                fn_name = fn.get("name") or f"ordinal #{fn.get('ordinal')}"
                imp_rows.append((safe_text(fn.get("id")), dll_name, safe_text(fn_name), delayed))
        self.imports_table.setRowCount(len(imp_rows))
        for row, vals in enumerate(imp_rows):
            self._set_row(self.imports_table, row, list(vals), vals[0])

        exps = result.get("exports") or []
        self.exports_table.setRowCount(len(exps))
        for row, exp in enumerate(exps):
            ev_id = safe_text(exp.get("id"))
            self._set_row(
                self.exports_table,
                row,
                [
                    ev_id,
                    safe_text(exp.get("name")),
                    safe_text(exp.get("ordinal")),
                    safe_text(exp.get("rva")),
                ],
                ev_id,
            )

    def _populate_iocs_tab(self, result: dict[str, Any]) -> None:
        strings_obj = result.get("strings") or {}
        rows: list[tuple[str, str, str, str]] = []
        for key, label in (
            ("urls", "URL"),
            ("ips", "IP"),
            ("registry_paths", "Kayıt Defteri"),
            ("file_paths", "Dosya Yolu"),
        ):
            for item in strings_obj.get(key) or []:
                rows.append(
                    (
                        safe_text(item.get("id")),
                        label,
                        safe_text(item.get("value")),
                        safe_text(item.get("string_id")),
                    )
                )
        for bucket, label in (("ascii", "ASCII String"), ("utf16", "UTF-16 String")):
            for item in strings_obj.get(bucket) or []:
                rows.append(
                    (
                        safe_text(item.get("id")),
                        label,
                        safe_text(item.get("value")),
                        safe_text(item.get("offset")),
                    )
                )

        self.iocs_table.setRowCount(len(rows))
        for row, vals in enumerate(rows):
            self._set_row(self.iocs_table, row, list(vals), vals[0])
        self._apply_ioc_filter(self.ioc_filter_input.text())

    def _set_row(
        self,
        table: QTableWidget,
        row: int,
        values: list[str],
        evidence_id: str,
    ) -> None:
        for col, val in enumerate(values):
            item = QTableWidgetItem(val)
            item.setData(Qt.ItemDataRole.UserRole, (val, [evidence_id]))
            table.setItem(row, col, item)

    def _apply_ioc_filter(self, query: str) -> None:
        needle = query.strip().lower()
        for row in range(self.iocs_table.rowCount()):
            if not needle:
                self.iocs_table.setRowHidden(row, False)
                continue
            row_text = " ".join(
                (self.iocs_table.item(row, col).text() if self.iocs_table.item(row, col) else "")
                for col in range(self.iocs_table.columnCount())
            ).lower()
            self.iocs_table.setRowHidden(row, needle not in row_text)

    def _on_evidence_item_clicked(self, item: QListWidgetItem) -> None:
        payload = item.data(Qt.ItemDataRole.UserRole)
        if isinstance(payload, tuple) and len(payload) == 2:
            header_text, ev_ids = payload
            self.evidence_panel.show_evidence(str(header_text), list(ev_ids))

    def _on_table_evidence_clicked(self, item: QTableWidgetItem) -> None:
        payload = item.data(Qt.ItemDataRole.UserRole)
        if isinstance(payload, tuple) and len(payload) == 2:
            header_text, ev_ids = payload
            self.evidence_panel.show_evidence(str(header_text), list(ev_ids))

    # --- Dışa aktarma ---

    def _on_export_json(self) -> None:
        if self._current_result is None:
            return
        default_name = f"{(self._current_result.get('file') or {}).get('name', 'rapor')}.json"
        path_str, _ = QFileDialog.getSaveFileName(
            self, "JSON Raporunu Kaydet", default_name, "JSON Dosyaları (*.json)"
        )
        if path_str:
            export_json(self._current_result, Path(path_str))

    def _on_export_html(self) -> None:
        if self._current_result is None:
            return
        default_name = f"{(self._current_result.get('file') or {}).get('name', 'rapor')}.html"
        path_str, _ = QFileDialog.getSaveFileName(
            self, "HTML Raporunu Kaydet", default_name, "HTML Dosyaları (*.html)"
        )
        if path_str:
            export_html(self._current_result, Path(path_str))

    def _update_button_states(self) -> None:
        busy = self._is_analyzing or self._is_ai_running
        has_result = self._current_result is not None

        self.setAcceptDrops(not busy)
        self.select_file_btn.setEnabled(not busy)
        self.start_btn.setEnabled(self._selected_file is not None and not busy)
        self.cancel_btn.setEnabled(busy)
        self.export_json_btn.setEnabled(has_result and not busy)
        self.export_html_btn.setEnabled(has_result and not busy)
        self.ai_btn.setEnabled(has_result and not busy)
        set_plain_tooltip(
            self.ai_btn,
            "Yapay zekaya gönderilecek veriyi önce önizleme penceresinde gösterir ve onay ister.",
        )

    def closeEvent(self, event: Any) -> None:
        self._invalidate_pending_work()
        super().closeEvent(event)
