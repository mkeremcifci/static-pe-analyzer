"""API'ye gönderilecek veriyi kullanıcıya gösterip onay alan pencere."""

from __future__ import annotations

import json
import os
from typing import Any

from dotenv import load_dotenv
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.ai_reporter import build_dry_run_output
from core.config import MAX_AI_PAYLOAD_BYTES
from ui.text_utils import configure_plain_label


class AIConsentDialog(QDialog):
    """Yapay zeka API'sine gönderilecek içeriği gösterir ve açık onay ister."""

    def __init__(
        self,
        analysis_result: dict[str, Any],
        *,
        model: str | None = None,
        max_payload_bytes: int = MAX_AI_PAYLOAD_BYTES,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Yapay Zeka Gönderim Onayı")
        self.resize(760, 580)

        load_dotenv(override=False)
        self.api_key_present = bool(os.environ.get("GEMINI_API_KEY", "").strip())
        self.dry_run_data = build_dry_run_output(
            analysis_result,
            model=model,
            max_payload_bytes=max_payload_bytes,
        )

        layout = QVBoxLayout(self)

        info_label = configure_plain_label(
            QLabel(self),
            "Onay verirseniz yalnızca aşağıdaki maskelenmiş ve küçültülmüş analiz JSON'u "
            "Google Gemini API'ye gönderilecektir. Dosya ikilisi ve dosya adı gönderilmez.",
        )
        info_label.setWordWrap(True)
        layout.addWidget(info_label)

        reduction = self.dry_run_data.get("payload_reduction") or {}
        meta_text = (
            f"Model: {self.dry_run_data.get('model')} | "
            f"Veri Boyutu: {reduction.get('final_bytes', 0)} / "
            f"{reduction.get('max_bytes', max_payload_bytes)} bayt "
            f"(Orijinal: {reduction.get('original_bytes', 0)} bayt)"
        )
        self.meta_label = configure_plain_label(QLabel(self), meta_text)
        layout.addWidget(self.meta_label)

        trimmed_steps = reduction.get("trimmed_steps") or []
        if trimmed_steps:
            trim_label = configure_plain_label(
                QLabel(self),
                "Küçültme Adımları: " + " ; ".join(str(s) for s in trimmed_steps),
            )
            trim_label.setWordWrap(True)
            layout.addWidget(trim_label)

        sys_label = configure_plain_label(QLabel(self), "Gönderilecek Sistem Talimatı:")
        sys_label.setStyleSheet("font-weight: bold;")
        layout.addWidget(sys_label)

        self.system_edit = QPlainTextEdit(self)
        self.system_edit.setReadOnly(True)
        self.system_edit.setPlainText(str(self.dry_run_data.get("system_instruction", "")))
        self.system_edit.setMaximumHeight(130)
        layout.addWidget(self.system_edit)

        payload_label = configure_plain_label(QLabel(self), "Gönderilecek JSON İçeriği:")
        payload_label.setStyleSheet("font-weight: bold;")
        layout.addWidget(payload_label)

        self.payload_edit = QPlainTextEdit(self)
        self.payload_edit.setReadOnly(True)
        self.payload_edit.setPlainText(
            json.dumps(
                self.dry_run_data.get("contents_payload", {}),
                ensure_ascii=False,
                indent=2,
            )
        )
        layout.addWidget(self.payload_edit, 1)

        if not self.api_key_present:
            self.key_warning_label = configure_plain_label(
                QLabel(self),
                "GEMINI_API_KEY tanımlı değil. API anahtarı olmadan yalnızca yerel rapor kullanılabilir.",
            )
            self.key_warning_label.setWordWrap(True)
            self.key_warning_label.setStyleSheet("color: #b45309; font-weight: bold;")
            layout.addWidget(self.key_warning_label)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)

        self.cancel_button = QPushButton("İptal (Yalnızca Yerel Rapor)", self)
        self.cancel_button.clicked.connect(self.reject)
        btn_row.addWidget(self.cancel_button)

        self.approve_button = QPushButton("Onayla ve API'ye Gönder", self)
        self.approve_button.setEnabled(self.api_key_present)
        self.approve_button.clicked.connect(self.accept)
        btn_row.addWidget(self.approve_button)

        layout.addLayout(btn_row)
