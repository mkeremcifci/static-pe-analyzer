"""Qt bileşenlerinde dosyadan/AI'dan gelen metinleri güvenli düz metin olarak göstermek için yardımcılar."""

from __future__ import annotations

import html
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QWidget


def safe_text(value: Any, fallback: str = "-") -> str:
    """Herhangi bir değeri güvenli düz metne dönüştürür."""
    if value is None:
        return fallback
    text = str(value)
    return text if text else fallback


def configure_plain_label(label: QLabel, text: str | None = None) -> QLabel:
    """QLabel bileşenini yalnızca düz metin ve tıklanamaz bağlantı moduna alır."""
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setOpenExternalLinks(False)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if text is not None:
        label.setText(text)
    return label


def set_plain_tooltip(widget: QWidget, text: str) -> None:
    """Tooltip içinde HTML/link yorumlanmasını önleyerek düz metin tooltip ayarlar."""
    if not text:
        widget.setToolTip("")
        return
    # Qt tooltip'leri '<' veya '>' içeren metinleri rich text yorumlayabilir;
    # kaçışlama ile HTML etiketleri ve bağlantılar düz metin olarak kalır.
    widget.setToolTip(html.escape(text, quote=True))


def format_empty_tool_message(
    tool_key: str,
    tool_info: dict[str, Any] | None,
    warnings: list[str] | None,
) -> str:
    """Boş capa/YARA tabloları için araç durumuna göre Türkçe açıklama döndürür."""
    status = str((tool_info or {}).get("status") or "skipped").lower()
    if status == "ok":
        return "Tarama tamamlandı, eşleşme bulunamadı."

    needle = tool_key.lower()
    matched_warnings = [
        str(w).strip() for w in (warnings or []) if needle in str(w).lower()
    ]
    if matched_warnings:
        reason = " ".join(matched_warnings)
    elif status == "timeout":
        reason = "Zaman aşımı nedeniyle durduruldu."
    elif status == "error":
        reason = "Araç hatası nedeniyle tarama tamamlanamadı."
    else:
        reason = "Araç atlandı veya kural bulunamadı."
    return f"Tarama yapılamadı ({status}): {reason}"
