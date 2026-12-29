"""Analiz JSON'undaki kanıt kimliklerini çözen ve görüntüleyen panel."""

from __future__ import annotations

from typing import Any

from PySide6.QtWidgets import QLabel, QPlainTextEdit, QVBoxLayout, QWidget

from ui.text_utils import configure_plain_label, safe_text


def build_evidence_index(analysis_result: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Analiz sonucundaki tüm kanıt öğelerini kimliğine (ID) göre indeksler."""
    index: dict[str, dict[str, Any]] = {}
    if not isinstance(analysis_result, dict):
        return index

    for sec in analysis_result.get("sections") or []:
        ev_id = sec.get("id")
        if ev_id:
            index[str(ev_id)] = {"kind": "section", "data": sec}

    for imp_dll in analysis_result.get("imports") or []:
        dll_name = imp_dll.get("dll")
        is_delayed = bool(imp_dll.get("is_delayed", False))
        for fn in imp_dll.get("functions") or []:
            ev_id = fn.get("id")
            if ev_id:
                index[str(ev_id)] = {
                    "kind": "import",
                    "data": {
                        "id": ev_id,
                        "dll": dll_name,
                        "is_delayed": is_delayed,
                        "name": fn.get("name"),
                        "ordinal": fn.get("ordinal"),
                    },
                }

    for exp in analysis_result.get("exports") or []:
        ev_id = exp.get("id")
        if ev_id:
            index[str(ev_id)] = {"kind": "export", "data": exp}

    strings_obj = analysis_result.get("strings") or {}
    for bucket in ("ascii", "utf16"):
        for item in strings_obj.get(bucket) or []:
            ev_id = item.get("id")
            if ev_id:
                index[str(ev_id)] = {"kind": "string", "data": item}

    ioc_labels = {
        "urls": "URL",
        "ips": "IP Adresi",
        "registry_paths": "Kayıt Defteri Yolu",
        "file_paths": "Dosya Yolu",
    }
    for bucket, label in ioc_labels.items():
        for item in strings_obj.get(bucket) or []:
            ev_id = item.get("id")
            if ev_id:
                index[str(ev_id)] = {
                    "kind": "ioc",
                    "ioc_type": label,
                    "data": item,
                }

    for cap in analysis_result.get("capabilities") or []:
        ev_id = cap.get("id")
        if ev_id:
            index[str(ev_id)] = {"kind": "capability", "data": cap}

    for ym in analysis_result.get("yara_matches") or []:
        ev_id = ym.get("id")
        if ev_id:
            index[str(ev_id)] = {"kind": "yara", "data": ym}

    return index


def format_evidence_entry(evidence_id: str, index: dict[str, dict[str, Any]]) -> str:
    """Tek bir kanıt kimliği için okunabilir Türkçe düz metin açıklaması üretir."""
    entry = index.get(evidence_id)
    if not entry:
        return f"[{evidence_id}]\nBu kanıt kimliği mevcut analiz sonucunda bulunamadı."

    kind = entry.get("kind")
    data = entry.get("data") or {}

    if kind == "capability":
        lines = [
            f"[{evidence_id}] capa Yeteneği",
            f"Ad: {safe_text(data.get('name'))}",
            f"Ad Alanı: {safe_text(data.get('namespace'))}",
            f"Kapsam: {safe_text(data.get('scope'))}",
            f"Eşleşme Sayısı: {safe_text(data.get('matches_count'), '0')}",
        ]
        mbc = data.get("mbc") or []
        if mbc:
            lines.append("MBC: " + ", ".join(str(x) for x in mbc))
        attack = data.get("attack") or []
        if attack:
            lines.append("ATT&CK: " + ", ".join(str(x) for x in attack))
        addrs = data.get("addresses") or []
        if addrs:
            lines.append("Adresler: " + ", ".join(str(a) for a in addrs))
        return "\n".join(lines)

    if kind == "yara":
        lines = [
            f"[{evidence_id}] YARA Eşleşmesi",
            f"Kural: {safe_text(data.get('rule'))}",
            f"Ad Alanı: {safe_text(data.get('namespace'))}",
        ]
        tags = data.get("tags") or []
        if tags:
            lines.append("Etiketler: " + ", ".join(str(t) for t in tags))
        meta = data.get("meta") or {}
        if meta:
            meta_str = "; ".join(f"{k}={v}" for k, v in meta.items())
            lines.append(f"Meta: {meta_str}")
        matched = data.get("strings_matched") or []
        if matched:
            lines.append("Eşleşen Dizeler:")
            for sm in matched:
                lines.append(
                    f"  - {safe_text(sm.get('identifier'))} @ {safe_text(sm.get('offset'))}: "
                    f"{safe_text(sm.get('matched_data_preview'))}"
                )
        return "\n".join(lines)

    if kind == "import":
        fn_name = data.get("name")
        ordinal = data.get("ordinal")
        target = fn_name if fn_name else f"ordinal #{ordinal}"
        delayed_text = "Evet (Gecikmeli)" if data.get("is_delayed") else "Hayır"
        return "\n".join(
            [
                f"[{evidence_id}] PE Import Fonksiyonu",
                f"DLL: {safe_text(data.get('dll'))}",
                f"Fonksiyon: {safe_text(target)}",
                f"Gecikmeli Import: {delayed_text}",
            ]
        )

    if kind == "export":
        return "\n".join(
            [
                f"[{evidence_id}] PE Export Sembolü",
                f"Ad: {safe_text(data.get('name'))}",
                f"Ordinal: {safe_text(data.get('ordinal'))}",
                f"RVA: {safe_text(data.get('rva'))}",
            ]
        )

    if kind == "section":
        perms = ", ".join(str(p) for p in (data.get("permissions") or [])) or "-"
        return "\n".join(
            [
                f"[{evidence_id}] PE Bölümü",
                f"Ad: {safe_text(data.get('name'))}",
                f"Sanal Boyut: {safe_text(data.get('virtual_size'))}",
                f"Ham Boyut: {safe_text(data.get('raw_size'))}",
                f"Entropi: {safe_text(data.get('entropy'))}",
                f"İzinler: {perms}",
            ]
        )

    if kind == "string":
        trunc = "Evet" if data.get("truncated") else "Hayır"
        return "\n".join(
            [
                f"[{evidence_id}] Çıkarılan String",
                f"Kodlama: {safe_text(data.get('encoding'))}",
                f"Ofset: {safe_text(data.get('offset'))}",
                f"Kırpıldı mı: {trunc}",
                f"Değer: {safe_text(data.get('value'))}",
            ]
        )

    if kind == "ioc":
        lines = [
            f"[{evidence_id}] IOC ({safe_text(entry.get('ioc_type'))})",
            f"Değer: {safe_text(data.get('value'))}",
            f"Kaynak String ID: {safe_text(data.get('string_id'))}",
        ]
        str_id = data.get("string_id")
        if str_id and str_id in index:
            str_data = index[str_id].get("data") or {}
            lines.append(
                f"String Konumu: {safe_text(str_data.get('encoding'))} @ {safe_text(str_data.get('offset'))}"
            )
        return "\n".join(lines)

    return f"[{evidence_id}]\n{data}"


class EvidencePanel(QWidget):
    """Tıklanan iddia veya risk nedenine ait kanıt içeriklerini düz metin olarak gösterir."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._index: dict[str, dict[str, Any]] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.title_label = configure_plain_label(QLabel(self), "Kanıt İnceleme")
        self.title_label.setStyleSheet("font-weight: bold;")
        layout.addWidget(self.title_label)

        self.subtitle_label = configure_plain_label(
            QLabel(self),
            "Kanıt içeriğini görmek için bir risk nedenine veya yapay zeka bulgusuna tıklayın.",
        )
        self.subtitle_label.setWordWrap(True)
        layout.addWidget(self.subtitle_label)

        self.content_edit = QPlainTextEdit(self)
        self.content_edit.setReadOnly(True)
        self.content_edit.setPlaceholderText("Henüz bir kanıt seçilmedi.")
        layout.addWidget(self.content_edit, 1)

    def set_analysis_result(self, analysis_result: dict[str, Any] | None) -> None:
        """Yeni analiz sonucu geldiğinde kanıt indeksini günceller ve paneli temizler."""
        self._index = build_evidence_index(analysis_result)
        self.clear()

    def clear(self) -> None:
        """Kanıt görünümünü sıfırlar."""
        self.subtitle_label.setText(
            "Kanıt içeriğini görmek için bir risk nedenine veya yapay zeka bulgusuna tıklayın."
        )
        self.content_edit.clear()

    def show_evidence(self, header_text: str, evidence_ids: list[str]) -> None:
        """Verilen başlık ve kanıt kimlik listesinin içeriklerini düz metin olarak gösterir."""
        self.subtitle_label.setText(safe_text(header_text))
        if not evidence_ids:
            self.content_edit.setPlainText(
                "Bu öğe için bağlantılı kanıt kimliği (evidence_id) bulunmuyor."
            )
            return

        blocks = [format_evidence_entry(str(ev_id), self._index) for ev_id in evidence_ids]
        self.content_edit.setPlainText("\n\n" + ("\n" + "-" * 48 + "\n\n").join(blocks))
