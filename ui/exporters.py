"""Analiz sonucunu JSON ve güvenli HTML formatlarında dışa aktarma yardımcıları."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from ui.text_utils import format_empty_tool_message


def _esc(value: Any, fallback: str = "-") -> str:
    """Tüm metinleri HTML için güvenli şekilde kaçışlar."""
    if value is None or value == "":
        return html.escape(fallback, quote=True)
    return html.escape(str(value), quote=True)


def export_json(analysis_result: dict[str, Any], output_path: Path) -> None:
    """Analiz sonucunu UTF-8 JSON dosyası olarak kaydeder."""
    rendered = json.dumps(analysis_result, ensure_ascii=False, indent=2)
    Path(output_path).write_text(rendered + "\n", encoding="utf-8")


def render_html_report(analysis_result: dict[str, Any]) -> str:
    """Analiz sonucundan tıklanabilir bağlantı ve ham HTML içermeyen rapor üretir."""
    file_info = analysis_result.get("file") or {}
    pe_info = analysis_result.get("pe") or {}
    tools_info = analysis_result.get("tools") or {}
    strings_info = analysis_result.get("strings") or {}
    ai_report = analysis_result.get("ai_report")

    risk_reasons_html = ""
    for item in analysis_result.get("risk_reasons") or []:
        ev_ids = ", ".join(str(x) for x in (item.get("evidence_ids") or [])) or "-"
        risk_reasons_html += (
            f"<li><strong>{_esc(item.get('rule'))}</strong>: "
            f"{_esc(item.get('reason'))} "
            f"(<code>{_esc(ev_ids)}</code>)</li>\n"
        )
    if not risk_reasons_html:
        risk_reasons_html = "<li>Belirlenmiş ek risk nedeni yok.</li>"

    warnings_html = "".join(
        f"<li>{_esc(w)}</li>\n" for w in (analysis_result.get("warnings") or [])
    ) or "<li>Uyarı yok.</li>"

    caps_rows = ""
    for cap in analysis_result.get("capabilities") or []:
        caps_rows += (
            "<tr>"
            f"<td>{_esc(cap.get('id'))}</td>"
            f"<td>{_esc(cap.get('name'))}</td>"
            f"<td>{_esc(cap.get('namespace'))}</td>"
            f"<td>{_esc(cap.get('matches_count'), '0')}</td>"
            "</tr>\n"
        )
    if not caps_rows:
        msg = format_empty_tool_message(
            "capa", tools_info.get("capa"), analysis_result.get("warnings")
        )
        caps_rows = f"<tr><td colspan='4'>{_esc(msg)}</td></tr>"

    yara_rows = ""
    for ym in analysis_result.get("yara_matches") or []:
        tags = ", ".join(str(t) for t in (ym.get("tags") or [])) or "-"
        yara_rows += (
            "<tr>"
            f"<td>{_esc(ym.get('id'))}</td>"
            f"<td>{_esc(ym.get('rule'))}</td>"
            f"<td>{_esc(ym.get('namespace'))}</td>"
            f"<td>{_esc(tags)}</td>"
            "</tr>\n"
        )
    if not yara_rows:
        msg = format_empty_tool_message(
            "yara", tools_info.get("yara"), analysis_result.get("warnings")
        )
        yara_rows = f"<tr><td colspan='4'>{_esc(msg)}</td></tr>"

    ioc_sections = ""
    for key, title in (
        ("urls", "URL'ler"),
        ("ips", "IP Adresleri"),
        ("registry_paths", "Kayıt Defteri Yolları"),
        ("file_paths", "Dosya Yolları"),
    ):
        items = strings_info.get(key) or []
        if items:
            li_items = "".join(
                f"<li><code>{_esc(it.get('id'))}</code>: <code>{_esc(it.get('value'))}</code></li>\n"
                for it in items
            )
        else:
            li_items = "<li>Kayıt yok.</li>"
        ioc_sections += f"<h3>{_esc(title)}</h3>\n<ul>{li_items}</ul>\n"

    ai_section = "<p>Yapay zeka raporu üretilmedi (yalnızca yerel analiz).</p>"
    if isinstance(ai_report, dict):
        validation = ai_report.get("validation") or {}
        if validation.get("narrative_verified") is True:
            val_note = (
                "Kanıt kimlikleri kontrol edildi (çıkarılan iddia yok). "
                "Bu kontrol yalnızca kanıt ID'lerinin varlığını denetler; AI metninin doğruluğunu garanti etmez."
            )
        else:
            removed_cnt = len(validation.get("removed_findings") or [])
            val_note = (
                f"Kanıt kimliği kontrolünde {removed_cnt} iddia geçersiz/eksik kanıt nedeniyle çıkarıldı. "
                "AI metni yanlış olabilir."
            )

        findings_html = ""
        for f in ai_report.get("findings") or []:
            ev_ids = ", ".join(str(x) for x in (f.get("evidence_ids") or [])) or "-"
            findings_html += (
                f"<li>{_esc(f.get('claim'))} "
                f"[Güven: {_esc(f.get('confidence'))}, Kanıt: <code>{_esc(ev_ids)}</code>]</li>\n"
            )
        if not findings_html:
            findings_html = "<li>Bulgu yok.</li>"

        unknowns_html = "".join(
            f"<li>{_esc(u)}</li>\n" for u in (ai_report.get("unknowns") or [])
        ) or "<li>Belirtilen belirsizlik yok.</li>"

        ai_section = f"""
        <div class="notice">
          <strong>Uyarı:</strong> Yapay zeka metni yanlış veya eksik yorum içerebilir.
          {_esc(val_note)}
        </div>
        <p><strong>Özet:</strong> {_esc(ai_report.get('summary'))}</p>
        <p><strong>Olası Amaç:</strong> {_esc(ai_report.get('likely_purpose'))}</p>
        <h3>Yapay Zeka Bulguları</h3>
        <ul>{findings_html}</ul>
        <h3>Belirsizlikler ve Sınırlamalar</h3>
        <ul>{unknowns_html}</ul>
        """

    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>PE Statik Analiz Raporu - {_esc(file_info.get('name'))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; margin: 24px; color: #1f2937; line-height: 1.5; }}
  h1, h2, h3 {{ color: #111827; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0; }}
  th, td {{ border: 1px solid #d1d5db; padding: 6px 8px; text-align: left; font-size: 13px; }}
  th {{ background: #f3f4f6; }}
  code {{ background: #f3f4f6; padding: 1px 4px; border-radius: 3px; word-break: break-all; }}
  .notice {{ background: #fef3c7; border: 1px solid #f59e0b; padding: 10px 12px; border-radius: 4px; margin: 10px 0; }}
</style>
</head>
<body>
  <h1>PE Statik Analiz Raporu</h1>
  <p><strong>Dosya:</strong> {_esc(file_info.get('name'))} |
     <strong>Tür:</strong> {_esc(file_info.get('type'))} |
     <strong>Boyut:</strong> {_esc(file_info.get('size_bytes'))} bayt</p>
  <p><strong>MD5:</strong> <code>{_esc(file_info.get('md5'))}</code><br>
     <strong>SHA-256:</strong> <code>{_esc(file_info.get('sha256'))}</code></p>
  <p><strong>Analiz Durumu:</strong> {_esc(analysis_result.get('status'))} |
     <strong>Mimari:</strong> {_esc(pe_info.get('architecture'))} |
     <strong>Alt Sistem:</strong> {_esc(pe_info.get('subsystem'))} |
     <strong>Kapsam:</strong> {_esc(pe_info.get('analysis_scope'))}</p>
  <p><strong>.NET (CLR):</strong> {'Evet' if pe_info.get('is_dotnet') else 'Hayır'} |
     <strong>.NET Başlatıcısı (Apphost):</strong> {_esc(f"Evet (hedef: {pe_info.get('dotnet_apphost_target')})" if pe_info.get('is_dotnet_apphost') and pe_info.get('dotnet_apphost_target') else ('Evet' if pe_info.get('is_dotnet_apphost') else 'Hayır'))} |
     <strong>Paketlenme Şüphesi:</strong> {'Evet' if (pe_info.get('packing_suspicion') or {}).get('suspected') else 'Hayır'}</p>
  <p><strong>Overlay:</strong> {_esc(f"{(pe_info.get('overlay') or {}).get('size_bytes', 0)} bayt (%{float((pe_info.get('overlay') or {}).get('ratio', 0.0)) * 100:.2f}, entropi: {(pe_info.get('overlay') or {}).get('entropy')})" if (pe_info.get('overlay') or {}).get('present') else 'Yok (0 bayt)')} |
     <strong>Sıkıştırılmış Kaynaklar (.rsrc):</strong> {_esc(f"{(pe_info.get('compressed_resources') or {}).get('total_size_bytes', 0)} bayt (%{float((pe_info.get('compressed_resources') or {}).get('ratio', 0.0)) * 100:.2f})" if (pe_info.get('compressed_resources') or {}).get('present') else 'Yok')}</p>
  <p><strong>capa:</strong> {_esc((tools_info.get('capa') or {}).get('status'))} |
     <strong>YARA:</strong> {_esc((tools_info.get('yara') or {}).get('status'))}</p>

  <h2>Risk Değerlendirmesi</h2>
  <p><strong>Risk Seviyesi:</strong> {_esc(analysis_result.get('risk'))}</p>
  <p><strong>Öneri:</strong> {_esc(analysis_result.get('recommendation'))}</p>
  <h3>Risk Nedenleri</h3>
  <ul>{risk_reasons_html}</ul>

  <h2>Uyarılar</h2>
  <ul>{warnings_html}</ul>

  <h2>Yapay Zeka Yorumu</h2>
  {ai_section}

  <h2>capa Yetenekleri</h2>
  <table>
    <thead><tr><th>ID</th><th>Ad</th><th>Ad Alanı</th><th>Eşleşme</th></tr></thead>
    <tbody>{caps_rows}</tbody>
  </table>

  <h2>YARA Eşleşmeleri</h2>
  <table>
    <thead><tr><th>ID</th><th>Kural</th><th>Ad Alanı</th><th>Etiketler</th></tr></thead>
    <tbody>{yara_rows}</tbody>
  </table>

  <h2>IOC'ler</h2>
  {ioc_sections}
</body>
</html>
"""


def export_html(analysis_result: dict[str, Any], output_path: Path) -> None:
    """Analiz sonucunu güvenli (escaped) HTML dosyası olarak kaydeder."""
    Path(output_path).write_text(render_html_report(analysis_result), encoding="utf-8")
