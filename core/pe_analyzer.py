"""Windows PE (EXE/DLL) dosyalarını çalıştırmadan statik olarak analiz eden modül."""

from __future__ import annotations

import hashlib
import math
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pefile

from core._proc_utils import AnalysisCancelledError
from core.ai_reporter import build_recommendation, evaluate_risk
from core.capa_runner import run_capa_analysis
from core.config import (
    MAX_ASCII_STRINGS,
    MAX_CAPA_ADDRESSES_PER_MATCH,
    MAX_FILE_SIZE_BYTES,
    MAX_STRING_LENGTH,
    MAX_UTF16_STRINGS,
    MIN_STRING_LENGTH,
    OVERLAY_SIGNIFICANT_MIN_BYTES,
    OVERLAY_SIGNIFICANT_RATIO,
    PACKING_ENTROPY_THRESHOLD,
    PACKING_MIN_IMPORT_COUNT,
    RESOURCE_COMPRESSED_ENTROPY_THRESHOLD,
    RESOURCE_COMPRESSED_MIN_BYTES,
    RESOURCE_COMPRESSED_SIGNIFICANT_RATIO,
    SCHEMA_VERSION,
)
from core.yara_runner import run_yara_analysis

# Derlenmiş regex desenleri (ASCII ve UTF-16LE için aynı karakter kümesi)
_ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{" + str(MIN_STRING_LENGTH).encode() + rb",}")
_UTF16_STRING_RE = re.compile(
    rb"(?:[\x20-\x7e]\x00){" + str(MIN_STRING_LENGTH).encode() + rb",}"
)

_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_REGISTRY_RE = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|"
    r"HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\s\"'<>]+",
    re.IGNORECASE,
)
_FILE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]+|"
    r"\\(?:Windows|System32|SysWOW64|Program Files|ProgramData|Users)\\[^\s\"'<>]+)",
    re.IGNORECASE,
)

_MACHINE_MAP = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
    0x0200: "IA64",
}

_COMPILE_TIME_NOTE = (
    "Derlenme zamanı PE başlığından okunmuştur; sahte veya sıfırlanmış olabilir, kesin bilgi sayılmaz."
)


def _empty_limits() -> dict[str, Any]:
    """Hata durumları için sıfırlanmış limits sözlüğü döndürür."""
    return {
        "max_file_size_bytes": MAX_FILE_SIZE_BYTES,
        "max_string_length": MAX_STRING_LENGTH,
        "max_capa_addresses_per_match": MAX_CAPA_ADDRESSES_PER_MATCH,
        "ascii_strings": {"total": 0, "shown": 0, "truncated": False},
        "utf16_strings": {"total": 0, "shown": 0, "truncated": False},
        "sections": {"total": 0, "shown": 0},
        "imports": {"total": 0, "shown": 0},
        "exports": {"total": 0, "shown": 0},
        "urls": {"total": 0, "shown": 0},
        "ips": {"total": 0, "shown": 0},
        "registry_paths": {"total": 0, "shown": 0},
        "file_paths": {"total": 0, "shown": 0},
        "capabilities": {"total": 0, "shown": 0},
        "yara_matches": {"total": 0, "shown": 0},
    }


def _empty_tools() -> dict[str, Any]:
    """Hata durumları için varsayılan tools sözlüğü döndürür."""
    return {
        "capa": {"status": "skipped", "rules_version": None, "duration_seconds": 0.0},
        "yara": {"status": "skipped", "rules_version": None, "duration_seconds": 0.0},
    }


def _build_error_result(
    file_name: str,
    size_bytes: int,
    md5_hash: str | None,
    sha256_hash: str | None,
    code: str,
    message: str,
    warnings: list[str],
) -> dict[str, Any]:
    """Şemaya uygun hata JSON çıktısı oluşturur."""
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": "error",
        "error": {"code": code, "message": message},
        "file": {
            "name": file_name,
            "size_bytes": size_bytes,
            "md5": md5_hash,
            "sha256": sha256_hash,
            "type": "other",
        },
        "pe": None,
        "sections": [],
        "imports": [],
        "exports": [],
        "strings": {
            "ascii": [],
            "utf16": [],
            "urls": [],
            "ips": [],
            "registry_paths": [],
            "file_paths": [],
        },
        "capabilities": [],
        "yara_matches": [],
        "tools": _empty_tools(),
        "limits": _empty_limits(),
        "warnings": warnings,
    }
    risk, risk_reasons = evaluate_risk(result)
    result["risk"] = risk
    result["risk_reasons"] = risk_reasons
    result["recommendation"] = build_recommendation(risk)
    return result


def _format_compile_time(timestamp: int) -> str | None:
    """PE TimeDateStamp değerini ISO-8601 UTC formatına çevirir."""
    if not timestamp or timestamp < 0:
        return None
    try:
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _get_subsystem_name(subsystem_val: int) -> str:
    """PE subsystem sayısal değerini okunabilir ada dönüştürür."""
    raw_name = pefile.SUBSYSTEM_TYPE.get(subsystem_val)
    if isinstance(raw_name, str):
        return raw_name.replace("IMAGE_SUBSYSTEM_", "")
    return f"UNKNOWN_{subsystem_val}"


def _has_directory_entry(pe: pefile.PE, entry_name: str) -> bool:
    """Belirtilen PE DataDirectory girişinin dolu olup olmadığını kontrol eder."""
    idx = pefile.DIRECTORY_ENTRY.get(entry_name)
    if idx is None or not hasattr(pe, "OPTIONAL_HEADER"):
        return False
    data_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if idx >= len(data_dir):
        return False
    entry = data_dir[idx]
    return bool(entry.VirtualAddress and entry.Size)


def _extract_sections(pe: pefile.PE) -> list[dict[str, Any]]:
    """PE bölümlerini benzersiz SEC-xxx kimlikleriyle çıkarır."""
    sections: list[dict[str, Any]] = []
    for idx, sec in enumerate(getattr(pe, "sections", []), start=1):
        name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        chars = sec.Characteristics
        perms: list[str] = []
        if chars & 0x40000000:
            perms.append("R")
        if chars & 0x80000000:
            perms.append("W")
        if chars & 0x20000000:
            perms.append("X")
        sections.append(
            {
                "id": f"SEC-{idx:03d}",
                "name": name,
                "virtual_size": int(sec.Misc_VirtualSize),
                "raw_size": int(sec.SizeOfRawData),
                "entropy": round(float(sec.get_entropy()), 4),
                "permissions": perms,
            }
        )
    return sections


def _extract_imports(pe: pefile.PE) -> tuple[list[dict[str, Any]], int]:
    """Normal ve gecikmeli (delay) import'ları IMP-xxx kimlikleriyle çıkarır."""
    imports_out: list[dict[str, Any]] = []
    imp_counter = 0

    def _collect(entries: Any, is_delayed: bool) -> None:
        nonlocal imp_counter
        if not entries:
            return
        for entry in entries:
            dll_bytes = getattr(entry, "dll", b"") or b""
            dll_name = dll_bytes.decode("utf-8", errors="replace")
            funcs: list[dict[str, Any]] = []
            for sym in getattr(entry, "imports", []):
                imp_counter += 1
                raw_name = getattr(sym, "name", None)
                func_name = (
                    raw_name.decode("utf-8", errors="replace")
                    if isinstance(raw_name, (bytes, bytearray))
                    else None
                )
                ordinal = getattr(sym, "ordinal", None)
                funcs.append(
                    {
                        "id": f"IMP-{imp_counter:03d}",
                        "name": func_name,
                        "ordinal": int(ordinal) if ordinal is not None else None,
                    }
                )
            imports_out.append(
                {
                    "dll": dll_name,
                    "is_delayed": is_delayed,
                    "functions": funcs,
                }
            )

    _collect(getattr(pe, "DIRECTORY_ENTRY_IMPORT", None), is_delayed=False)
    _collect(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None), is_delayed=True)
    return imports_out, imp_counter


def _extract_exports(pe: pefile.PE) -> list[dict[str, Any]]:
    """Export edilen sembolleri EXP-xxx kimlikleriyle çıkarır."""
    exports_out: list[dict[str, Any]] = []
    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not export_dir:
        return exports_out
    for idx, sym in enumerate(getattr(export_dir, "symbols", []), start=1):
        raw_name = getattr(sym, "name", None)
        name = (
            raw_name.decode("utf-8", errors="replace")
            if isinstance(raw_name, (bytes, bytearray))
            else None
        )
        exports_out.append(
            {
                "id": f"EXP-{idx:03d}",
                "name": name,
                "ordinal": int(sym.ordinal),
                "rva": f"0x{int(sym.address):08x}",
            }
        )
    return exports_out


def _extract_strings_and_iocs(
    raw_bytes: bytes,
    warnings: list[str],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any], bool]:
    """Tüm ASCII/UTF-16LE string'lerden IOC'leri çıkarır, sonra string listelerini kırpar."""
    all_strings: list[tuple[str, str, str, int]] = []  # (id, text, encoding, offset)
    str_counter = 0

    for match in _ASCII_STRING_RE.finditer(raw_bytes):
        str_counter += 1
        text = match.group().decode("ascii", errors="replace")
        all_strings.append((f"STR-{str_counter:03d}", text, "ascii", match.start()))

    for match in _UTF16_STRING_RE.finditer(raw_bytes):
        str_counter += 1
        text = match.group().decode("utf-16le", errors="replace")
        all_strings.append((f"STR-{str_counter:03d}", text, "utf-16le", match.start()))

    # Kırpma öncesi TÜM string'lerden URL, IP, registry ve dosya yolu çıkarımı
    ioc_counter = 0
    seen_iocs: set[tuple[str, str]] = set()
    ioc_string_ids: set[str] = set()
    urls: list[dict[str, Any]] = []
    ips: list[dict[str, Any]] = []
    registry_paths: list[dict[str, Any]] = []
    file_paths: list[dict[str, Any]] = []

    def _add_iocs(pattern: re.Pattern[str], bucket: list[dict[str, Any]], kind: str, str_id: str, text: str) -> None:
        nonlocal ioc_counter
        for m in pattern.finditer(text):
            val = m.group().rstrip(".,;:")
            if not val or (kind, val) in seen_iocs:
                continue
            seen_iocs.add((kind, val))
            ioc_string_ids.add(str_id)
            ioc_counter += 1
            bucket.append({"id": f"IOC-{ioc_counter:03d}", "value": val, "string_id": str_id})

    for str_id, text, _, _ in all_strings:
        _add_iocs(_URL_RE, urls, "url", str_id, text)
        _add_iocs(_IP_RE, ips, "ip", str_id, text)
        _add_iocs(_REGISTRY_RE, registry_paths, "reg", str_id, text)
        _add_iocs(_FILE_PATH_RE, file_paths, "path", str_id, text)

    # Tekil string uzunluk kırpması ve liste sınırlandırması (IOC kaynakları korunur)
    ascii_all: list[dict[str, Any]] = []
    utf16_all: list[dict[str, Any]] = []
    for str_id, text, encoding, offset in all_strings:
        is_truncated = len(text) > MAX_STRING_LENGTH
        value = text[:MAX_STRING_LENGTH] if is_truncated else text
        item = {
            "id": str_id,
            "value": value,
            "encoding": encoding,
            "offset": f"0x{offset:08x}",
            "truncated": is_truncated,
        }
        if encoding == "ascii":
            ascii_all.append(item)
        else:
            utf16_all.append(item)

    def _clip_preserving_iocs(items: list[dict[str, Any]], limit: int) -> tuple[list[dict[str, Any]], bool]:
        if len(items) <= limit:
            return items, False
        shown = list(items[:limit])
        shown_ids = {item["id"] for item in shown}
        for item in items[limit:]:
            if item["id"] in ioc_string_ids and item["id"] not in shown_ids:
                shown.append(item)
                shown_ids.add(item["id"])
        return shown, True

    ascii_shown, ascii_truncated = _clip_preserving_iocs(ascii_all, MAX_ASCII_STRINGS)
    utf16_shown, utf16_truncated = _clip_preserving_iocs(utf16_all, MAX_UTF16_STRINGS)

    if ascii_truncated:
        warnings.append(
            f"ASCII string sayısı sınırı aşıldı ({len(ascii_all)} -> {len(ascii_shown)}); "
            "liste kırpıldı (IOC kaynakları korundu)."
        )
    if utf16_truncated:
        warnings.append(
            f"UTF-16 string sayısı sınırı aşıldı ({len(utf16_all)} -> {len(utf16_shown)}); "
            "liste kırpıldı (IOC kaynakları korundu)."
        )

    strings_dict = {
        "ascii": ascii_shown,
        "utf16": utf16_shown,
        "urls": urls,
        "ips": ips,
        "registry_paths": registry_paths,
        "file_paths": file_paths,
    }
    string_limits = {
        "ascii_strings": {
            "total": len(ascii_all),
            "shown": len(ascii_shown),
            "truncated": ascii_truncated,
        },
        "utf16_strings": {
            "total": len(utf16_all),
            "shown": len(utf16_shown),
            "truncated": utf16_truncated,
        },
        "urls": {"total": len(urls), "shown": len(urls)},
        "ips": {"total": len(ips), "shown": len(ips)},
        "registry_paths": {"total": len(registry_paths), "shown": len(registry_paths)},
        "file_paths": {"total": len(file_paths), "shown": len(file_paths)},
    }
    return strings_dict, string_limits, (ascii_truncated or utf16_truncated)


def _calculate_entropy(data: bytes) -> float:
    """Verilen bayt dizisinin Shannon entropisini (0.0 - 8.0) hesaplar."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            prob = count / total
            entropy -= prob * math.log2(prob)
    return entropy


def _analyze_overlay(pe: pefile.PE, raw_bytes: bytes) -> dict[str, Any]:
    """PE overlay alanını Authenticode imza tablosunu (Security Directory) hariç tutarak ölçer."""
    empty = {
        "present": False,
        "offset": None,
        "size_bytes": 0,
        "ratio": 0.0,
        "entropy": None,
        "significant": False,
    }
    file_size = len(raw_bytes)
    if file_size == 0:
        return empty

    ov_offset = pe.get_overlay_data_start_offset()
    if ov_offset is None or ov_offset >= file_size:
        return empty

    sec_idx = pefile.DIRECTORY_ENTRY.get("IMAGE_DIRECTORY_ENTRY_SECURITY")
    sec_start = sec_end = 0
    if sec_idx is not None and hasattr(pe, "OPTIONAL_HEADER"):
        data_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if sec_idx < len(data_dir):
            sec_entry = data_dir[sec_idx]
            if sec_entry.VirtualAddress and sec_entry.Size:
                sec_start = int(sec_entry.VirtualAddress)
                sec_end = sec_start + int(sec_entry.Size)

    if sec_end > sec_start:
        cut_start = max(ov_offset, sec_start)
        cut_end = min(file_size, sec_end)
        if cut_end > cut_start:
            effective_bytes = raw_bytes[ov_offset:cut_start] + raw_bytes[cut_end:]
        else:
            effective_bytes = raw_bytes[ov_offset:]
    else:
        effective_bytes = raw_bytes[ov_offset:]

    eff_size = len(effective_bytes)
    if eff_size == 0:
        return empty

    ratio = round(eff_size / file_size, 4)
    entropy = round(_calculate_entropy(effective_bytes), 4)
    significant = ratio >= OVERLAY_SIGNIFICANT_RATIO and eff_size >= OVERLAY_SIGNIFICANT_MIN_BYTES
    return {
        "present": True,
        "offset": int(ov_offset),
        "size_bytes": eff_size,
        "ratio": ratio,
        "entropy": entropy,
        "significant": significant,
    }


def _analyze_compressed_resources(pe: pefile.PE, file_size: int) -> dict[str, Any]:
    """Kaynak (.rsrc) bölümündeki büyük ve yüksek entropili sıkıştırılmış verileri tespit eder."""
    entries: list[dict[str, Any]] = []
    total_size = 0

    if file_size > 0 and hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        def _walk(node: Any, path: str = "") -> None:
            nonlocal total_size
            if hasattr(node, "directory"):
                for entry in node.directory.entries:
                    name = str(entry.name) if entry.name else str(entry.struct.Id)
                    _walk(entry, f"{path}/{name}" if path else name)
            elif hasattr(node, "data"):
                sz = int(node.data.struct.Size)
                rva = int(node.data.struct.OffsetToData)
                if sz < RESOURCE_COMPRESSED_MIN_BYTES:
                    return
                try:
                    chunk = pe.get_data(rva, sz)
                except pefile.PEFormatError:
                    return
                ent = round(_calculate_entropy(chunk), 4)
                if ent >= RESOURCE_COMPRESSED_ENTROPY_THRESHOLD:
                    total_size += sz
                    entries.append(
                        {
                            "path": path or "unknown",
                            "size_bytes": sz,
                            "ratio": round(sz / file_size, 4),
                            "entropy": ent,
                        }
                    )

        _walk(pe.DIRECTORY_ENTRY_RESOURCE)

    total_ratio = round(total_size / file_size, 4) if file_size > 0 else 0.0
    significant = bool(entries) and total_ratio >= RESOURCE_COMPRESSED_SIGNIFICANT_RATIO
    return {
        "present": bool(entries),
        "total_size_bytes": total_size,
        "ratio": total_ratio,
        "significant": significant,
        "entries": entries,
    }


def _detect_dotnet_apphost(
    raw_bytes: bytes,
    is_dotnet: bool,
    file_name: str,
) -> tuple[bool, str | None]:
    """CLR başlığı olmayan yerel .NET başlatıcısını (apphost) tespit eder."""
    if is_dotnet:
        return False, None

    has_hostfxr = b"hostfxr" in raw_bytes
    has_apphost_marker = (
        b"Microsoft.NETCore.App" in raw_bytes
        or b"COREHOST" in raw_bytes
        or b"apphost" in raw_bytes.lower()
    )
    if not (has_hostfxr and has_apphost_marker):
        return False, None

    stem = Path(file_name).stem
    if stem:
        candidate = f"{stem}.dll"
        if candidate.encode("utf-8", errors="ignore").lower() in raw_bytes.lower():
            return True, candidate
    return True, None


def _evaluate_packing_suspicion(
    sections: list[dict[str, Any]],
    total_import_funcs: int,
    is_dotnet: bool,
) -> dict[str, Any]:
    """Çalıştırılabilir bölümlerde yüksek entropi ve düşük import sayısına göre paketlenme şüphesini değerlendirir."""
    reasons: list[str] = []
    for sec in sections:
        if "X" in sec.get("permissions", []) and sec.get("entropy", 0.0) >= PACKING_ENTROPY_THRESHOLD:
            reasons.append(
                f"Çalıştırılabilir '{sec['name']}' bölümünde yüksek entropi tespit edildi "
                f"({sec['entropy']:.4f} >= {PACKING_ENTROPY_THRESHOLD})."
            )

    if not is_dotnet and total_import_funcs <= PACKING_MIN_IMPORT_COUNT:
        reasons.append(
            f"Çok az import fonksiyonu bulundu ({total_import_funcs} <= {PACKING_MIN_IMPORT_COUNT})."
        )

    return {
        "suspected": bool(reasons),
        "reasons": reasons,
    }


def _notify_progress(
    progress_callback: Callable[[str], None] | None,
    cancel_event: threading.Event | None,
    message: str,
) -> None:
    """İptal durumunu kontrol eder ve varsa ilerleme geri çağırımını tetikler."""
    if cancel_event is not None and cancel_event.is_set():
        raise AnalysisCancelledError("Analiz kullanıcı tarafından iptal edildi.")
    if progress_callback is not None:
        progress_callback(message)


def analyze_pe_file(
    file_path: str | Path,
    *,
    capa_rules_dir: str | Path | None = None,
    capa_sigs_dir: str | Path | None = None,
    yara_rules_dir: str | Path | None = None,
    capa_timeout: float | None = None,
    yara_timeout: float | None = None,
    progress_callback: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Verilen Windows PE dosyasını çalıştırmadan analiz eder ve JSON uyumlu sözlük döndürür."""
    _notify_progress(
        progress_callback,
        cancel_event,
        "Dosya okunuyor ve PE başlıkları ayrıştırılıyor...",
    )
    path = Path(file_path)
    file_name = path.name or str(path)
    warnings: list[str] = []

    if not path.exists():
        msg = f"Dosya bulunamadı: {path}"
        warnings.append(msg)
        return _build_error_result(file_name, 0, None, None, "FILE_NOT_FOUND", msg, warnings)

    if not path.is_file():
        msg = f"Belirtilen yol bir dosya değil: {path}"
        warnings.append(msg)
        return _build_error_result(file_name, 0, None, None, "NOT_A_FILE", msg, warnings)

    try:
        size_bytes = path.stat().st_size
    except OSError as exc:
        msg = f"Dosya boyutu okunamadı: {exc}"
        warnings.append(msg)
        return _build_error_result(file_name, 0, None, None, "IO_ERROR", msg, warnings)

    if size_bytes > MAX_FILE_SIZE_BYTES:
        msg = (
            f"Dosya boyutu ({size_bytes} byte) izin verilen maksimum sınırı "
            f"({MAX_FILE_SIZE_BYTES} byte) aşıyor."
        )
        warnings.append(msg)
        return _build_error_result(
            file_name, size_bytes, None, None, "FILE_TOO_LARGE", msg, warnings
        )

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        msg = f"Dosya okunamadı: {exc}"
        warnings.append(msg)
        return _build_error_result(
            file_name, size_bytes, None, None, "IO_ERROR", msg, warnings
        )

    md5_hash = hashlib.md5(raw_bytes).hexdigest()
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()

    if size_bytes == 0:
        msg = "Dosya boş (0 byte); geçerli bir PE dosyası değil."
        warnings.append(msg)
        return _build_error_result(
            file_name, size_bytes, md5_hash, sha256_hash, "EMPTY_FILE", msg, warnings
        )

    pe: pefile.PE | None = None
    try:
        pe = pefile.PE(data=raw_bytes, fast_load=False)
    except pefile.PEFormatError as exc:
        msg = f"Dosya geçerli bir Windows PE (EXE/DLL) formatında değil veya başlığı bozuk: {exc}"
        warnings.append("Dosya geçerli bir PE olmadığı için analiz yapılamadı.")
        return _build_error_result(
            file_name, size_bytes, md5_hash, sha256_hash, "INVALID_PE", msg, warnings
        )
    except Exception as exc:
        msg = f"PE ayrıştırma sırasında beklenmeyen hata oluştu: {exc}"
        warnings.append("PE ayrıştırma hatası nedeniyle analiz tamamlanamadı.")
        return _build_error_result(
            file_name, size_bytes, md5_hash, sha256_hash, "PE_PARSE_ERROR", msg, warnings
        )

    try:
        if pe.is_dll():
            file_type = "DLL"
        elif pe.is_exe():
            file_type = "EXE"
        else:
            file_type = "other"

        machine = int(getattr(pe.FILE_HEADER, "Machine", 0))
        architecture = _MACHINE_MAP.get(machine, f"0x{machine:04x}")
        compile_time_utc = _format_compile_time(
            int(getattr(pe.FILE_HEADER, "TimeDateStamp", 0))
        )
        subsystem_val = int(getattr(pe.OPTIONAL_HEADER, "Subsystem", 0))
        subsystem = _get_subsystem_name(subsystem_val)

        has_signature = _has_directory_entry(pe, "IMAGE_DIRECTORY_ENTRY_SECURITY")
        signature_note = (
            "İmza tablosu (Security Directory) mevcut; kriptografik olarak doğrulanmadı."
            if has_signature
            else "İmza tablosu bulunamadı."
        )
        if has_signature:
            warnings.append(
                "Dosyada imza tablosu bulunuyor ancak imza kriptografik olarak doğrulanmadı."
            )

        is_dotnet = _has_directory_entry(pe, "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR")
        is_dotnet_apphost, dotnet_apphost_target = _detect_dotnet_apphost(
            raw_bytes, is_dotnet, file_name
        )
        analysis_scope = "limited" if (is_dotnet or is_dotnet_apphost) else "full"
        if is_dotnet:
            warnings.append(
                ".NET (CLR) dosyası tespit edildi; yalnızca sınırlı analiz yapıldı."
            )
        elif is_dotnet_apphost:
            if dotnet_apphost_target:
                warnings.append(
                    f".NET başlatıcısı (apphost) tespit edildi (hedef: {dotnet_apphost_target}); "
                    "asıl yönetilen kod hedef dosyada yer aldığından yalnızca sınırlı analiz yapıldı."
                )
            else:
                warnings.append(
                    ".NET başlatıcısı (apphost) tespit edildi; "
                    "asıl yönetilen kod ayrı bir .NET derlemesinde yer aldığından yalnızca sınırlı analiz yapıldı."
                )

        overlay_info = _analyze_overlay(pe, raw_bytes)
        if overlay_info["significant"]:
            warnings.append(
                f"Dosyanın önemli bir bölümü (%{overlay_info['ratio'] * 100:.2f}, "
                f"{overlay_info['size_bytes']} bayt) PE overlay alanında yer alıyor; "
                "YARA ham dosyayı tarar ancak sıkıştırılmış/gömülü içeriğin içi açılıp incelenmez."
            )

        compressed_resources = _analyze_compressed_resources(pe, size_bytes)
        if compressed_resources["significant"]:
            warnings.append(
                f"Kaynak (.rsrc) bölümünde büyük yüksek entropili veri "
                f"(%{compressed_resources['ratio'] * 100:.2f}, {compressed_resources['total_size_bytes']} bayt) "
                "tespit edildi; YARA ham dosyayı tarar ancak sıkıştırılmış içeriğin içi açılıp incelenmez."
            )

        sections = _extract_sections(pe)
        imports, total_import_funcs = _extract_imports(pe)
        exports = _extract_exports(pe)
    finally:
        pe.close()

    _notify_progress(
        progress_callback,
        cancel_event,
        "String ve IOC çıkarımı yapılıyor...",
    )
    strings_dict, string_limits, strings_clipped = _extract_strings_and_iocs(
        raw_bytes, warnings
    )

    packing_suspicion = _evaluate_packing_suspicion(sections, total_import_funcs, is_dotnet)
    if packing_suspicion["suspected"]:
        warnings.append(
            "Paketlenme şüphesi tespit edildi: " + " ".join(packing_suspicion["reasons"])
        )

    _notify_progress(
        progress_callback,
        cancel_event,
        "capa yetenek analizi yapılıyor (yaklaşık 90 sn sürebilir)...",
    )
    capabilities, capa_tool, capa_warnings = run_capa_analysis(
        path,
        rules_dir=Path(capa_rules_dir) if capa_rules_dir is not None else None,
        sigs_dir=Path(capa_sigs_dir) if capa_sigs_dir is not None else None,
        timeout_seconds=capa_timeout,
        cancel_event=cancel_event,
    )
    warnings.extend(capa_warnings)

    _notify_progress(
        progress_callback,
        cancel_event,
        "YARA kuralları taranıyor...",
    )
    yara_matches, yara_tool, yara_warnings = run_yara_analysis(
        path,
        file_type=file_type,
        rules_dir=Path(yara_rules_dir) if yara_rules_dir is not None else None,
        timeout_seconds=yara_timeout,
        cancel_event=cancel_event,
    )
    warnings.extend(yara_warnings)

    _notify_progress(
        progress_callback,
        cancel_event,
        "Risk değerlendirmesi hazırlanıyor...",
    )

    tools_incomplete = capa_tool["status"] != "ok" or yara_tool["status"] != "ok"
    unscanned_content = (
        overlay_info["significant"] or compressed_resources["significant"]
    )
    status = (
        "partial"
        if (is_dotnet or is_dotnet_apphost or unscanned_content or strings_clipped or tools_incomplete)
        else "ok"
    )

    limits = {
        "max_file_size_bytes": MAX_FILE_SIZE_BYTES,
        "max_string_length": MAX_STRING_LENGTH,
        "max_capa_addresses_per_match": MAX_CAPA_ADDRESSES_PER_MATCH,
        **string_limits,
        "sections": {"total": len(sections), "shown": len(sections)},
        "imports": {"total": total_import_funcs, "shown": total_import_funcs},
        "exports": {"total": len(exports), "shown": len(exports)},
        "capabilities": {"total": len(capabilities), "shown": len(capabilities)},
        "yara_matches": {"total": len(yara_matches), "shown": len(yara_matches)},
    }

    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "error": None,
        "file": {
            "name": file_name,
            "size_bytes": size_bytes,
            "md5": md5_hash,
            "sha256": sha256_hash,
            "type": file_type,
        },
        "pe": {
            "architecture": architecture,
            "compile_time_utc": compile_time_utc,
            "compile_time_note": _COMPILE_TIME_NOTE,
            "subsystem": subsystem,
            "has_signature": has_signature,
            "signature_note": signature_note,
            "is_dotnet": is_dotnet,
            "is_dotnet_apphost": is_dotnet_apphost,
            "dotnet_apphost_target": dotnet_apphost_target,
            "analysis_scope": analysis_scope,
            "packing_suspicion": packing_suspicion,
            "overlay": overlay_info,
            "compressed_resources": compressed_resources,
        },
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "strings": strings_dict,
        "capabilities": capabilities,
        "yara_matches": yara_matches,
        "tools": {
            "capa": capa_tool,
            "yara": yara_tool,
        },
        "limits": limits,
        "warnings": warnings,
    }
    risk, risk_reasons = evaluate_risk(result)
    result["risk"] = risk
    result["risk_reasons"] = risk_reasons
    result["recommendation"] = build_recommendation(risk)
    return result
