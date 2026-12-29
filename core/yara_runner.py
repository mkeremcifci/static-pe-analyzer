"""YARA kural derleme ve tarama çalıştırıcısı."""

from __future__ import annotations

import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from core._proc_utils import run_with_timeout
from core.config import (
    DEFAULT_YARA_RULES_DIR,
    MAX_YARA_DATA_PREVIEW_LENGTH,
    MAX_YARA_STRING_INSTANCES,
    YARA_TIMEOUT_SECONDS,
)


def _detect_rules_version(rules_dir: Path) -> str | None:
    """YARA kural klasöründeki sürüm veya commit bilgisini okur."""
    for fname in (".rules_version", "VERSION", "version.txt"):
        vfile = rules_dir / fname
        if vfile.is_file():
            text = vfile.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                return text.splitlines()[0].strip()

    if (rules_dir / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(rules_dir), "rev-parse", "--short", "HEAD"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except OSError:
            pass
    return None


def _build_externals(file_path: Path, file_type: str) -> dict[str, Any]:
    """Neo23x0/signature-base gibi kuralların beklediği harici değişkenleri hazırlar."""
    return {
        "filename": file_path.name,
        "filepath": str(file_path.parent),
        "extension": file_path.suffix.lower(),
        "filetype": file_type.upper() if file_type != "other" else "",
        "owner": "",
    }


def _safe_preview(raw_data: bytes) -> str:
    """Eşleşen byte dizisinden güvenli ve sınırlı uzunlukta metin önizlemesi üretir."""
    text = raw_data.decode("utf-8", errors="replace")
    cleaned = "".join(ch if 32 <= ord(ch) < 127 or ch in "\t" else "." for ch in text)
    if len(cleaned) > MAX_YARA_DATA_PREVIEW_LENGTH:
        return cleaned[:MAX_YARA_DATA_PREVIEW_LENGTH] + "..."
    return cleaned


def _compile_yara_rules(
    rule_files: list[Path],
    externals: dict[str, Any],
) -> tuple[Any, int]:
    """
    Kural dosyalarını derler. Toplu derleme başarısız olursa sorunlu dosyaları atlayıp
    geçerli olanları tekil veya toplu olarak derler.
    """
    import yara

    filepaths_map = {f"ns_{idx}_{p.stem}": str(p) for idx, p in enumerate(rule_files)}
    try:
        return yara.compile(filepaths=filepaths_map, externals=externals), 0
    except yara.Error:
        pass

    valid_map: dict[str, str] = {}
    skipped_count = 0
    for idx, rule_path in enumerate(rule_files):
        try:
            yara.compile(filepath=str(rule_path), externals=externals)
            valid_map[f"ns_{idx}_{rule_path.stem}"] = str(rule_path)
        except yara.Error:
            skipped_count += 1

    if not valid_map:
        return None, skipped_count

    try:
        return yara.compile(filepaths=valid_map, externals=externals), skipped_count
    except yara.Error:
        # Çakışan kural adları varsa tekil derlenmiş kurallar listesi döndür
        compiled_list = []
        for rule_path_str in valid_map.values():
            try:
                compiled_list.append(yara.compile(filepath=rule_path_str, externals=externals))
            except yara.Error:
                skipped_count += 1
        return compiled_list, skipped_count


def _execute_yara_worker(
    sample_path_str: str,
    rules_dir_str: str,
    file_type: str,
    scan_timeout_seconds: int,
) -> dict[str, Any]:
    """Alt süreçte YARA kural derleme ve taramasını çalıştırır."""
    sample_path = Path(sample_path_str)
    rules_dir = Path(rules_dir_str)

    rule_files = sorted(
        p
        for p in rules_dir.rglob("*")
        if p.is_file() and p.suffix.lower() in (".yar", ".yara")
    )
    externals = _build_externals(sample_path, file_type)
    compiled, skipped_count = _compile_yara_rules(rule_files, externals)

    if not compiled:
        return {"matches": [], "skipped_count": skipped_count, "compiled_empty": True}

    raw_bytes = sample_path.read_bytes()
    raw_matches: list[Any] = []
    if isinstance(compiled, list):
        for ruleset in compiled:
            raw_matches.extend(
                ruleset.match(data=raw_bytes, externals=externals, timeout=scan_timeout_seconds)
            )
    else:
        raw_matches = compiled.match(
            data=raw_bytes, externals=externals, timeout=scan_timeout_seconds
        )

    findings: list[dict[str, Any]] = []
    for match in raw_matches:
        strings_matched: list[dict[str, Any]] = []
        for sm in getattr(match, "strings", []):
            for inst in getattr(sm, "instances", []):
                if len(strings_matched) >= MAX_YARA_STRING_INSTANCES:
                    break
                strings_matched.append(
                    {
                        "identifier": str(sm.identifier),
                        "offset": f"0x{int(inst.offset):08x}",
                        "matched_data_preview": _safe_preview(bytes(inst.matched_data)),
                    }
                )
            if len(strings_matched) >= MAX_YARA_STRING_INSTANCES:
                break

        meta_clean: dict[str, Any] = {}
        for k, v in (getattr(match, "meta", {}) or {}).items():
            if isinstance(v, (str, int, float, bool)) or v is None:
                meta_clean[str(k)] = v
            else:
                meta_clean[str(k)] = str(v)

        findings.append(
            {
                "rule": str(match.rule),
                "namespace": str(match.namespace),
                "tags": [str(t) for t in (getattr(match, "tags", []) or [])],
                "meta": meta_clean,
                "strings_matched": strings_matched,
            }
        )

    findings.sort(key=lambda item: (item["rule"], item["namespace"]))
    for idx, item in enumerate(findings, start=1):
        item["id"] = f"YARA-{idx:03d}"

    return {"matches": findings, "skipped_count": skipped_count, "compiled_empty": False}


def run_yara_analysis(
    file_path: Path,
    file_type: str = "other",
    rules_dir: Path | None = None,
    timeout_seconds: float | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    """
    Verilen dosya üzerinde zaman aşımlı YARA taraması çalıştırır.

    Dönüş: (yara_matches_listesi, tool_durum_sözlüğü, warnings_listesi)
    """
    target_rules_dir = Path(rules_dir) if rules_dir is not None else DEFAULT_YARA_RULES_DIR
    timeout = float(YARA_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds)

    warnings: list[str] = []
    start = time.monotonic()

    if not target_rules_dir.is_dir():
        elapsed = round(time.monotonic() - start, 3)
        warnings.append(
            f"YARA kural klasörü bulunamadı ({target_rules_dir}); YARA taraması atlandı."
        )
        return [], {"status": "skipped", "rules_version": None, "duration_seconds": elapsed}, warnings

    has_rules = any(
        p.is_file() and p.suffix.lower() in (".yar", ".yara")
        for p in target_rules_dir.rglob("*")
    )
    if not has_rules:
        elapsed = round(time.monotonic() - start, 3)
        warnings.append(
            f"YARA kural klasörü boş ({target_rules_dir}); YARA taraması atlandı."
        )
        return [], {"status": "skipped", "rules_version": None, "duration_seconds": elapsed}, warnings

    rules_version = _detect_rules_version(target_rules_dir)
    if cancel_event is None:
        proc_status, payload = run_with_timeout(
            _execute_yara_worker,
            (
                str(file_path),
                str(target_rules_dir),
                file_type,
                max(1, int(timeout)),
            ),
            timeout,
        )
    else:
        proc_status, payload = run_with_timeout(
            _execute_yara_worker,
            (
                str(file_path),
                str(target_rules_dir),
                file_type,
                max(1, int(timeout)),
            ),
            timeout,
            cancel_event=cancel_event,
        )
    elapsed = round(time.monotonic() - start, 3)

    if proc_status == "cancelled":
        warnings.append("YARA taraması kullanıcı tarafından iptal edildi.")
        return (
            [],
            {"status": "skipped", "rules_version": rules_version, "duration_seconds": elapsed},
            warnings,
        )

    if proc_status == "timeout":
        warnings.append(
            f"YARA taraması {int(timeout)} saniyelik zaman aşımını aştığı için durduruldu."
        )
        return (
            [],
            {"status": "timeout", "rules_version": rules_version, "duration_seconds": elapsed},
            warnings,
        )

    if proc_status == "error":
        warnings.append(f"YARA taraması sırasında hata oluştu: {payload}")
        return (
            [],
            {"status": "error", "rules_version": rules_version, "duration_seconds": elapsed},
            warnings,
        )

    skipped_count = int(payload.get("skipped_count", 0))
    if skipped_count > 0:
        warnings.append(
            f"YARA kural derlemesinde {skipped_count} kural dosyası uyumsuzluk nedeniyle atlandı."
        )

    if payload.get("compiled_empty"):
        warnings.append("Geçerli YARA kuralı derlenemediği için tarama yapılamadı.")
        return (
            [],
            {"status": "error", "rules_version": rules_version, "duration_seconds": elapsed},
            warnings,
        )

    return (
        payload["matches"],
        {"status": "ok", "rules_version": rules_version, "duration_seconds": elapsed},
        warnings,
    )
