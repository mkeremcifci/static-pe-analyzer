"""capa statik yetenek analizi çalıştırıcısı."""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from core._proc_utils import run_with_timeout
from core.config import (
    CAPA_TIMEOUT_SECONDS,
    DEFAULT_CAPA_RULES_DIR,
    DEFAULT_CAPA_SIGS_DIR,
    MAX_CAPA_ADDRESSES_PER_MATCH,
)


def _detect_rules_version(rules_dir: Path) -> str | None:
    """Kural klasöründeki sürüm bilgisini (.rules_version, VERSION veya git tag) okur."""
    for fname in (".rules_version", "VERSION", "version.txt"):
        vfile = rules_dir / fname
        if vfile.is_file():
            text = vfile.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                return text.splitlines()[0].strip()

    if (rules_dir / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(rules_dir), "describe", "--tags", "--always"],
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


def _collect_signature_paths(sigs_dir: Path | None) -> list[Path]:
    """Verilen dizindeki FLIRT imza dosyalarını (.pat, .pat.gz, .sig) toplar."""
    if not sigs_dir or not sigs_dir.is_dir():
        return []
    return sorted(
        p
        for p in sigs_dir.rglob("*")
        if p.is_file() and (p.suffix.lower() in (".pat", ".sig") or p.name.lower().endswith(".pat.gz"))
    )


def _format_capa_address(addr: Any) -> str:
    """capa adres nesnesini okunabilir hex/metin formatına çevirir."""
    import capa.features.freeze as frz

    frozen = frz.Address.from_capa(addr)
    val = getattr(frozen, "value", None)
    if isinstance(val, int):
        return f"0x{val:08x}"
    addr_type = getattr(frozen, "type", None)
    if addr_type is not None:
        return str(getattr(addr_type, "value", addr_type))
    return str(addr)


def _execute_capa_worker(
    sample_path_str: str,
    rules_dir_str: str,
    sigs_dir_str: str | None,
    max_addresses: int,
) -> dict[str, Any]:
    """Alt süreçte capa analizini çalıştırır (spawn uyumlu modül-üstü fonksiyon)."""
    import capa.capabilities.common
    import capa.loader
    import capa.rules

    # vivisect / capa gürültülü loglarını bastır
    logging.getLogger("vivisect").setLevel(logging.CRITICAL)
    logging.getLogger("envi").setLevel(logging.CRITICAL)
    logging.getLogger("capa").setLevel(logging.ERROR)

    sample_path = Path(sample_path_str)
    rules_dir = Path(rules_dir_str)
    sigs_dir = Path(sigs_dir_str) if sigs_dir_str else None

    rules = capa.rules.get_rules([rules_dir], enable_cache=False)
    sigpaths = _collect_signature_paths(sigs_dir)

    detected_format = capa.loader.get_format(sample_path)
    backend = (
        capa.loader.BACKEND_DOTNET
        if detected_format == capa.loader.FORMAT_DOTNET
        else capa.loader.BACKEND_VIV
    )

    extractor = capa.loader.get_extractor(
        sample_path,
        capa.loader.FORMAT_AUTO,
        capa.loader.OS_AUTO,
        backend,
        sigpaths,
        disable_progress=True,
    )
    cap_res = capa.capabilities.common.find_capabilities(
        rules, extractor, disable_progress=True
    )

    findings: list[dict[str, Any]] = []
    sorted_items = sorted(cap_res.matches.items(), key=lambda kv: kv[0])
    for rule_name, matches in sorted_items:
        rule = rules[rule_name]
        if rule.meta.get("capa/subscope-rule"):
            continue

        all_addresses = [_format_capa_address(addr) for addr, _ in matches]
        scopes_meta = rule.meta.get("scopes") or {}
        scope_val = scopes_meta.get("static") if isinstance(scopes_meta, dict) else None
        if not scope_val and hasattr(rule, "scopes"):
            scope_val = getattr(getattr(rule.scopes, "static", None), "value", None)

        findings.append(
            {
                "name": str(rule.meta.get("name") or rule_name),
                "namespace": rule.meta.get("namespace"),
                "scope": str(scope_val or "unknown"),
                "mbc": [str(x) for x in (rule.meta.get("mbc") or [])],
                "attack": [str(x) for x in (rule.meta.get("att&ck") or [])],
                "matches_count": len(all_addresses),
                "addresses": all_addresses[:max_addresses],
            }
        )

    findings.sort(key=lambda item: (item["namespace"] or "", item["name"]))
    for idx, item in enumerate(findings, start=1):
        item["id"] = f"CAPA-{idx:03d}"

    return {
        "capabilities": findings,
        "sigs_count": len(sigpaths),
    }


def run_capa_analysis(
    file_path: Path,
    rules_dir: Path | None = None,
    sigs_dir: Path | None = None,
    timeout_seconds: float | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    """
    Verilen PE dosyası üzerinde zaman aşımlı capa analizi çalıştırır.

    Dönüş: (capabilities_listesi, tool_durum_sözlüğü, warnings_listesi)
    """
    target_rules_dir = Path(rules_dir) if rules_dir is not None else DEFAULT_CAPA_RULES_DIR
    target_sigs_dir = Path(sigs_dir) if sigs_dir is not None else DEFAULT_CAPA_SIGS_DIR
    timeout = float(CAPA_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds)

    warnings: list[str] = []
    start = time.monotonic()

    if not target_rules_dir.is_dir():
        elapsed = round(time.monotonic() - start, 3)
        warnings.append(
            f"capa kural klasörü bulunamadı ({target_rules_dir}); capa analizi atlandı."
        )
        return [], {"status": "skipped", "rules_version": None, "duration_seconds": elapsed}, warnings

    has_rules = any(
        p.is_file() and p.suffix.lower() in (".yml", ".yaml")
        for p in target_rules_dir.rglob("*")
    )
    if not has_rules:
        elapsed = round(time.monotonic() - start, 3)
        warnings.append(
            f"capa kural klasörü boş ({target_rules_dir}); capa analizi atlandı."
        )
        return [], {"status": "skipped", "rules_version": None, "duration_seconds": elapsed}, warnings

    rules_version = _detect_rules_version(target_rules_dir)
    sigs_arg = str(target_sigs_dir) if target_sigs_dir.is_dir() else None

    if cancel_event is None:
        proc_status, payload = run_with_timeout(
            _execute_capa_worker,
            (
                str(file_path),
                str(target_rules_dir),
                sigs_arg,
                MAX_CAPA_ADDRESSES_PER_MATCH,
            ),
            timeout,
        )
    else:
        proc_status, payload = run_with_timeout(
            _execute_capa_worker,
            (
                str(file_path),
                str(target_rules_dir),
                sigs_arg,
                MAX_CAPA_ADDRESSES_PER_MATCH,
            ),
            timeout,
            cancel_event=cancel_event,
        )
    elapsed = round(time.monotonic() - start, 3)

    if proc_status == "cancelled":
        warnings.append("capa analizi kullanıcı tarafından iptal edildi.")
        return (
            [],
            {"status": "skipped", "rules_version": rules_version, "duration_seconds": elapsed},
            warnings,
        )

    if proc_status == "timeout":
        warnings.append(
            f"capa analizi {int(timeout)} saniyelik zaman aşımını aştığı için durduruldu."
        )
        return (
            [],
            {"status": "timeout", "rules_version": rules_version, "duration_seconds": elapsed},
            warnings,
        )

    if proc_status == "error":
        warnings.append(f"capa analizi sırasında hata oluştu: {payload}")
        return (
            [],
            {"status": "error", "rules_version": rules_version, "duration_seconds": elapsed},
            warnings,
        )

    capabilities = payload["capabilities"]
    if payload.get("sigs_count", 0) == 0:
        warnings.append(
            "capa FLIRT imza dosyaları (sigs) bulunamadı; kütüphane fonksiyonları ayrıştırılmadan analiz yapıldı."
        )

    return (
        capabilities,
        {"status": "ok", "rules_version": rules_version, "duration_seconds": elapsed},
        warnings,
    )
