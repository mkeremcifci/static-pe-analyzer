"""Analiz motoru için merkezi sınır ve yapılandırma ayarları."""

from __future__ import annotations

import os
from pathlib import Path

SCHEMA_VERSION = "1.4.0"

# Yapay zeka raporlama ayarları
DEFAULT_AI_MODEL = os.environ.get("AI_MODEL", "gemini-3.5-flash-lite")
AI_TIMEOUT_SECONDS = 60.0
MAX_AI_PAYLOAD_BYTES = 60_000
MAX_NOTABLE_STRINGS_FOR_AI = 50

# Deterministik risk değerlendirme kuralları (ilk taslak; signature-base ve capa-rules için)
YARA_STRONG_RULE_PREFIXES = (
    "MAL_",
    "APT_",
    "APT30_",
    "RANSOM_",
    "CRIME_",
    "EXPL_",
    "EXP_",
    "IMPLANT_",
    "WEBSHELL_",
    "COBALTSTRIKE_",
    "EQUATIONGROUP_",
    "EQGRP_",
)
YARA_WEAK_RULE_PREFIXES = ("PUA_", "SUSP_", "HKTL_", "GEN_")
YARA_NOISY_TAGS = ("HIGHVOL",)
YARA_STRONG_SCORE_THRESHOLD = 75

# Hassas capa yetenek adları (küçük harf, tam/alt-dize eşleşmesi için)
SENSITIVE_CAPA_RULE_NAMES = (
    "log keystrokes via polling",
    "log keystrokes via hook",
    "log keystrokes",
    "capture screenshot",
    "create reverse shell",
    "inject dll",
    "inject shellcode",
    "inject thread",
    "inject pe",
    "process hollowing",
)

# Proje kök dizini ve varsayılan kural klasörleri
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _resolve_default_dir(env_var: str, relative_parts: tuple[str, ...]) -> Path:
    """Ortam değişkeni, paket kökü veya çalışma dizininden varsayılan klasör yolunu çözer."""
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return Path(env_val)
    pkg_candidate = PROJECT_ROOT.joinpath(*relative_parts)
    if pkg_candidate.exists():
        return pkg_candidate
    cwd_candidate = Path.cwd().joinpath(*relative_parts)
    if cwd_candidate.exists():
        return cwd_candidate
    return pkg_candidate


DEFAULT_CAPA_RULES_DIR = _resolve_default_dir("CAPA_RULES_DIR", ("rules", "capa"))
DEFAULT_CAPA_SIGS_DIR = _resolve_default_dir("CAPA_SIGS_DIR", ("rules", "sigs"))
DEFAULT_YARA_RULES_DIR = _resolve_default_dir("YARA_RULES_DIR", ("rules", "yara"))

# Araç zaman aşımları (saniye)
CAPA_TIMEOUT_SECONDS = 300
YARA_TIMEOUT_SECONDS = 60

# capa bulgu başına gösterilecek maksimum adres sayısı
MAX_CAPA_ADDRESSES_PER_MATCH = 20

# YARA eşleşme başına gösterilecek maksimum string örneği ve önizleme uzunluğu
MAX_YARA_STRING_INSTANCES = 10
MAX_YARA_DATA_PREVIEW_LENGTH = 80

# Paketlenme şüphesi eşikleri
PACKING_ENTROPY_THRESHOLD = 7.0
PACKING_MIN_IMPORT_COUNT = 5

# Büyük overlay ve sıkıştırılmış kaynak eşikleri (az sayıda temiz örneğe göre seçilmiştir)
OVERLAY_SIGNIFICANT_RATIO = 0.50
OVERLAY_SIGNIFICANT_MIN_BYTES = 262_144
RESOURCE_COMPRESSED_MIN_BYTES = 262_144
RESOURCE_COMPRESSED_ENTROPY_THRESHOLD = 7.0
RESOURCE_COMPRESSED_SIGNIFICANT_RATIO = 0.50

# Maksimum dosya boyutu: 50 MB
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024

# String çıkarım sınırları
MIN_STRING_LENGTH = 4
MAX_STRING_LENGTH = 512
MAX_ASCII_STRINGS = 2000
MAX_UTF16_STRINGS = 2000
