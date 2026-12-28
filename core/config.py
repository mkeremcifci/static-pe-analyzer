"""Analiz motoru için merkezi sınır ve yapılandırma ayarları."""

from __future__ import annotations

import os
from pathlib import Path

SCHEMA_VERSION = "1.2.0"

# Yapay zeka raporlama ayarları
DEFAULT_AI_MODEL = os.environ.get("AI_MODEL", "gemini-3.8-flash")
AI_TIMEOUT_SECONDS = 60.0
MAX_AI_PAYLOAD_BYTES = 60_000
MAX_NOTABLE_STRINGS_FOR_AI = 50

# Proje kök dizini ve varsayılan kural klasörleri
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CAPA_RULES_DIR = Path(
    os.environ.get("CAPA_RULES_DIR", str(PROJECT_ROOT / "rules" / "capa"))
)
DEFAULT_CAPA_SIGS_DIR = Path(
    os.environ.get("CAPA_SIGS_DIR", str(PROJECT_ROOT / "rules" / "sigs"))
)
DEFAULT_YARA_RULES_DIR = Path(
    os.environ.get("YARA_RULES_DIR", str(PROJECT_ROOT / "rules" / "yara"))
)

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

# Maksimum dosya boyutu: 50 MB
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024

# String çıkarım sınırları
MIN_STRING_LENGTH = 4
MAX_STRING_LENGTH = 512
MAX_ASCII_STRINGS = 2000
MAX_UTF16_STRINGS = 2000
