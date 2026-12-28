"""Analiz motoru için merkezi sınır ve yapılandırma ayarları."""

SCHEMA_VERSION = "1.0.0"

# Maksimum dosya boyutu: 50 MB
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024

# String çıkarım sınırları
MIN_STRING_LENGTH = 4
MAX_STRING_LENGTH = 512
MAX_ASCII_STRINGS = 2000
MAX_UTF16_STRINGS = 2000
