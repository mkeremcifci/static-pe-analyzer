# PE Analiz Çıktısı JSON Şeması (`schema_version: "1.0.0"`)

Bu belge, `core.pe_analyzer` ve `analyze <dosya>` komut satırı aracının ürettiği JSON çıktısının resmi şemasını tanımlar.

## Üst Düzey Alanlar

| Alan | Tür | Açıklama |
| :--- | :--- | :--- |
| `schema_version` | `string` | Şema sürümü (`"1.0.0"`). |
| `status` | `string` | `"ok"` \| `"partial"` \| `"error"` (Aşağıdaki kurallara göre atanır). |
| `error` | `object \| null` | Hata durumunda `{"code": string, "message": string}`, aksi halde `null`. |
| `file` | `object` | Dosya kimlik ve özet bilgileri. |
| `pe` | `object \| null` | PE başlık bilgileri. Dosya PE değilse veya bozuksa `null`. |
| `sections` | `array<object>` | PE bölümleri (`SEC-001` vb.). |
| `imports` | `array<object>` | Normal ve gecikmeli (delay) import edilen DLL'ler ve fonksiyonlar (`IMP-001` vb.). |
| `exports` | `array<object>` | Export edilen semboller (`EXP-001` vb.). |
| `strings` | `object` | Çıkarılan ASCII/UTF-16 string'ler (`STR-001` vb.) ve IOC listeleri (`IOC-001` vb.). |
| `limits` | `object` | Uygulanan sınırlar ve her liste için toplam/gösterilen sayılar. |
| `warnings` | `array<string>` | Analiz sırasındaki Türkçe uyarılar. |

### `status` Değer Kuralları
- `"ok"`: PE analizi eksiksiz tamamlandı, `.NET` sınırlaması veya string liste kırpılması yok.
- `"partial"`: Analiz tamamlandı ancak kapsam sınırlı (`.NET` CLR dosyası tespit edildiğinde `analysis_scope = "limited"`) **veya** `ascii` / `utf16` string listelerinden en az biri maksimum sayı sınırı nedeniyle kırpıldı. (IOC kaynak string'leri kırpma sınırının dışında kalsa bile `strings` listesinde korunur.)
- `"error"`: Dosya bulunamadı, okunamadı, `50 MB` boyut sınırını aştı, boş (0 byte), PE formatında değil veya PE başlığı bozuk.

---

## Alan Detayları

### 1. `file`
```json
{
  "name": "ornek.exe",
  "size_bytes": 102400,
  "md5": "d41d8cd98f00b204e9800998ecf8427e",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "type": "EXE"
}
```
- `type`: `"EXE"` | `"DLL"` | `"other"` (Bozuk veya PE olmayan dosyalarda `"other"`).
- `md5`, `sha256`: Dosya okunamıyorsa `null` olabilir.

### 2. `pe`
```json
{
  "architecture": "x64",
  "compile_time_utc": "2024-01-15T12:00:00Z",
  "compile_time_note": "Derlenme zamanı PE başlığından okunmuştur; sahte veya sıfırlanmış olabilir, kesin bilgi sayılmaz.",
  "subsystem": "WINDOWS_GUI",
  "has_signature": true,
  "signature_note": "İmza tablosu (Security Directory) mevcut; kriptografik doğrulama yapılmadı.",
  "is_dotnet": false,
  "analysis_scope": "full"
}
```
- `compile_time_utc`: ISO-8601 UTC string veya geçersiz/sıfır ise `null`. Sahte olabileceği için kesin bilgi sayılmaz.
- `has_signature`: Yalnızca `IMAGE_DIRECTORY_ENTRY_SECURITY` girişinin varlığını belirtir; imzanın geçerli veya güvenilir olduğunu göstermez.
- `is_dotnet`: CLR (.NET) başlığı (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`) varsa `true`.
- `analysis_scope`: `"full"` | `"limited"`. `.NET` dosyalarında `"limited"` olur ve `warnings` listesine uyarı eklenir.

### 3. `sections`
```json
[
  {
    "id": "SEC-001",
    "name": ".text",
    "virtual_size": 4096,
    "raw_size": 4096,
    "entropy": 6.2145,
    "permissions": ["R", "X"]
  }
]
```
- `permissions`: Bölüm bayraklarına göre `"R"` (okuma), `"W"` (yazma), `"X"` (çalıştırma) değerlerini içerir.

### 4. `imports`
Normal (`DIRECTORY_ENTRY_IMPORT`) ve gecikmeli (`DIRECTORY_ENTRY_DELAY_IMPORT`) import'ları içerir:
```json
[
  {
    "dll": "KERNEL32.dll",
    "is_delayed": false,
    "functions": [
      {
        "id": "IMP-001",
        "name": "CreateFileW",
        "ordinal": null
      },
      {
        "id": "IMP-002",
        "name": null,
        "ordinal": 42
      }
    ]
  }
]
```

### 5. `exports`
```json
[
  {
    "id": "EXP-001",
    "name": "DllRegisterServer",
    "ordinal": 1,
    "rva": "0x00001234"
  }
]
```

### 6. `strings`
URL, IP, registry yolu ve dosya yolu listeleri, ASCII/UTF-16 listeleri kırpılmadan önce **tüm** çıkarılan string'lerden üretilir.
```json
{
  "ascii": [
    {
      "id": "STR-001",
      "value": "https://example.com/api",
      "encoding": "ascii",
      "offset": "0x00001a40",
      "truncated": false
    }
  ],
  "utf16": [
    {
      "id": "STR-002",
      "value": "C:\\Windows\\System32\\cmd.exe",
      "encoding": "utf-16le",
      "offset": "0x00002b00",
      "truncated": false
    }
  ],
  "urls": [
    {
      "id": "IOC-001",
      "value": "https://example.com/api",
      "string_id": "STR-001"
    }
  ],
  "ips": [],
  "registry_paths": [],
  "file_paths": [
    {
      "id": "IOC-002",
      "value": "C:\\Windows\\System32\\cmd.exe",
      "string_id": "STR-002"
    }
  ]
}
```
- `truncated`: Tekil string uzunluğu `max_string_length` sınırını aşarsa `true` olur ve değer kırpılır.

### 7. `limits`
Her liste için toplam ve gösterilen öğe sayısını bildirir:
```json
{
  "max_file_size_bytes": 52428800,
  "max_string_length": 512,
  "ascii_strings": { "total": 2500, "shown": 2000, "truncated": true },
  "utf16_strings": { "total": 120, "shown": 120, "truncated": false },
  "sections": { "total": 5, "shown": 5 },
  "imports": { "total": 140, "shown": 140 },
  "exports": { "total": 0, "shown": 0 },
  "urls": { "total": 3, "shown": 3 },
  "ips": { "total": 1, "shown": 1 },
  "registry_paths": { "total": 0, "shown": 0 },
  "file_paths": { "total": 4, "shown": 4 }
}
```

### 8. Hata Durumu Örneği (PE Olmayan / Bozuk Dosya)
```json
{
  "schema_version": "1.0.0",
  "status": "error",
  "error": {
    "code": "INVALID_PE",
    "message": "Dosya geçerli bir Windows PE (EXE/DLL) formatında değil veya başlığı bozuk."
  },
  "file": {
    "name": "bozuk.bin",
    "size_bytes": 128,
    "md5": "...",
    "sha256": "...",
    "type": "other"
  },
  "pe": null,
  "sections": [],
  "imports": [],
  "exports": [],
  "strings": {
    "ascii": [],
    "utf16": [],
    "urls": [],
    "ips": [],
    "registry_paths": [],
    "file_paths": []
  },
  "limits": {
    "max_file_size_bytes": 52428800,
    "max_string_length": 512,
    "ascii_strings": { "total": 0, "shown": 0, "truncated": false },
    "utf16_strings": { "total": 0, "shown": 0, "truncated": false },
    "sections": { "total": 0, "shown": 0 },
    "imports": { "total": 0, "shown": 0 },
    "exports": { "total": 0, "shown": 0 },
    "urls": { "total": 0, "shown": 0 },
    "ips": { "total": 0, "shown": 0 },
    "registry_paths": { "total": 0, "shown": 0 },
    "file_paths": { "total": 0, "shown": 0 }
  },
  "warnings": [
    "Dosya geçerli bir PE olmadığı için analiz yapılamadı."
  ]
}
```
