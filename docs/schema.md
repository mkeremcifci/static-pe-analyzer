# PE Analiz Çıktısı JSON Şeması (`schema_version: "1.4.0"`)

Bu belge, `core.pe_analyzer` ve `analyze <dosya>` komut satırı aracının ürettiği JSON çıktısının resmi şemasını tanımlar.

## Üst Düzey Alanlar

| Alan | Tür | Açıklama |
| :--- | :--- | :--- |
| `schema_version` | `string` | Şema sürümü (`"1.4.0"`). |
| `status` | `string` | `"ok"` \| `"partial"` \| `"error"` (Aşağıdaki kurallara göre atanır). |
| `error` | `object \| null` | Hata durumunda `{"code": string, "message": string}`, aksi halde `null`. |
| `file` | `object` | Dosya kimlik ve özet bilgileri. |
| `pe` | `object \| null` | PE başlık bilgileri ve paketlenme şüphesi. Dosya PE değilse veya bozuksa `null`. |
| `sections` | `array<object>` | PE bölümleri (`SEC-001` vb.). |
| `imports` | `array<object>` | Normal ve gecikmeli (delay) import edilen DLL'ler ve fonksiyonlar (`IMP-001` vb.). |
| `exports` | `array<object>` | Export edilen semboller (`EXP-001` vb.). |
| `strings` | `object` | Çıkarılan ASCII/UTF-16 string'ler (`STR-001` vb.) ve IOC listeleri (`IOC-001` vb.). |
| `capabilities` | `array<object>` | `capa` tarafından tespit edilen yetenekler (`CAPA-001` vb.). |
| `yara_matches` | `array<object>` | YARA kurallarıyla eşleşen bulgular (`YARA-001` vb.). |
| `tools` | `object` | `capa` ve `yara` araçlarının çalışma durumu, kural sürümü ve süresi. |
| `limits` | `object` | Uygulanan sınırlar ve her liste için toplam/gösterilen sayılar. |
| `warnings` | `array<string>` | Analiz sırasındaki Türkçe uyarılar. |
| `risk` | `string` | Sabit kurallarla belirlenen deterministik risk seviyesi (`"düşük"` \| `"şüpheli"` \| `"yüksek"` \| `"belirlenemedi"`). |
| `risk_reasons` | `array<object>` | Risk kararını oluşturan kural nedenleri (`rule`, `reason`, `evidence_ids`). |
| `recommendation` | `string` | Risk seviyesine göre sabit kurallarla üretilen Türkçe öneri. |
| `ai_status` | `object` *(isteğe bağlı)* | `--ai` kullanıldığında yapay zeka raporlama durumu (`status`, `model`, `error`, `duration_seconds`). |
| `ai_report` | `object \| null` *(isteğe bağlı)* | `--ai` kullanıldığında Gemini tarafından üretilen ve kodla doğrulanan yapılandırılmış Türkçe rapor; hata/atlama/reddedilme durumunda `null`. |

### `status` Değer Kuralları
- `"ok"`: PE analizi, `capa` ve `yara` taramaları eksiksiz tamamlandı (`tools.capa.status == "ok"` ve `tools.yara.status == "ok"`), `.NET` sınırlaması veya string liste kırpılması yok.
- `"partial"`: Analiz tamamlandı ancak kapsam sınırlı (`.NET` CLR veya `.NET` apphost dosyası tespit edildiğinde `analysis_scope = "limited"`, büyük overlay veya büyük yüksek entropili kaynak verisi saptandığında), string listelerinden en az biri kırpıldı **veya** `capa` / `yara` araçlarından en az biri `"skipped"`, `"error"` veya `"timeout"` durumundaysa (kural klasörü yoksa/boşsa, araç hata verirse veya süre aşılırsa).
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
  "is_dotnet_apphost": false,
  "dotnet_apphost_target": null,
  "analysis_scope": "full",
  "packing_suspicion": {
    "suspected": false,
    "reasons": []
  },
  "overlay": {
    "present": false,
    "offset": null,
    "size_bytes": 0,
    "ratio": 0.0,
    "entropy": null,
    "significant": false
  },
  "compressed_resources": {
    "present": false,
    "total_size_bytes": 0,
    "ratio": 0.0,
    "significant": false,
    "entries": []
  }
}
```
- `compile_time_utc`: ISO-8601 UTC string veya geçersiz/sıfır ise `null`. Sahte olabileceği için kesin bilgi sayılmaz.
- `has_signature`: Yalnızca `IMAGE_DIRECTORY_ENTRY_SECURITY` girişinin varlığını belirtir; imzanın geçerli veya güvenilir olduğunu göstermez.
- `is_dotnet`: CLR (.NET) başlığı (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`) varsa `true`.
- `is_dotnet_apphost`: CLR başlığı olmayıp `hostfxr` / apphost işaretçileri taşıyan yerel .NET başlatıcısı ise `true`.
- `dotnet_apphost_target`: Tespit edilebilen hedef yönetilen derleme adı (ör. `"ILSpy.dll"`) veya `null`.
- `analysis_scope`: `"full"` | `"limited"`. `.NET` CLR veya `.NET` apphost dosyalarında `"limited"` olur ve `warnings` listesine uyarı eklenir.
- `packing_suspicion`: Çalıştırılabilir (`X` izinli) bölümlerde yüksek entropi (`>= 7.0`) veya çok az import fonksiyonu (`<= 5`, `.NET` hariç) varsa `suspected: true` ve Türkçe nedenler listesi döner.
- `overlay`: PE overlay alanının (Authenticode Security Directory hariç) başlangıç ofseti, boyutu, dosya boyutuna oranı, entropisi ve `significant` (`ratio >= 0.50` ve `size_bytes >= 262144`) bayrağı.
- `compressed_resources`: Kaynak (`.rsrc`) bölümünde `>= 262144` bayt ve `entropy >= 7.0` olan girdilerin listesi, toplam boyutu, oranı ve `significant` (`ratio >= 0.50`) bayrağı.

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

### 7. `capabilities`
`capa` tarafından tespit edilen davranışsal yetenekler (`CAPA-001` vb.). Adres listesi bulgu başına en fazla `20` adet ile sınırlandırılır; toplam eşleşme sayısı `matches_count` alanında korunur.

> **Görev 3 (Yapay Zeka Yorumu) Notu:** `capabilities` bulguları yalnızca ikili dosyanın teknik olarak sahip olduğu davranışsal yetenekleri (ör. dosya açma, kayıt defteri okuma, ağ soketi vb.) gösterir; **tek başına zararlılık göstergesi değildir**. Örneğin temiz bir SSH istemcisi olan `putty.exe` üzerinde 69 yetenek tespit edilebilmektedir. Yapay zeka raporu bu yetenekleri tek başına "zararlı" olarak yorumlamamalı, bağlam, YARA eşleşmeleri ve IOC'lerle birlikte değerlendirmelidir.
```json
[
  {
    "id": "CAPA-001",
    "name": "create process",
    "namespace": "host-interaction/process/create",
    "scope": "function",
    "mbc": ["Process::Create Process [C0017]"],
    "attack": ["Execution::Command and Scripting Interpreter [T1059]"],
    "matches_count": 2,
    "addresses": ["0x004012a0", "0x00401500"]
  }
]
```

### 8. `yara_matches`
YARA kurallarıyla eşleşen imzalar (`YARA-001` vb.).
```json
[
  {
    "id": "YARA-001",
    "rule": "APT_Example_Rule",
    "namespace": "default",
    "tags": ["malware"],
    "meta": {"description": "Örnek kural"},
    "strings_matched": [
      {
        "identifier": "$s1",
        "offset": "0x00000400",
        "matched_data_preview": "http://example.com"
      }
    ]
  }
]
```

### 9. `tools`
Her harici analiz aracının çalışma durumunu bildirir (`"Bulgu yok"` ile `"Tarama yapılamadı"` ayrımı için):
```json
{
  "capa": {
    "status": "ok",
    "rules_version": "v9.4.0",
    "duration_seconds": 4.215
  },
  "yara": {
    "status": "skipped",
    "rules_version": null,
    "duration_seconds": 0.002
  }
}
```
- `status`: `"ok"` | `"skipped"` | `"error"` | `"timeout"`.

### 10. `limits`
Her liste için toplam ve gösterilen öğe sayısını bildirir:
```json
{
  "max_file_size_bytes": 52428800,
  "max_string_length": 512,
  "max_capa_addresses_per_match": 20,
  "ascii_strings": { "total": 2500, "shown": 2000, "truncated": true },
  "utf16_strings": { "total": 120, "shown": 120, "truncated": false },
  "sections": { "total": 5, "shown": 5 },
  "imports": { "total": 140, "shown": 140 },
  "exports": { "total": 0, "shown": 0 },
  "urls": { "total": 3, "shown": 3 },
  "ips": { "total": 1, "shown": 1 },
  "registry_paths": { "total": 0, "shown": 0 },
  "file_paths": { "total": 4, "shown": 4 },
  "capabilities": { "total": 12, "shown": 12 },
  "yara_matches": { "total": 1, "shown": 1 }
}
```

### 11. `risk`, `risk_reasons` ve `recommendation`
Her analiz çıktısında (yerel analizde, hata durumunda ve `--ai` ile) kod tarafından deterministik olarak hesaplanır; yapay zeka veya doğrulama adımı bu alanları değiştirmez.
```json
{
  "risk": "şüpheli",
  "risk_reasons": [
    {
      "rule": "OTHER_YARA_MATCH",
      "reason": "Genel/şüpheli veya düşük güvenli YARA kuralı eşleşmesi tespit edildi.",
      "evidence_ids": ["YARA-001"]
    }
  ],
  "recommendation": "Şüpheli göstergeler tespit edildi. Dosyayı üretim ortamında çalıştırmayın; dijital imzayı doğrulayın ve gerekirse izole ortam içinde dinamik analiz yapın."
}
```
- `risk`: `"düşük"` | `"şüpheli"` | `"yüksek"` | `"belirlenemedi"`. (`capa` ve `yara` ikisi de `"ok"` değilse `"düşük"` olamaz.)

### 12. `ai_status` ve `ai_report` *(İsteğe Bağlı, `--ai` ile eklenir)*
```json
{
  "ai_status": {
    "status": "ok",
    "model": "gemini-3.5-flash-lite",
    "error": null,
    "duration_seconds": 1.842
  },
  "ai_report": {
    "summary": "Dosyanın sade Türkçe özeti.",
    "likely_purpose": "Olası amaç açıklaması.",
    "findings": [
      {
        "claim": "Kanıt kimliğine dayalı teknik bulgu.",
        "evidence_ids": ["CAPA-001", "IMP-001"],
        "confidence": "orta"
      }
    ],
    "unknowns": [
      "Varsa eksik araç veya belirsizlik notları."
    ],
    "validation": {
      "narrative_verified": true,
      "removed_findings": []
    }
  }
}
```
- `ai_status.status`: `"ok"` | `"skipped"` | `"error"` | `"timeout"`.
- `ai_report.findings[].confidence`: `"düşük"` | `"orta"` | `"yüksek"`.
- `ai_report.validation.narrative_verified`: Geçersiz kanıt nedeniyle hiçbir iddia çıkarılmadıysa `true`, en az bir iddia çıkarıldıysa `false`. İddia çıkarıldığında `summary` ve `likely_purpose` alanları `"Doğrulanamadı; bulgular listesine bakın."` ile değiştirilir.
- `ai_report.validation.removed_findings`: Geçerli kanıtı kalmadığı için çıkarılan iddialar (`{"claim": string, "invalid_evidence_ids": array<string>, "reason": string}`).

### 13. Hata Durumu Örneği (PE Olmayan / Bozuk Dosya)
```json
{
  "schema_version": "1.4.0",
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
  "capabilities": [],
  "yara_matches": [],
  "tools": {
    "capa": { "status": "skipped", "rules_version": null, "duration_seconds": 0.0 },
    "yara": { "status": "skipped", "rules_version": null, "duration_seconds": 0.0 }
  },
  "limits": {
    "max_file_size_bytes": 52428800,
    "max_string_length": 512,
    "max_capa_addresses_per_match": 20,
    "ascii_strings": { "total": 0, "shown": 0, "truncated": false },
    "utf16_strings": { "total": 0, "shown": 0, "truncated": false },
    "sections": { "total": 0, "shown": 0 },
    "imports": { "total": 0, "shown": 0 },
    "exports": { "total": 0, "shown": 0 },
    "urls": { "total": 0, "shown": 0 },
    "ips": { "total": 0, "shown": 0 },
    "registry_paths": { "total": 0, "shown": 0 },
    "file_paths": { "total": 0, "shown": 0 },
    "capabilities": { "total": 0, "shown": 0 },
    "yara_matches": { "total": 0, "shown": 0 }
  },
  "warnings": [
    "Dosya geçerli bir PE olmadığı için analiz yapılamadı."
  ],
  "risk": "belirlenemedi",
  "risk_reasons": [
    {
      "rule": "INCOMPLETE_ANALYSIS",
      "reason": "Tarama kapsamı eksik (capa=skipped, yara=skipped, scope=None).",
      "evidence_ids": []
    }
  ],
  "recommendation": "Mevcut statik bulgularla dosyanın güvenli olduğu sonucu çıkarılamaz. Eksik tarama veya tek başına niyet kanıtlamayan hassas yetenekler nedeniyle kaynağı ve imzayı doğrulayın, gerekiyorsa izole ortam içinde inceleyin."
}
```
