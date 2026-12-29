# PE Statik Analiz Aracı

Windows PE (`EXE`/`DLL`) dosyalarını **çalıştırmadan** analiz eden, savunma amaçlı statik analiz aracı.

## Kurulum (macOS)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install .
```

## Kuralları ve FLIRT İmzalarını İndirme

`rules/` klasörü `.gitignore` içinde yer alır ve depoya dahil edilmez.

### 1. `capa` Kuralları ve FLIRT İmzaları
`mandiant/capa-rules` deposunda `v10.0.0` etiketi henüz yayınlanmadığından (`git ls-remote --tags https://github.com/mandiant/capa-rules.git` çıktısındaki en güncel resmi etiket `v9.4.0`'dır), `capa-rules` için `v9.4.0` ve `mandiant/capa` (`v10.0.0`) içindeki FLIRT imzaları (`sigs/`) indirilir.  
*Uyumluluk kanıtı*: `flare-capa==10.0.0`, `capa-rules v9.4.0` kural setini hatasız yüklemekte ve `samples/putty.exe` üzerinde 69 yetenek (`85.978 sn`) tespit etmektedir.

```bash
mkdir -p rules
git clone --depth 1 --branch v9.4.0 https://github.com/mandiant/capa-rules.git rules/capa
echo "v9.4.0" > rules/capa/.rules_version

git clone --depth 1 --filter=blob:none --sparse --branch v10.0.0 https://github.com/mandiant/capa.git rules/_capa_repo
git -C rules/_capa_repo sparse-checkout set sigs
mv rules/_capa_repo/sigs rules/sigs
rm -rf rules/_capa_repo
```

### 2. YARA Kuralları (`Neo23x0/signature-base`)
Resmi kaynak: [`Neo23x0/signature-base`](https://github.com/Neo23x0/signature-base)  
Sabitlenen commit: `1e703c529e2cad86c564aed3b973f7b5ffcdcc32`  
Lisans: **Detection Rule License (DRL) 1.1** (kuralların ticari olmayan/izinli kullanım ve paylaşım koşulları için `rules/yara/LICENSE` dosyasına bakın).

```bash
git clone --filter=blob:none --sparse https://github.com/Neo23x0/signature-base.git rules/_yara_repo
git -C rules/_yara_repo checkout 1e703c529e2cad86c564aed3b973f7b5ffcdcc32
git -C rules/_yara_repo sparse-checkout set yara
mkdir -p rules/yara
cp -R rules/_yara_repo/yara/* rules/yara/
cp rules/_yara_repo/LICENSE rules/yara/LICENSE
echo "1e703c529e2cad86c564aed3b973f7b5ffcdcc32" > rules/yara/.rules_version
rm -rf rules/_yara_repo
```

## Kullanım

Komut satırından doğrudan `analyze` komutuyla veya modül olarak çalıştırabilirsiniz:

```bash
analyze path/to/file.exe
analyze path/to/file.exe -o rapor.json
```

Kural klasörleri ve zaman aşımları komut satırından veya ortam değişkenleriyle (`CAPA_RULES_DIR`, `CAPA_SIGS_DIR`, `YARA_RULES_DIR`) ayarlanabilir:

```bash
python -m core.cli analyze path/to/file.exe \
  --capa-rules rules/capa \
  --capa-sigs rules/sigs \
  --yara-rules rules/yara \
  --capa-timeout 300 \
  --yara-timeout 60
```

## Yapay Zeka Raporu (`--ai` ve `--dry-run`)

Yapay zeka yorumu yalnızca `--ai` bayrağı verildiğinde çalışır; dosya ikilisi ve dosya adı API'ye gönderilmez, yalnızca maskelenmiş ve boyut sınırına göre küçültülmüş analiz JSON'u gönderilir. API anahtarı `GEMINI_API_KEY` ortam değişkeninden veya proje kökündeki `.env` dosyasından okunur.

> **Not (İlk Taslak Risk Kuralları):** Risk seviyesi (`yüksek`, `şüpheli`, `belirlenemedi`, `düşük`) ve öneri (`recommendation`) yapay zeka tarafından değil, `core/config.py` içindeki sabit kurallarla belirlenir; yapay zeka yalnızca kanıtları açıklar. Bu YARA/capa risk eşikleri ile büyük overlay (`>= %50` ve `>= 256 KB`) ve sıkıştırılmış kaynak (`>= %50`, girdi `>= 256 KB` ve entropi `>= 7.0`) eşikleri ilk taslaktır; az sayıda temiz dosyaya göre seçilmiştir ve farklı dosyalarda aşılabilir veya yeniden ayarlama gerektirebilir.

```bash
# Gönderilecek sistem talimatını, veriyi ve küçültme özetini API çağrısı yapmadan gör:
analyze path/to/file.exe --dry-run

# Gemini ile yapılandırılmış Türkçe rapor üret (varsayılan model: gemini-3.5-flash-lite; --ai-model veya AI_MODEL ile değiştirilebilir):
analyze path/to/file.exe --ai -o rapor.json
analyze path/to/file.exe --ai --ai-model gemini-3.5-flash-lite -o rapor.json
```

## Masaüstü Arayüzü (PySide6)

Uygulamayı macOS üzerinde grafik arayüzle başlatmak için:

```bash
python -m ui.app
# veya kurulum sonrası:
pe-analyzer-ui
```

- Dosya seçebilir veya pencereye sürükleyip bırakabilirsiniz.
- Analiz arka planda çalışır; aşama göstergesi ve iptal desteği bulunur.
- Yapay zeka yorumu isteğe bağlıdır; API'ye veri gönderilmeden önce gönderilecek içerik gösterilerek onay alınır.
- **macOS `hidden` bayrağı notu:** Proje iCloud ile eşitlenen Masaüstü'nde olduğunda `.venv` ve altındaki `PySide6/Qt/plugins` dosyaları `hidden` bayrağı alabilir ve Qt eklenti yükleyicisi (`cocoa`/`offscreen`) eklentileri atlayabilir. `Could not find the Qt platform plugin "cocoa"` hatası alırsanız `.venv` için gizlilik bayrağını kaldırın: `chflags -R nohidden .venv`

## Testleri Çalıştırma

Testler çevrimdışıdır; internete ve `samples/` klasörüne bağımlı değildir:

```bash
.venv/bin/pytest -v
```

## Proje Yapısı

- `core/`: PE analiz motoru (`pe_analyzer.py`), `capa`/`YARA` çalıştırıcıları (`capa_runner.py`, `yara_runner.py`), sınır ayarları (`config.py`) ve CLI (`cli.py`)
- `ui/`: İlerideki PySide6 masaüstü arayüzü için ayrılmış paket
- `docs/schema.md`: Üretilen JSON çıktısının resmi şeması
- `tests/`: Otomatik birim, CLI ve izolasyon testleri
