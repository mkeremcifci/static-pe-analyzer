# PE Statik Analiz Aracı

Windows PE (`EXE`/`DLL`) dosyalarını **çalıştırmadan** analiz eden, savunma amaçlı statik analiz aracı.

## Kurulum (macOS)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install .
```

## Kullanım

Komut satırından doğrudan `analyze` komutuyla veya modül olarak çalıştırabilirsiniz:

```bash
analyze path/to/file.exe
```

veya:

```bash
python -m core.cli analyze path/to/file.exe
```

Çıktıyı bir dosyaya kaydetmek için `-o` / `--output` parametresi kullanılabilir:

```bash
analyze path/to/file.exe -o rapor.json
```

## Testleri Çalıştırma

```bash
.venv/bin/pytest -v
```

## Proje Yapısı

- `core/`: PE analiz motoru, sınır ayarları (`config.py`) ve CLI (`cli.py`)
- `ui/`: İlerideki PySide6 masaüstü arayüzü için ayrılmış paket
- `docs/schema.md`: Üretilen JSON çıktısının resmi şeması
- `tests/`: Otomatik birim ve CLI testleri
