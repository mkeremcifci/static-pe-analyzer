"""Komut satırı arayüzü: `analyze <dosya>` ve `python -m core.cli analyze <dosya>`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from core.pe_analyzer import analyze_pe_file


def _run_analyze(file_path: str, output_path: str | None = None) -> int:
    """Analizi çalıştırır ve JSON çıktısını stdout'a veya dosyaya yazar."""
    result = analyze_pe_file(file_path)
    rendered = json.dumps(result, ensure_ascii=False, indent=2)

    if output_path:
        Path(output_path).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0 if result["status"] in ("ok", "partial") else 1


def analyze_entrypoint(argv: Sequence[str] | None = None) -> int:
    """`analyze <dosya>` komutu için doğrudan giriş noktası."""
    parser = argparse.ArgumentParser(
        prog="analyze",
        description="Windows PE (EXE/DLL) dosyasını çalıştırmadan analiz eder ve JSON üretir.",
    )
    parser.add_argument("dosya", help="Analiz edilecek PE dosyasının yolu")
    parser.add_argument(
        "-o",
        "--output",
        help="JSON çıktısını belirtilen dosyaya yazar",
        default=None,
    )
    args = parser.parse_args(argv)
    return _run_analyze(args.dosya, args.output)


def main(argv: Sequence[str] | None = None) -> int:
    """`python -m core.cli analyze <dosya>` komutu için giriş noktası."""
    parser = argparse.ArgumentParser(
        prog="python -m core.cli",
        description="PE statik analiz komut satırı aracı",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Verilen PE dosyasını analiz eder ve JSON üretir",
    )
    analyze_parser.add_argument("dosya", help="Analiz edilecek PE dosyasının yolu")
    analyze_parser.add_argument(
        "-o",
        "--output",
        help="JSON çıktısını belirtilen dosyaya yazar",
        default=None,
    )

    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _run_analyze(args.dosya, args.output)
    return 1


if __name__ == "__main__":
    sys.exit(main())
