"""Komut satırı arayüzü: `analyze <dosya>` ve `python -m core.cli analyze <dosya>`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from core.pe_analyzer import analyze_pe_file


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    """Ortak analiz CLI parametrelerini ekler."""
    parser.add_argument("dosya", help="Analiz edilecek PE dosyasının yolu")
    parser.add_argument(
        "-o",
        "--output",
        help="JSON çıktısını belirtilen dosyaya yazar",
        default=None,
    )
    parser.add_argument(
        "--capa-rules",
        help="capa kural klasörü yolu (varsayılan: rules/capa)",
        default=None,
    )
    parser.add_argument(
        "--capa-sigs",
        help="capa FLIRT imza klasörü yolu (varsayılan: rules/sigs)",
        default=None,
    )
    parser.add_argument(
        "--yara-rules",
        help="YARA kural klasörü yolu (varsayılan: rules/yara)",
        default=None,
    )
    parser.add_argument(
        "--capa-timeout",
        type=float,
        help="capa analizi için zaman aşımı (saniye)",
        default=None,
    )
    parser.add_argument(
        "--yara-timeout",
        type=float,
        help="YARA taraması için zaman aşımı (saniye)",
        default=None,
    )


def _run_analyze(args: argparse.Namespace) -> int:
    """Analizi çalıştırır ve JSON çıktısını stdout'a veya dosyaya yazar."""
    result = analyze_pe_file(
        args.dosya,
        capa_rules_dir=args.capa_rules,
        capa_sigs_dir=args.capa_sigs,
        yara_rules_dir=args.yara_rules,
        capa_timeout=args.capa_timeout,
        yara_timeout=args.yara_timeout,
    )
    rendered = json.dumps(result, ensure_ascii=False, indent=2)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0 if result["status"] in ("ok", "partial") else 1


def analyze_entrypoint(argv: Sequence[str] | None = None) -> int:
    """`analyze <dosya>` komutu için doğrudan giriş noktası."""
    parser = argparse.ArgumentParser(
        prog="analyze",
        description="Windows PE (EXE/DLL) dosyasını çalıştırmadan analiz eder ve JSON üretir.",
    )
    _add_common_options(parser)
    args = parser.parse_args(argv)
    return _run_analyze(args)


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
    _add_common_options(analyze_parser)

    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _run_analyze(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
