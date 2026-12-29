"""Komut satırı arayüzü: `analyze <dosya>` ve `python -m core.cli analyze <dosya>`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from core.ai_reporter import build_dry_run_output, generate_ai_report
from core.config import MAX_AI_PAYLOAD_BYTES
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
    parser.add_argument(
        "--ai",
        action="store_true",
        help="Gemini API ile yapılandırılmış Türkçe yapay zeka raporu üretir",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="API'ye istek atmadan gönderilecek sistem talimatı, veri ve küçültme özetini gösterir",
    )
    parser.add_argument(
        "--ai-model",
        help="Kullanılacak Gemini model adı (varsayılan: gemini-3.5-flash-lite)",
        default=None,
    )
    parser.add_argument(
        "--ai-timeout",
        type=float,
        help="Gemini API isteği için zaman aşımı (saniye)",
        default=None,
    )
    parser.add_argument(
        "--ai-max-bytes",
        type=int,
        help="Yapay zekaya gönderilecek JSON veri boyutu sınırı (bayt)",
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

    max_bytes = (
        args.ai_max_bytes if args.ai_max_bytes is not None else MAX_AI_PAYLOAD_BYTES
    )

    if args.dry_run:
        output_obj = build_dry_run_output(
            result,
            model=args.ai_model,
            max_payload_bytes=max_bytes,
        )
    else:
        if args.ai:
            ai_status, ai_report, ai_warnings = generate_ai_report(
                result,
                model=args.ai_model,
                timeout_seconds=args.ai_timeout,
                max_payload_bytes=max_bytes,
            )
            result["ai_status"] = ai_status
            result["ai_report"] = ai_report
            result["warnings"].extend(ai_warnings)
        output_obj = result

    rendered = json.dumps(output_obj, ensure_ascii=False, indent=2)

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
