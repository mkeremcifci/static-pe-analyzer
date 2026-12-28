"""Alt süreçte zaman aşımlı görev çalıştırma yardımcıları (macOS spawn uyumlu)."""

from __future__ import annotations

import multiprocessing
import queue
from typing import Any, Callable


def _worker_wrapper(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    out_queue: Any,
) -> None:
    """Alt süreçte hedef fonksiyonu çalıştırır ve sonucu kuyruğa yazar."""
    try:
        result = fn(*args)
        out_queue.put({"ok": True, "result": result})
    except Exception as exc:  # pragma: no cover - alt süreç hata yakalama
        out_queue.put({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def run_with_timeout(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    timeout_seconds: float,
) -> tuple[str, Any]:
    """
    Verilen modül-üstü fonksiyonu izole bir alt süreçte zaman aşımıyla çalıştırır.

    Dönüş: (durum, veri) -> durum 'ok' | 'error' | 'timeout' olabilir.
    """
    ctx = multiprocessing.get_context("spawn")
    out_queue: Any = ctx.Queue()
    proc = ctx.Process(target=_worker_wrapper, args=(fn, args, out_queue))
    proc.start()
    proc.join(timeout=max(0.01, float(timeout_seconds)))

    if proc.is_alive():
        proc.terminate()
        proc.join(timeout=2.0)
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=2.0)
        out_queue.close()
        out_queue.join_thread()
        return "timeout", None

    try:
        payload = out_queue.get_nowait()
    except queue.Empty:
        payload = None
    finally:
        out_queue.close()
        out_queue.join_thread()

    if not isinstance(payload, dict):
        return "error", f"Alt süreç beklenmeyen şekilde sonlandı (çıkış kodu: {proc.exitcode})."
    if not payload.get("ok"):
        return "error", payload.get("error", "Bilinmeyen alt süreç hatası.")
    return "ok", payload.get("result")
