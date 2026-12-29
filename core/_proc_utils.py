"""Alt süreçte zaman aşımlı görev çalıştırma yardımcıları (macOS spawn uyumlu)."""

from __future__ import annotations

import multiprocessing
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Callable

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)


class AnalysisCancelledError(Exception):
    """Analiz kullanıcı tarafından iptal edildiğinde fırlatılır."""


def _terminate_process(proc: multiprocessing.Process) -> None:
    """Alt süreci sonlandırır; yanıt vermezse zorla öldürür."""
    if not proc.is_alive():
        return
    proc.terminate()
    proc.join(timeout=2.0)
    if proc.is_alive():
        proc.kill()
        proc.join(timeout=2.0)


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
    cancel_event: threading.Event | None = None,
) -> tuple[str, Any]:
    """
    Verilen modül-üstü fonksiyonu izole bir alt süreçte zaman aşımıyla çalıştırır.

    Dönüş: (durum, veri) -> durum 'ok' | 'error' | 'timeout' | 'cancelled' olabilir.
    """
    if cancel_event is not None and cancel_event.is_set():
        return "cancelled", None

    # pe-analyzer-ui / editable kurulumlarda spawn alt sürecinin core/ui paketlerini
    # bulabilmesi için proje kökünü PYTHONPATH'e ekle.
    current_pp = os.environ.get("PYTHONPATH", "")
    pp_parts = [p for p in current_pp.split(os.pathsep) if p]
    if _PROJECT_ROOT not in pp_parts:
        os.environ["PYTHONPATH"] = os.pathsep.join([_PROJECT_ROOT, *pp_parts])

    ctx = multiprocessing.get_context("spawn")
    out_queue: Any = ctx.Queue()
    proc = ctx.Process(target=_worker_wrapper, args=(fn, args, out_queue))
    proc.start()

    timeout_val = max(0.01, float(timeout_seconds))
    if cancel_event is None:
        proc.join(timeout=timeout_val)
    else:
        deadline = time.monotonic() + timeout_val
        while proc.is_alive():
            if cancel_event.is_set():
                _terminate_process(proc)
                out_queue.close()
                out_queue.join_thread()
                return "cancelled", None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            proc.join(timeout=min(0.1, remaining))

    if proc.is_alive():
        _terminate_process(proc)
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
