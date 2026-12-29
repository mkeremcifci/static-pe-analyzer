"""Alt süreçte zaman aşımlı görev çalıştırma yardımcıları (macOS spawn uyumlu)."""

from __future__ import annotations

import multiprocessing
from multiprocessing.connection import Connection
import os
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
    send_conn: Connection,
) -> None:
    """Alt süreçte hedef fonksiyonu çalıştırır ve sonucu boruya yazar."""
    try:
        try:
            result = fn(*args)
            send_conn.send({"ok": True, "result": result})
        except Exception as exc:  # pragma: no cover - alt süreç hata yakalama
            try:
                send_conn.send({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
            except OSError:
                pass
    finally:
        send_conn.close()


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
    recv_conn, send_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_worker_wrapper, args=(fn, args, send_conn))
    try:
        try:
            proc.start()
        finally:
            send_conn.close()

        timeout_val = max(0.01, float(timeout_seconds))
        deadline = time.monotonic() + timeout_val
        payload: Any = None
        got_payload = False
        recv_failed = False

        while True:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_process(proc)
                return "cancelled", None

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            if recv_conn.poll(min(0.05, remaining)):
                try:
                    payload = recv_conn.recv()
                    got_payload = True
                except (EOFError, OSError):
                    payload = None
                    recv_failed = True
                break

            if not proc.is_alive():
                break

        if got_payload or recv_failed:
            proc.join(timeout=2.0)
            if proc.is_alive():
                _terminate_process(proc)
        else:
            if proc.is_alive():
                _terminate_process(proc)
                return "timeout", None
            proc.join(timeout=2.0)
            if recv_conn.poll(0):
                try:
                    payload = recv_conn.recv()
                    got_payload = True
                except (EOFError, OSError):
                    payload = None
                    recv_failed = True
    finally:
        recv_conn.close()

    if recv_failed or not got_payload or not isinstance(payload, dict):
        return "error", f"Alt süreç beklenmeyen şekilde sonlandı (çıkış kodu: {proc.exitcode})."
    if not payload.get("ok"):
        return "error", payload.get("error", "Bilinmeyen alt süreç hatası.")
    return "ok", payload.get("result")
