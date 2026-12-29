"""PySide6 masaüstü uygulaması giriş noktası (`python -m ui.app` ve `pe-analyzer-ui`)."""

from __future__ import annotations

import sys
from typing import Sequence

from PySide6.QtWidgets import QApplication

from ui.main_window import MainWindow


def main(argv: Sequence[str] | None = None) -> int:
    """Masaüstü uygulamasını başlatır."""
    qt_args = list(argv) if argv is not None else sys.argv
    app = QApplication(qt_args)
    app.setApplicationName("PE Statik Analiz Aracı")
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
