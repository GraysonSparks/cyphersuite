"""Application entry point: `cyphersuite` or `python -m cyphersuite`."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from .. import __version__
from .main_window import MainWindow


def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName("CypherSuite")
    app.setOrganizationName("BE4STM0DE")
    app.setApplicationVersion(__version__)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
