"""The main window: header with the Simple/Advanced switch, tabs, and the settings panel."""

from __future__ import annotations

from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QScrollArea,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ..core import RECOMMENDED, Encoding, Settings
from .file_tab import FileTab
from .jobs import JobRunner
from .keys_tab import KeysTab
from .learn_tab import LearnTab
from .settings_panel import SettingsPanel
from .sign_tab import SignTab
from .text_tab import TextTab

SIMPLE_NOTE = (
    "Simple mode uses the recommended settings: <b>AES-256-GCM</b> with a key derived by "
    '<b>Argon2id</b>. Use "Lock with" to encrypt to someone\'s public key or a raw key instead. '
    "Turn on Advanced mode to choose the algorithm, mode, key size and costs."
)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("CypherSuite")
        self.resize(1100, 760)
        self.jobs = JobRunner(self)
        self._prefs = QSettings()

        title = QLabel(
            "<span style='font-size:20pt; font-weight:700'>CypherSuite</span>"
            "<br>Password and public-key encryption, explained."
        )
        self.advanced = QCheckBox("Advanced mode")
        self.advanced.setToolTip("Show the settings for algorithm, mode, key size and KDF.")
        header = QHBoxLayout()
        header.addWidget(title)
        header.addStretch()
        header.addWidget(self.advanced, alignment=Qt.AlignmentFlag.AlignTop)

        self.simple_note = QLabel(SIMPLE_NOTE, wordWrap=True)

        self.text_tab = TextTab(self)
        self.file_tab = FileTab(self)
        self.tabs = QTabWidget()
        self.tabs.addTab(self.text_tab, "Text")
        self.tabs.addTab(self.file_tab, "Files")
        self.keys_tab = KeysTab(self)
        self.sign_tab = SignTab(self)
        self.tabs.addTab(self.keys_tab, "Keys")
        self.tabs.addTab(self.sign_tab, "Sign")
        self.tabs.addTab(LearnTab(), "Learn")

        self.settings_panel = SettingsPanel(self.jobs)
        self.side = QScrollArea(widgetResizable=True)
        self.side.setWidget(self.settings_panel)
        self.side.setMinimumWidth(380)
        self.side.setFrameShape(QScrollArea.Shape.NoFrame)

        body = QHBoxLayout()
        body.addWidget(self.tabs, 3)
        body.addWidget(self.side, 2)

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.addLayout(header)
        layout.addWidget(self.simple_note)
        layout.addLayout(body, 1)
        self.setCentralWidget(central)

        self.advanced.toggled.connect(self._set_advanced)
        self.jobs.busy_changed.connect(self._set_busy)
        self.advanced.setChecked(self._prefs.value("advanced", False, type=bool))
        self._set_advanced(self.advanced.isChecked())

    # ---- what the tabs ask for -------------------------------------------------

    def current_settings(self) -> Settings:
        return self.settings_panel.settings() if self.advanced.isChecked() else RECOMMENDED

    def text_encoding(self) -> Encoding:
        if self.advanced.isChecked():
            return self.settings_panel.chosen_text_encoding()
        return Encoding.BASE64

    def file_encoding(self) -> Encoding:
        if self.advanced.isChecked():
            return self.settings_panel.chosen_file_encoding()
        return Encoding.RAW

    # ---- state ------------------------------------------------------------------

    def _set_advanced(self, on: bool) -> None:
        self.side.setVisible(on)
        self.simple_note.setVisible(not on)
        self._prefs.setValue("advanced", on)

    def _set_busy(self, busy: bool, status: str) -> None:
        self.text_tab.set_busy(busy)
        self.file_tab.set_busy(busy)
        self.keys_tab.set_busy(busy)
        self.sign_tab.set_busy(busy)
        if busy:
            QApplication.setOverrideCursor(Qt.CursorShape.BusyCursor)
            self.statusBar().showMessage(status)
        else:
            QApplication.restoreOverrideCursor()
            self.statusBar().clearMessage()
