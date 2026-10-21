"""Encrypt and decrypt text that the user types or pastes."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

from ..core import Decrypted, SettingsError, decrypt, encrypt, wrap
from ..core.catalog import Level, rate
from .widgets import MessageLine, PasswordBox, level_chip

if TYPE_CHECKING:
    from .main_window import MainWindow


class TextTab(QWidget):
    def __init__(self, window: MainWindow) -> None:
        super().__init__()
        self._window = window
        mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)

        self.input = QPlainTextEdit()
        self.input.setPlaceholderText(
            "Type or paste a message to encrypt, or paste CypherSuite output to decrypt it."
        )
        self.password = PasswordBox()
        self.encrypt_button = QPushButton("Encrypt")
        self.encrypt_button.setDefault(True)
        self.decrypt_button = QPushButton("Decrypt")
        self.output = QPlainTextEdit(readOnly=True)
        self.output.setFont(mono)
        self.output.setPlaceholderText("The result appears here.")
        self.message = MessageLine()
        self.copy_button = QPushButton("Copy")
        self.reuse_button = QPushButton("Move to input ↑")
        self.reuse_button.setToolTip("Put the result in the input box, e.g. to decrypt it again.")

        actions = QHBoxLayout()
        actions.addWidget(self.encrypt_button)
        actions.addWidget(self.decrypt_button)
        actions.addStretch()

        result_actions = QHBoxLayout()
        result_actions.addWidget(self.message, 1)
        result_actions.addWidget(self.reuse_button)
        result_actions.addWidget(self.copy_button)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<b>Input</b>"))
        layout.addWidget(self.input, 1)
        layout.addWidget(self.password)
        layout.addLayout(actions)
        layout.addWidget(QLabel("<b>Output</b>"))
        layout.addWidget(self.output, 1)
        layout.addLayout(result_actions)

        self.encrypt_button.clicked.connect(self._encrypt)
        self.decrypt_button.clicked.connect(self._decrypt)
        self.copy_button.clicked.connect(self._copy)
        self.reuse_button.clicked.connect(self._reuse)

    def set_busy(self, busy: bool) -> None:
        for button in (self.encrypt_button, self.decrypt_button):
            button.setEnabled(not busy)

    def _encrypt(self) -> None:
        text = self.input.toPlainText()
        problem = self.password.encrypt_problem()
        if not text:
            problem = "Type or paste something to encrypt first."
        if problem:
            self.message.error(problem)
            return
        try:
            settings = self._window.current_settings()
        except SettingsError as exc:
            self.message.error(str(exc))
            return
        encoding = self._window.text_encoding()
        password = self.password.text()

        def work() -> str:
            return wrap(encrypt(text.encode("utf-8"), password, settings), encoding).decode("ascii")

        def done(output: str) -> None:
            self.output.setPlainText(output)
            rating = rate(settings)
            warning = ""
            if rating.level < Level.STRONG:
                warning = f" Rating: {level_chip(rating.level)}."
            self.message.info(
                f"Encrypted with <b>{settings.cipher.label}</b>, key from {settings.kdf.label}. "
                f"To decrypt, paste all of it back in with the same password.{warning}"
            )

        self._window.jobs.run(work, done, self.message.error, "Deriving key and encrypting…")

    def _decrypt(self) -> None:
        data = self.input.toPlainText()
        problem = self.password.decrypt_problem()
        if not data.strip():
            problem = "Paste the encrypted text into the input box first."
        if problem:
            self.message.error(problem)
            return
        password = self.password.text()

        def done(result: Decrypted) -> None:
            header = result.header
            try:
                self.output.setPlainText(result.plaintext.decode("utf-8"))
            except UnicodeDecodeError:
                self.output.clear()
                self.message.error(
                    f"That decrypted to {len(result.plaintext):,} bytes of binary data, not "
                    "text. Use the Files tab to decrypt it to a file."
                )
                return
            self.message.info(
                f"Decrypted. It had been encrypted with <b>{header.cipher.label}</b>, "
                f"key from {header.kdf.label}."
            )

        self._window.jobs.run(
            lambda: decrypt(data.encode("utf-8"), password),
            done,
            self.message.error,
            "Deriving key and decrypting…",
        )

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText(self.output.toPlainText())
        self._window.statusBar().showMessage("Copied to clipboard.", 3000)

    def _reuse(self) -> None:
        self.input.setPlainText(self.output.toPlainText())
        self.output.clear()
