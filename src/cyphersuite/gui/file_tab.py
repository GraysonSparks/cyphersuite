"""Encrypt and decrypt whole files."""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..core import Decrypted, SettingsError, decrypt, encrypt, wrap
from .widgets import MessageLine, PasswordBox

if TYPE_CHECKING:
    from .main_window import MainWindow

ENCRYPTED_SUFFIX = ".cys"
LARGE_FILE = 1 << 30  # files are processed in memory; warn above 1 GiB


class FileTab(QWidget):
    def __init__(self, window: MainWindow) -> None:
        super().__init__()
        self._window = window
        self.setAcceptDrops(True)

        self.path = QLineEdit(readOnly=True)
        self.path.setPlaceholderText("Drop a file anywhere on this tab, or click Browse…")
        browse = QPushButton("Browse…")
        self.password = PasswordBox()
        self.encrypt_button = QPushButton("Encrypt file…")
        self.decrypt_button = QPushButton("Decrypt file…")
        self.message = MessageLine()

        picker = QHBoxLayout()
        picker.addWidget(self.path, 1)
        picker.addWidget(browse)

        actions = QHBoxLayout()
        actions.addWidget(self.encrypt_button)
        actions.addWidget(self.decrypt_button)
        actions.addStretch()

        hint = QLabel(
            "Encrypting saves a new file (the original is left untouched). The settings are "
            "stored inside the encrypted file, so decrypting only needs the password."
        )
        hint.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<b>File</b>"))
        layout.addLayout(picker)
        layout.addWidget(hint)
        layout.addSpacing(8)
        layout.addWidget(self.password)
        layout.addLayout(actions)
        layout.addWidget(self.message)
        layout.addStretch()

        browse.clicked.connect(self._browse)
        self.encrypt_button.clicked.connect(self._encrypt)
        self.decrypt_button.clicked.connect(self._decrypt)

    def set_busy(self, busy: bool) -> None:
        for button in (self.encrypt_button, self.decrypt_button):
            button.setEnabled(not busy)

    # ---- choosing the file ------------------------------------------------------

    def dragEnterEvent(self, event) -> None:  # noqa: N802 - Qt override
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt override
        urls = [u for u in event.mimeData().urls() if u.isLocalFile()]
        if urls:
            self.set_path(urls[0].toLocalFile())
            event.acceptProposedAction()

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a file")
        if path:
            self.set_path(path)

    def set_path(self, path: str) -> None:
        self.path.setText(path)
        self.message.info("")

    # ---- actions ----------------------------------------------------------------

    def _encrypt(self) -> None:
        source = self._source(self.password.encrypt_problem())
        if source is None:
            return
        try:
            settings = self._window.current_settings()
        except SettingsError as exc:
            self.message.error(str(exc))
            return
        encoding = self._window.file_encoding()
        target = self._ask_target("Save encrypted file as", source.name + ENCRYPTED_SUFFIX, source)
        if target is None:
            return
        password = self.password.text()

        def work() -> int:
            blob = wrap(encrypt(source.read_bytes(), password, settings), encoding)
            _write_atomically(target, blob)
            return len(blob)

        def done(size: int) -> None:
            self.message.info(
                f"Saved <b>{target.name}</b> ({size:,} bytes, {encoding.label}) using "
                f"{settings.cipher.label}, key from {settings.kdf.label}."
            )

        self._window.jobs.run(work, done, self.message.error, f"Encrypting {source.name}…")

    def _decrypt(self) -> None:
        source = self._source(self.password.decrypt_problem())
        if source is None:
            return
        name = source.name
        suggested = name[: -len(ENCRYPTED_SUFFIX)] if name.endswith(ENCRYPTED_SUFFIX) else name
        if suggested == name:
            suggested = f"{name}.decrypted"
        target = self._ask_target("Save decrypted file as", suggested, source)
        if target is None:
            return
        password = self.password.text()

        def work() -> Decrypted:
            result = decrypt(source.read_bytes(), password)
            _write_atomically(target, result.plaintext)
            return result

        def done(result: Decrypted) -> None:
            self.message.info(
                f"Saved <b>{target.name}</b> ({len(result.plaintext):,} bytes). It had been "
                f"encrypted with {result.header.cipher.label}, key from {result.header.kdf.label}."
            )

        self._window.jobs.run(work, done, self.message.error, f"Decrypting {source.name}…")

    def _source(self, password_problem: str | None) -> Path | None:
        if not self.path.text():
            self.message.error("Choose a file first.")
            return None
        source = Path(self.path.text())
        if not source.is_file():
            self.message.error("That file no longer exists.")
            return None
        if password_problem:
            self.message.error(password_problem)
            return None
        if source.stat().st_size > LARGE_FILE:
            answer = QMessageBox.question(
                self,
                "Large file",
                "This file is over 1 GiB. CypherSuite processes files in memory, so this may "
                "use a lot of RAM. Continue?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return None
        return source

    def _ask_target(self, title: str, suggested: str, source: Path) -> Path | None:
        path, _ = QFileDialog.getSaveFileName(self, title, str(source.with_name(suggested)))
        if not path:
            return None
        target = Path(path)
        if target.resolve() == source.resolve():
            self.message.error("Choose a different file name; the original would be overwritten.")
            return None
        return target


def _write_atomically(target: Path, data: bytes) -> None:
    """Write to a temp file then rename, so a crash never leaves a half-written file."""
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
