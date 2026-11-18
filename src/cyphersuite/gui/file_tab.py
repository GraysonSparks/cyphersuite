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

from ..core import (
    CipherSpec,
    CypherSuiteError,
    Decrypted,
    Encoding,
    decrypt,
    encrypt,
    stream,
    wrap,
)
from .lock import SOURCE_TO_MODE, LockBox, LockMode
from .widgets import MessageLine

if TYPE_CHECKING:
    from .main_window import MainWindow

ENCRYPTED_SUFFIX = ".cys"
LARGE_FILE = 1 << 30  # format v1 files are processed in memory; warn above 1 GiB


class FileTab(QWidget):
    def __init__(self, window: MainWindow) -> None:
        super().__init__()
        self._window = window
        self.setAcceptDrops(True)

        self.path = QLineEdit(readOnly=True)
        self.path.setPlaceholderText("Drop a file anywhere on this tab, or click Browse…")
        browse = QPushButton("Browse…")
        self.lock = LockBox()
        self.password = self.lock.password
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
            "stored inside the encrypted file, so decrypting only needs the password or key. "
            "Files are encrypted in 64 KiB chunks, so they never have to fit in memory."
        )
        hint.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("<b>File</b>"))
        layout.addLayout(picker)
        layout.addWidget(hint)
        layout.addSpacing(8)
        layout.addWidget(self.lock)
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
        source = self._source(self.lock.encrypt_problem())
        if source is None:
            return
        mode = self.lock.mode()
        try:
            recipient = self.lock.recipient()
            settings = self._window.current_settings() if mode == LockMode.PASSWORD else None
        except (CypherSuiteError, ValueError) as exc:
            self.message.error(str(exc))
            return
        encoding = self._window.file_encoding()
        # Format v2 streams AES-256-GCM to raw output. Other Advanced choices use format v1.
        use_v1 = settings is not None and (
            settings.cipher != CipherSpec.aes() or encoding != Encoding.RAW
        )
        if use_v1 and not self._confirm_large(source):
            return
        target = self._ask_target("Save encrypted file as", source.name + ENCRYPTED_SUFFIX, source)
        if target is None:
            return

        if use_v1:

            def work() -> int:
                blob = wrap(encrypt(source.read_bytes(), recipient, settings), encoding)
                _write_atomically(target, blob)
                return len(blob)

            how = f"{settings.cipher.label}, key from {settings.kdf.label} (format v1)"
        else:
            kdf = settings.kdf if settings is not None else stream.DEFAULT_KDF

            def work() -> int:
                stream.encrypt_file(source, target, recipient, kdf=kdf)
                return target.stat().st_size

            how = f"AES-256-GCM in 64 KiB chunks, locked with a {mode.value.lower()} (format v2)"

        def done(size: int) -> None:
            self.message.info(f"Saved <b>{target.name}</b> ({size:,} bytes) using {how}.")

        self._window.jobs.run(work, done, self.message.error, f"Encrypting {source.name}…")

    def _decrypt(self) -> None:
        source = self._source(None)
        if source is None:
            return
        try:
            with open(source, "rb") as fh:
                is_v2 = stream.is_v2(fh.read(5))
                if is_v2:
                    fh.seek(0)
                    needed = SOURCE_TO_MODE[stream.read_header(fh)[0].source]
                else:
                    needed = LockMode.PASSWORD
        except (OSError, CypherSuiteError) as exc:
            self.message.error(str(exc))
            return
        if needed != self.lock.mode():
            self.lock.set_mode(needed)
            self.message.error(
                f"This file was locked with a <b>{needed.value.lower()}</b>. Fill in the box "
                "above, then click Decrypt again."
            )
            return
        problem = self.lock.decrypt_problem()
        if problem:
            self.message.error(problem)
            return
        if not is_v2 and not self._confirm_large(source):
            return
        try:
            load_secret = self.lock.secret_loader()
        except (CypherSuiteError, ValueError) as exc:
            self.message.error(str(exc))
            return
        name = source.name
        suggested = name[: -len(ENCRYPTED_SUFFIX)] if name.endswith(ENCRYPTED_SUFFIX) else name
        if suggested == name:
            suggested = f"{name}.decrypted"
        target = self._ask_target("Save decrypted file as", suggested, source)
        if target is None:
            return

        if is_v2:

            def work() -> str:
                stream.decrypt_file(source, target, load_secret())
                return f"It was locked with a {needed.value.lower()} (format v2)."

        else:

            def work() -> str:
                result: Decrypted = decrypt(source.read_bytes(), load_secret())
                _write_atomically(target, result.plaintext)
                h = result.header
                return f"It had been encrypted with {h.cipher.label}, key from {h.kdf.label}."

        def done(how: str) -> None:
            size = target.stat().st_size
            self.message.info(f"Saved <b>{target.name}</b> ({size:,} bytes). {how}")

        self._window.jobs.run(work, done, self.message.error, f"Decrypting {source.name}…")

    def _source(self, problem: str | None) -> Path | None:
        if not self.path.text():
            self.message.error("Choose a file first.")
            return None
        source = Path(self.path.text())
        if not source.is_file():
            self.message.error("That file no longer exists.")
            return None
        if problem:
            self.message.error(problem)
            return None
        return source

    def _confirm_large(self, source: Path) -> bool:
        if source.stat().st_size <= LARGE_FILE:
            return True
        answer = QMessageBox.question(
            self,
            "Large file",
            "This file is over 1 GiB. Format v1 processes files in memory, so this may use a "
            "lot of RAM. Continue?",
        )
        return answer == QMessageBox.StandardButton.Yes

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
