"""Make and inspect keys: X25519 and Ed25519 key pairs, and raw 256-bit keys."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..core import CypherSuiteError, keys
from ..core.keys import KeyType, RawKey
from .lock import KEY_FILE_FILTER, PUBLIC_FILE_FILTER, load_public_key_file
from .widgets import MessageLine, PasswordBox

if TYPE_CHECKING:
    from .main_window import MainWindow

KEY_SUFFIX = ".cyskey"
PUBLIC_SUFFIX = ".pub"


class KeysTab(QWidget):
    def __init__(self, window: MainWindow) -> None:
        super().__init__()
        self._window = window
        mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)

        # ---- make a key pair
        self.key_type = QComboBox()
        self.key_type.addItem("Encryption key (X25519)", KeyType.X25519)
        self.key_type.addItem("Signing key (Ed25519)", KeyType.ED25519)
        self.password = PasswordBox()
        self.generate_button = QPushButton("Generate key pair…")
        self.message = MessageLine()

        make_box = QGroupBox("Make a key pair")
        make = QVBoxLayout(make_box)
        type_row = QFormLayout()
        type_row.setContentsMargins(0, 0, 0, 0)
        type_row.addRow("Type:", self.key_type)
        make.addLayout(type_row)
        make.addWidget(
            QLabel(
                "The private key is saved to a file, encrypted with this password "
                "(Argon2id + AES-256-GCM). Keep the file; share only the public key.",
                wordWrap=True,
            )
        )
        make.addWidget(self.password)
        make.addWidget(self.generate_button)

        # ---- show a public key
        self.public = QLineEdit(readOnly=True)
        self.public.setFont(mono)
        self.public.setPlaceholderText("Generate a key pair, or open a key file")
        self.fingerprint = QLabel()
        self.fingerprint.setTextInteractionFlags(
            self.fingerprint.textInteractionFlags().TextSelectableByMouse
        )
        self.copy_button = QPushButton("Copy")
        self.save_public_button = QPushButton("Save public key…")
        open_button = QPushButton("Open key file…")

        pub_row = QHBoxLayout()
        pub_row.addWidget(self.public, 1)
        pub_row.addWidget(self.copy_button)
        buttons = QHBoxLayout()
        buttons.addWidget(open_button)
        buttons.addWidget(self.save_public_button)
        buttons.addStretch()

        show_box = QGroupBox("Public key")
        show = QVBoxLayout(show_box)
        show.addLayout(pub_row)
        show.addWidget(self.fingerprint)
        show.addLayout(buttons)
        show.addWidget(
            QLabel(
                "Before you trust someone's public key, compare its fingerprint with them in "
                "person or by phone. CypherSuite cannot tell a real key from a fake one.",
                wordWrap=True,
            )
        )

        # ---- raw key
        self.raw = QLineEdit(readOnly=True)
        self.raw.setFont(mono)
        raw_generate = QPushButton("Generate raw key")
        raw_copy = QPushButton("Copy")
        raw_row = QHBoxLayout()
        raw_row.addWidget(self.raw, 1)
        raw_row.addWidget(raw_generate)
        raw_row.addWidget(raw_copy)
        raw_box = QGroupBox("Raw 256-bit key")
        raw = QVBoxLayout(raw_box)
        raw.addLayout(raw_row)
        raw.addWidget(
            QLabel(
                "Use a raw key in place of a password when a program or a password manager "
                "stores the key. It is secret: anyone who has it can decrypt.",
                wordWrap=True,
            )
        )

        layout = QVBoxLayout(self)
        layout.addWidget(make_box)
        layout.addWidget(self.message)
        layout.addWidget(show_box)
        layout.addWidget(raw_box)
        layout.addStretch()

        self.generate_button.clicked.connect(self._generate)
        self.copy_button.clicked.connect(self._copy_public)
        self.save_public_button.clicked.connect(self._save_public)
        open_button.clicked.connect(self._open)
        raw_generate.clicked.connect(lambda: self.raw.setText(RawKey.generate().to_text()))
        raw_copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.raw.text()))
        self._show(None)

    def set_busy(self, busy: bool) -> None:
        self.generate_button.setEnabled(not busy)

    def _show(self, key: keys.PublicKey | None) -> None:
        self._key = key
        has = key is not None
        self.copy_button.setEnabled(has)
        self.save_public_button.setEnabled(has)
        if not has:
            self.public.clear()
            self.fingerprint.setText("")
            return
        self.public.setText(keys.public_key_to_text(key))
        kind = keys.key_type_of(key).label
        self.fingerprint.setText(f"{kind} · fingerprint <code>{keys.fingerprint(key)}</code>")

    def _generate(self) -> None:
        problem = self.password.encrypt_problem()
        if problem:
            self.message.error(problem)
            return
        key_type: KeyType = self.key_type.currentData()
        default = "encryption" if key_type == KeyType.X25519 else "signing"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save private key as", f"my-{default}-key{KEY_SUFFIX}", KEY_FILE_FILTER
        )
        if not path:
            return
        target = Path(path)
        password = self.password.text()

        def work():
            key = keys.generate(key_type)
            target.write_bytes(keys.save_private_key(key, password))
            return key.public_key()

        def done(public) -> None:
            self._show(public)
            self.message.info(
                f"Saved the private key to <b>{target.name}</b>. Share the public key below."
            )

        self._window.jobs.run(work, done, self.message.error, "Making key pair…")

    def _open(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open a key", "", PUBLIC_FILE_FILTER)
        if not path:
            return
        try:
            key = load_public_key_file(Path(path))
        except (OSError, CypherSuiteError, ValueError) as exc:
            self.message.error(str(exc))
            return
        self._show(key)
        self.message.info(f"Opened <b>{Path(path).name}</b>.")

    def _copy_public(self) -> None:
        QGuiApplication.clipboard().setText(self.public.text())
        self._window.statusBar().showMessage("Public key copied.", 3000)

    def _save_public(self) -> None:
        if self._key is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save public key as", f"my-key{PUBLIC_SUFFIX}", "Public key (*.pub)"
        )
        if path:
            Path(path).write_text(self.public.text() + "\n", encoding="utf-8")
            self.message.info(f"Saved the public key to <b>{Path(path).name}</b>.")
