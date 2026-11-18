"""Sign text or a file with an Ed25519 key, and verify signatures."""

from __future__ import annotations

import base64
import io
from pathlib import Path
from typing import TYPE_CHECKING

from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import (
    QButtonGroup,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from ..core import CypherSuiteError, keys, signing
from ..core.keys import KeyType
from .lock import KEY_FILE_FILTER, PUBLIC_FILE_FILTER, load_public_key_file
from .widgets import MessageLine

if TYPE_CHECKING:
    from .main_window import MainWindow

SIG_SUFFIX = ".cysig"


class SignTab(QWidget):
    def __init__(self, window: MainWindow) -> None:
        super().__init__()
        self._window = window
        mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)

        # ---- what is signed
        self.use_text = QRadioButton("Text")
        self.use_file = QRadioButton("File")
        self.use_text.setChecked(True)
        group = QButtonGroup(self)
        group.addButton(self.use_text)
        group.addButton(self.use_file)
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText("The message to sign or verify")
        self.path = QLineEdit(readOnly=True)
        self.path.setPlaceholderText("The file to sign or verify")
        browse = QPushButton("Browse…")

        pick = QHBoxLayout()
        pick.addWidget(self.use_text)
        pick.addWidget(self.use_file)
        pick.addStretch()
        file_row = QHBoxLayout()
        file_row.addWidget(self.path, 1)
        file_row.addWidget(browse)
        data_box = QGroupBox("Data")
        data = QVBoxLayout(data_box)
        data.addLayout(pick)
        data.addWidget(self.text, 1)
        data.addLayout(file_row)

        # ---- signing
        self.key_file = QLineEdit(readOnly=True)
        self.key_file.setPlaceholderText("Your signing key (.cyskey)")
        key_browse = QPushButton("Browse…")
        self.key_password = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.key_password.setPlaceholderText("The password that protects your key file")
        self.sign_button = QPushButton("Sign")
        key_row = QHBoxLayout()
        key_row.addWidget(self.key_file, 1)
        key_row.addWidget(key_browse)
        sign_box = QGroupBox("Sign")
        sign_form = QFormLayout(sign_box)
        sign_form.addRow("Key file:", key_row)
        sign_form.addRow("Key password:", self.key_password)
        sign_form.addRow("", self.sign_button)

        # ---- the signature, and verifying
        self.signature = QPlainTextEdit()
        self.signature.setFont(mono)
        self.signature.setPlaceholderText("The signature (Base64). Paste one here to verify it.")
        self.signature.setMaximumHeight(80)
        copy = QPushButton("Copy")
        save = QPushButton("Save…")
        load = QPushButton("Load…")
        self.signer = QLineEdit()
        self.signer.setPlaceholderText("csed25519:…  (optional: the key you expect)")
        signer_load = QPushButton("Load…")
        self.verify_button = QPushButton("Verify")
        sig_buttons = QHBoxLayout()
        sig_buttons.addWidget(copy)
        sig_buttons.addWidget(save)
        sig_buttons.addWidget(load)
        sig_buttons.addStretch()
        signer_row = QHBoxLayout()
        signer_row.addWidget(self.signer, 1)
        signer_row.addWidget(signer_load)
        verify_box = QGroupBox("Signature")
        verify = QVBoxLayout(verify_box)
        verify.addWidget(self.signature)
        verify.addLayout(sig_buttons)
        form = QFormLayout()
        form.addRow("Expected signer:", signer_row)
        form.addRow("", self.verify_button)
        verify.addLayout(form)

        self.message = MessageLine()
        layout = QVBoxLayout(self)
        layout.addWidget(data_box, 1)
        layout.addWidget(sign_box)
        layout.addWidget(verify_box)
        layout.addWidget(self.message)
        layout.addWidget(
            QLabel(
                "A good signature proves that the holder of that key signed this exact data. "
                "Check the signer's fingerprint before you trust it.",
                wordWrap=True,
            )
        )

        self.use_text.toggled.connect(self._toggle)
        browse.clicked.connect(self._browse)
        key_browse.clicked.connect(self._browse_key)
        self.sign_button.clicked.connect(self._sign)
        self.verify_button.clicked.connect(self._verify)
        copy.clicked.connect(
            lambda: QGuiApplication.clipboard().setText(self.signature.toPlainText())
        )
        save.clicked.connect(self._save)
        load.clicked.connect(self._load)
        signer_load.clicked.connect(self._load_signer)
        self._toggle(True)

    def set_busy(self, busy: bool) -> None:
        self.sign_button.setEnabled(not busy)
        self.verify_button.setEnabled(not busy)

    # ---- input --------------------------------------------------------------------

    def _toggle(self, text_on: bool) -> None:
        self.text.setEnabled(text_on)
        self.path.setEnabled(not text_on)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a file")
        if path:
            self.path.setText(path)
            self.use_file.setChecked(True)

    def _browse_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open your signing key", "", KEY_FILE_FILTER)
        if path:
            self.key_file.setText(path)

    def _opener(self):
        """A function that opens the data as a binary stream, or None with an error shown."""
        if self.use_text.isChecked():
            data = self.text.toPlainText().encode("utf-8")
            if not data:
                self.message.error("Type or paste the message first.")
                return None
            return lambda: io.BytesIO(data)
        if not self.path.text() or not Path(self.path.text()).is_file():
            self.message.error("Choose a file first.")
            return None
        path = Path(self.path.text())
        return lambda: open(path, "rb")

    # ---- actions ------------------------------------------------------------------

    def _sign(self) -> None:
        opener = self._opener()
        if opener is None:
            return
        if not self.key_file.text():
            self.message.error("Choose your signing key file (.cyskey).")
            return
        if not self.key_password.text():
            self.message.error("Enter the password that protects your key file.")
            return
        key_path = Path(self.key_file.text())
        password = self.key_password.text()

        def work():
            key = keys.load_private_key(key_path.read_bytes(), password)
            if keys.key_type_of(key) != KeyType.ED25519:
                raise CypherSuiteError("That is an encryption key. Signing needs an Ed25519 key.")
            with opener() as src:
                return signing.sign_stream(src, key), key.public_key()

        def done(result) -> None:
            blob, public = result
            self.signature.setPlainText(base64.b64encode(blob).decode("ascii"))
            self.message.info(
                f"Signed. Your fingerprint: <code>{keys.fingerprint(public)}</code>. "
                "Send the signature with the data."
            )

        self._window.jobs.run(work, done, self.message.error, "Signing…")

    def _verify(self) -> None:
        opener = self._opener()
        if opener is None:
            return
        sig = self.signature.toPlainText().strip().encode("ascii", "ignore")
        if not sig:
            self.message.error("Paste or load the signature first.")
            return
        expected = None
        if self.signer.text().strip():
            try:
                expected = keys.public_key_from_text(self.signer.text())
            except (CypherSuiteError, ValueError) as exc:
                self.message.error(str(exc))
                return
            if keys.key_type_of(expected) != KeyType.ED25519:
                self.message.error("The expected signer must be a csed25519: key.")
                return

        def work():
            with opener() as src:
                return signing.verify_stream(src, sig, expected)

        def done(result: signing.Verified) -> None:
            fp = keys.fingerprint(result.signer)
            checked = (
                "It matches the key you expected."
                if expected is not None
                else "Compare this fingerprint with the signer's."
            )
            self.message.info(f"<b>Good signature.</b> Signer: <code>{fp}</code>. {checked}")

        self._window.jobs.run(work, done, self.message.error, "Verifying…")

    def _save(self) -> None:
        text = self.signature.toPlainText().strip()
        if not text:
            return
        name = Path(self.path.text()).name if self.use_file.isChecked() else "message"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save signature as", name + SIG_SUFFIX, "Signature (*.cysig)"
        )
        if path:
            Path(path).write_text(text + "\n", encoding="ascii")
            self.message.info(f"Saved <b>{Path(path).name}</b>.")

    def _load(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open a signature", "", "Signature (*.cysig);;All files (*)"
        )
        if not path:
            return
        data = Path(path).read_bytes()
        if data.startswith(signing.MAGIC):
            data = base64.b64encode(data)
        self.signature.setPlainText(data.decode("ascii", "ignore").strip())

    def _load_signer(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open a public key", "", PUBLIC_FILE_FILTER)
        if not path:
            return
        try:
            key = load_public_key_file(Path(path))
        except (OSError, CypherSuiteError, ValueError) as exc:
            self.message.error(str(exc))
            return
        self.signer.setText(keys.public_key_to_text(key))
