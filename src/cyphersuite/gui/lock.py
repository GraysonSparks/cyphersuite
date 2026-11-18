"""The "Lock with" box: a password, someone's public key, or a raw 256-bit key."""

from __future__ import annotations

from collections.abc import Callable
from enum import Enum
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ..core import FormatError, SettingsError, keys
from ..core.keys import KeyType, RawKey
from ..core.stream import KeySource, Recipient, Secret
from .widgets import PasswordBox

KEY_FILE_FILTER = "CypherSuite private key (*.cyskey);;All files (*)"
PUBLIC_FILE_FILTER = "Public key or key file (*.pub *.cyskey *.txt);;All files (*)"


class LockMode(Enum):
    PASSWORD = "Password"  # noqa: S105 - a label, not a secret
    PUBLIC_KEY = "Public key"
    RAW_KEY = "Raw key"


SOURCE_TO_MODE = {
    KeySource.PASSWORD: LockMode.PASSWORD,
    KeySource.X25519: LockMode.PUBLIC_KEY,
    KeySource.RAW_KEY: LockMode.RAW_KEY,
}


def load_public_key_file(path: Path) -> keys.PublicKey:
    """Read a public key from a .pub text file or from a private key file."""
    data = path.read_bytes()
    if data.startswith(keys.KEYFILE_MAGIC):
        return keys.read_key_file_public(data)
    try:
        return keys.public_key_from_text(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise FormatError("That file does not hold a public key.") from None


class PublicKeyPage(QWidget):
    """Their public key (to encrypt) and your private key file (to decrypt)."""

    def __init__(self) -> None:
        super().__init__()
        self.recipient = QLineEdit()
        self.recipient.setPlaceholderText("csx25519:…  (paste their public key)")
        load = QPushButton("Load…")
        load.setToolTip("Read a public key from a .pub file or a key file.")
        self.fingerprint = QLabel()
        self.fingerprint.setWordWrap(True)

        self.key_file = QLineEdit(readOnly=True)
        self.key_file.setPlaceholderText("Your .cyskey file (needed to decrypt)")
        browse = QPushButton("Browse…")
        self.key_password = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.key_password.setPlaceholderText("The password that protects your key file")

        rec_row = QHBoxLayout()
        rec_row.setContentsMargins(0, 0, 0, 0)
        rec_row.addWidget(self.recipient, 1)
        rec_row.addWidget(load)
        key_row = QHBoxLayout()
        key_row.setContentsMargins(0, 0, 0, 0)
        key_row.addWidget(self.key_file, 1)
        key_row.addWidget(browse)

        form = QFormLayout(self)
        form.setContentsMargins(0, 0, 0, 0)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.addRow("Encrypt to:", rec_row)
        form.addRow("", self.fingerprint)
        form.addRow("Your key file:", key_row)
        form.addRow("Key password:", self.key_password)

        self.recipient.textChanged.connect(self._update_fingerprint)
        load.clicked.connect(self._load_recipient)
        browse.clicked.connect(self._browse_key)
        self._update_fingerprint("")

    def _update_fingerprint(self, text: str) -> None:
        if not text.strip():
            self.fingerprint.setText(
                "<i>Check the fingerprint with its owner (in person or by phone).</i>"
            )
            return
        try:
            key = keys.public_key_from_text(text)
        except (FormatError, ValueError):
            self.fingerprint.setText("<i>Not a valid public key yet.</i>")
            return
        if keys.key_type_of(key) != KeyType.X25519:
            self.fingerprint.setText(
                "<i>That is a signing key. Encryption needs a csx25519: key.</i>"
            )
            return
        self.fingerprint.setText(f"Fingerprint: <code>{keys.fingerprint(key)}</code>")

    def _load_recipient(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open a public key", "", PUBLIC_FILE_FILTER)
        if not path:
            return
        try:
            key = load_public_key_file(Path(path))
        except (OSError, FormatError, ValueError) as exc:
            self.fingerprint.setText(f"<i>{exc}</i>")
            return
        self.recipient.setText(keys.public_key_to_text(key))

    def _browse_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open your private key", "", KEY_FILE_FILTER)
        if path:
            self.key_file.setText(path)


class RawKeyPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.key = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText("cskey:…")
        show = QCheckBox("Show")
        generate = QPushButton("Generate")
        generate.setToolTip("Make a new random 256-bit key.")
        copy = QPushButton("Copy")
        hint = QLabel(
            "A raw key is 256 random bits, so it cannot be guessed, but anyone who has it can "
            "decrypt. Share it only over a channel you trust."
        )
        hint.setWordWrap(True)

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.key, 1)
        row.addWidget(show)
        row.addWidget(generate)
        row.addWidget(copy)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(row)
        layout.addWidget(hint)
        layout.addStretch()

        show.toggled.connect(
            lambda on: self.key.setEchoMode(
                QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
            )
        )
        generate.clicked.connect(lambda: self.key.setText(RawKey.generate().to_text()))
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.key.text()))


class LockBox(QWidget):
    """Chooses how data is locked, and turns the user's input into a recipient or a secret."""

    mode_changed = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self.combo = QComboBox()
        for mode in LockMode:
            self.combo.addItem(mode.value, mode)
        self.combo.setToolTip(
            "Password: anyone with the password can decrypt.\n"
            "Public key: only the owner of the matching private key can decrypt.\n"
            "Raw key: a random 256-bit key instead of a password."
        )
        self.password = PasswordBox()
        self.public = PublicKeyPage()
        self.raw = RawKeyPage()
        self.stack = QStackedWidget()
        for page in (self.password, self.public, self.raw):
            self.stack.addWidget(page)

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(QLabel("Lock with:"))
        row.addWidget(self.combo)
        row.addStretch()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(row)
        layout.addWidget(self.stack)

        self.combo.currentIndexChanged.connect(self._on_mode)
        self._on_mode()

    def mode(self) -> LockMode:
        return self.combo.currentData()

    def set_mode(self, mode: LockMode) -> None:
        self.combo.setCurrentIndex(self.combo.findData(mode))

    def _on_mode(self) -> None:
        self.stack.setCurrentIndex(self.combo.currentIndex())
        # Size the stack to the active page only: hidden pages ignore their size hints.
        for i in range(self.stack.count()):
            policy = (
                QSizePolicy.Policy.Preferred
                if i == self.stack.currentIndex()
                else QSizePolicy.Policy.Ignored
            )
            self.stack.widget(i).setSizePolicy(policy, policy)
        self.stack.updateGeometry()
        self.mode_changed.emit(self.mode())

    # ---- encrypting ---------------------------------------------------------------

    def encrypt_problem(self) -> str | None:
        mode = self.mode()
        if mode == LockMode.PASSWORD:
            return self.password.encrypt_problem()
        if mode == LockMode.PUBLIC_KEY:
            if not self.public.recipient.text().strip():
                return "Paste the public key of the person you are encrypting to."
            return None
        return None if self.raw.key.text().strip() else "Enter a raw key, or click Generate."

    def recipient(self) -> Recipient:
        """What to encrypt to. Raises SettingsError or FormatError with a message for the user."""
        mode = self.mode()
        if mode == LockMode.PASSWORD:
            return self.password.text()
        if mode == LockMode.RAW_KEY:
            return RawKey.from_text(self.raw.key.text())
        key = keys.public_key_from_text(self.public.recipient.text())
        if keys.key_type_of(key) != KeyType.X25519:
            raise SettingsError("Encryption needs an X25519 public key (csx25519:…).")
        return key

    # ---- decrypting ---------------------------------------------------------------

    def decrypt_problem(self) -> str | None:
        mode = self.mode()
        if mode == LockMode.PASSWORD:
            return self.password.decrypt_problem()
        if mode == LockMode.PUBLIC_KEY:
            if not self.public.key_file.text():
                return "Choose your private key file (.cyskey) to decrypt."
            if not self.public.key_password.text():
                return "Enter the password that protects your key file."
            return None
        return None if self.raw.key.text().strip() else "Enter the raw key it was encrypted with."

    def secret_loader(self) -> Callable[[], Secret]:
        """A function that returns the secret. Loading a key file is slow, so call it in a job."""
        mode = self.mode()
        if mode == LockMode.PASSWORD:
            password = self.password.text()
            return lambda: password
        if mode == LockMode.RAW_KEY:
            key = RawKey.from_text(self.raw.key.text())
            return lambda: key
        path = Path(self.public.key_file.text())
        password = self.public.key_password.text()

        def load():
            key = keys.load_private_key(path.read_bytes(), password)
            if keys.key_type_of(key) != KeyType.X25519:
                raise SettingsError("That is a signing key. Decryption needs an X25519 key file.")
            return key

        return load
