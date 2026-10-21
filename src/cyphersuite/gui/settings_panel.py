"""The Advanced-mode panel: algorithm, mode, key size, KDF and its costs, encodings."""

from __future__ import annotations

import os
import time

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ..core import RECOMMENDED, Algorithm, CipherSpec, Encoding, Kdf, KdfParams, Mode, Settings
from ..core.catalog import Level, rate
from ..core.errors import SettingsError
from ..core.kdf import derive
from .jobs import JobRunner
from .widgets import level_chip

MODE_CHOICES = (
    (Mode.GCM, "GCM: authenticated (recommended)"),
    (Mode.CBC, "CBC + HMAC-SHA256"),
    (Mode.CTR, "CTR + HMAC-SHA256"),
    (Mode.ECB, "ECB: insecure, for demonstration"),
)


def _combo(items) -> QComboBox:
    combo = QComboBox()
    for data, text in items:
        combo.addItem(text, data)
    return combo


def _spin(low: int, high: int, value: int, step: int = 1, suffix: str = "") -> QSpinBox:
    spin = QSpinBox(minimum=low, maximum=high, value=value, singleStep=step, suffix=suffix)
    spin.setGroupSeparatorShown(True)
    return spin


class SettingsPanel(QGroupBox):
    changed = Signal()

    def __init__(self, jobs: JobRunner) -> None:
        super().__init__("Advanced settings")
        self._jobs = jobs

        self.algorithm = _combo([(a, a.label) for a in Algorithm])
        self.mode = _combo(MODE_CHOICES)
        self.key_bits = _combo([(b, f"{b}-bit") for b in (256, 192, 128)])
        self.kdf = _combo(
            [
                (Kdf.ARGON2ID, "Argon2id (recommended)"),
                (Kdf.SCRYPT, "scrypt"),
                (Kdf.PBKDF2_SHA256, "PBKDF2-HMAC-SHA256"),
            ]
        )

        self.argon_time = _spin(1, 20, 3, suffix=" passes")
        self.argon_memory = _spin(1, 2048, 64, suffix=" MiB")
        self.argon_lanes = _spin(1, 16, 4, suffix=" lanes")
        self.scrypt_log2n = _spin(10, 22, 17)
        self.scrypt_log2n.setPrefix("N = 2^")
        self.scrypt_r = _spin(1, 32, 8)
        self.scrypt_p = _spin(1, 16, 1)
        self.pbkdf2_iterations = _spin(1_000, 10_000_000, 600_000, step=100_000)

        self.kdf_pages = QStackedWidget()
        self._kdf_page_index = {
            Kdf.ARGON2ID: self._page(
                ("Time cost:", self.argon_time),
                ("Memory:", self.argon_memory),
                ("Parallelism:", self.argon_lanes),
            ),
            Kdf.SCRYPT: self._page(
                ("Cost:", self.scrypt_log2n),
                ("Block size r:", self.scrypt_r),
                ("Parallelism p:", self.scrypt_p),
            ),
            Kdf.PBKDF2_SHA256: self._page(("Iterations:", self.pbkdf2_iterations)),
        }

        self.text_encoding = _combo([(e, e.label) for e in (Encoding.BASE64, Encoding.HEX)])
        self.file_encoding = _combo(
            [(e, e.label) for e in (Encoding.RAW, Encoding.BASE64, Encoding.HEX)]
        )

        self.memory_note = QLabel(wordWrap=True)
        self.rating = QLabel(wordWrap=True)
        self.speed = QLabel(wordWrap=True)
        self.measure_button = QPushButton("Measure key-derivation time")
        reset_button = QPushButton("Reset to recommended")

        form = QFormLayout()
        form.addRow("Algorithm:", self.algorithm)
        form.addRow("Mode:", self.mode)
        form.addRow("Key size:", self.key_bits)
        form.addRow("Password → key:", self.kdf)
        form.addRow(self.kdf_pages)
        form.addRow("", self.memory_note)
        form.addRow("Text output:", self.text_encoding)
        form.addRow("File output:", self.file_encoding)

        buttons = QHBoxLayout()
        buttons.addWidget(self.measure_button)
        buttons.addWidget(reset_button)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(self.rating)
        layout.addLayout(buttons)
        layout.addWidget(self.speed)
        layout.addStretch()

        for combo in (
            self.algorithm,
            self.mode,
            self.key_bits,
            self.kdf,
            self.text_encoding,
            self.file_encoding,
        ):
            combo.currentIndexChanged.connect(self._refresh)
        for spin in (
            self.argon_time,
            self.argon_memory,
            self.argon_lanes,
            self.scrypt_log2n,
            self.scrypt_r,
            self.scrypt_p,
            self.pbkdf2_iterations,
        ):
            spin.valueChanged.connect(self._refresh)
        self.measure_button.clicked.connect(self._measure)
        reset_button.clicked.connect(self.reset)
        self.reset()

    def _page(self, *rows: tuple[str, QWidget]) -> int:
        page = QWidget()
        form = QFormLayout(page)
        form.setContentsMargins(0, 0, 0, 0)
        for label, widget in rows:
            form.addRow(label, widget)
        return self.kdf_pages.addWidget(page)

    # ---- reading the controls -------------------------------------------------

    def cipher_spec(self) -> CipherSpec:
        algorithm = Algorithm(self.algorithm.currentData())
        if algorithm == Algorithm.CHACHA20_POLY1305:
            return CipherSpec.chacha20_poly1305()
        return CipherSpec(
            algorithm, Mode(self.mode.currentData()), int(self.key_bits.currentData())
        )

    def kdf_params(self) -> KdfParams:
        kdf = Kdf(self.kdf.currentData())
        if kdf == Kdf.ARGON2ID:
            return KdfParams.argon2id(
                self.argon_time.value(), self.argon_memory.value() * 1024, self.argon_lanes.value()
            )
        if kdf == Kdf.SCRYPT:
            return KdfParams.scrypt(
                self.scrypt_log2n.value(), self.scrypt_r.value(), self.scrypt_p.value()
            )
        return KdfParams.pbkdf2(self.pbkdf2_iterations.value())

    def settings(self) -> Settings:
        """The chosen settings. Raises SettingsError if they aren't allowed."""
        settings = Settings(self.cipher_spec(), self.kdf_params())
        settings.validate()
        return settings

    def chosen_text_encoding(self) -> Encoding:
        return Encoding(self.text_encoding.currentData())

    def chosen_file_encoding(self) -> Encoding:
        return Encoding(self.file_encoding.currentData())

    # ---- behavior ---------------------------------------------------------------

    def reset(self) -> None:
        defaults = RECOMMENDED
        self.algorithm.setCurrentIndex(self.algorithm.findData(defaults.cipher.algorithm))
        self.mode.setCurrentIndex(self.mode.findData(defaults.cipher.mode))
        self.key_bits.setCurrentIndex(self.key_bits.findData(defaults.cipher.key_bits))
        self.kdf.setCurrentIndex(self.kdf.findData(defaults.kdf.kdf))
        self.argon_time.setValue(defaults.kdf.p1)
        self.argon_memory.setValue(defaults.kdf.p2 // 1024)
        self.argon_lanes.setValue(defaults.kdf.p3)
        default_scrypt, default_pbkdf2 = KdfParams.scrypt(), KdfParams.pbkdf2()
        self.scrypt_log2n.setValue(default_scrypt.p1)
        self.scrypt_r.setValue(default_scrypt.p2)
        self.scrypt_p.setValue(default_scrypt.p3)
        self.pbkdf2_iterations.setValue(default_pbkdf2.p1)
        self.text_encoding.setCurrentIndex(0)
        self.file_encoding.setCurrentIndex(0)
        self._refresh()

    def _refresh(self) -> None:
        is_aes = self.algorithm.currentData() == Algorithm.AES
        self.mode.setEnabled(is_aes)
        self.key_bits.setEnabled(is_aes)
        # ChaCha20-Poly1305 has its mode built in, so show the Mode box empty rather than "GCM".
        self.mode.blockSignals(True)
        if not is_aes:
            self.mode.setCurrentIndex(-1)
            self.key_bits.setCurrentIndex(self.key_bits.findData(256))
        elif self.mode.currentIndex() == -1:
            self.mode.setCurrentIndex(self.mode.findData(Mode.GCM))
        self.mode.blockSignals(False)
        self.kdf_pages.setCurrentIndex(self._kdf_page_index[Kdf(self.kdf.currentData())])
        self.speed.clear()

        params = self.kdf_params()
        if params.kdf == Kdf.PBKDF2_SHA256:
            self.memory_note.setText("<i>PBKDF2 uses almost no memory, which is its weakness.</i>")
        else:
            self.memory_note.setText(
                f"<i>Each key derivation uses about {params.memory_bytes / 2**20:,.0f} MiB "
                "of RAM, for you and for anyone guessing passwords.</i>"
            )

        try:
            settings = self.settings()
        except SettingsError as exc:
            self.rating.setText(level_chip(Level.BROKEN, "Not allowed") + f"<br>{exc}")
        else:
            rating = rate(settings)
            notes = "".join(f"<li>{note}</li>" for note in rating.notes)
            self.rating.setText(
                f"Overall: {level_chip(rating.level)}<ul style='margin-left:-20px'>{notes}</ul>"
            )
        self.changed.emit()

    def _measure(self) -> None:
        try:
            params = self.settings().kdf
        except SettingsError as exc:
            self.speed.setText(str(exc))
            return

        def work() -> float:
            start = time.perf_counter()
            derive("benchmark", os.urandom(16), params, 32)
            return time.perf_counter() - start

        def done(seconds: float) -> None:
            self.measure_button.setEnabled(True)
            per_day = 86_400 / seconds
            took = f"{seconds:.2f} s" if seconds >= 0.1 else f"{seconds * 1000:.1f} ms"
            self.speed.setText(
                f"One derivation takes <b>{took}</b> here. On this computer an "
                f"attacker could try about {per_day:,.0f} passwords a day per CPU core."
            )

        def failed(message: str) -> None:
            self.measure_button.setEnabled(True)
            self.speed.setText(message)

        self.measure_button.setEnabled(False)
        self._jobs.run(work, done, failed, f"Timing {params.label}…")
