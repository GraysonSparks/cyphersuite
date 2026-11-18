"""Small reusable widgets."""

from __future__ import annotations

from PySide6.QtWidgets import QCheckBox, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QWidget

from ..core.catalog import Level, password_strength

# Mid-tone colors that stay readable on both light and dark system themes.
LEVEL_COLORS = {
    Level.BROKEN: "#e5484d",
    Level.WEAK: "#f76b15",
    Level.ACCEPTABLE: "#d5a100",
    Level.STRONG: "#30a46c",
}
PASSWORD_LABELS = {
    Level.BROKEN: "Very weak",
    Level.WEAK: "Weak",
    Level.ACCEPTABLE: "Fair",
    Level.STRONG: "Strong",
}


def level_chip(level: Level, text: str | None = None) -> str:
    """Rich-text snippet showing a colored rating."""
    return f'<b style="color:{LEVEL_COLORS[level]}">● {text or level.label}</b>'


class MessageLine(QLabel):
    """One line of feedback under an action: an error in red, or plain info."""

    def __init__(self) -> None:
        super().__init__()
        self.setWordWrap(True)
        self.setTextInteractionFlags(self.textInteractionFlags().TextSelectableByMouse)

    def info(self, text: str) -> None:
        self.setStyleSheet("")
        self.setText(text)

    def error(self, text: str) -> None:
        self.setStyleSheet(f"color: {LEVEL_COLORS[Level.BROKEN]}; font-weight: 600;")
        self.setText(text)


class PasswordBox(QWidget):
    """Password + confirmation fields with a live strength estimate."""

    def __init__(self) -> None:
        super().__init__()
        self.password = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Password")
        self.confirm = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.confirm.setPlaceholderText("Type it again (needed to encrypt)")
        self.show_box = QCheckBox("Show")
        self.strength = QLabel()

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.password, 1)
        row.addWidget(self.show_box)

        form = QFormLayout(self)
        form.setContentsMargins(0, 0, 0, 0)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.addRow("Password:", row)
        form.addRow("Confirm:", self.confirm)
        form.addRow("", self.strength)

        self.show_box.toggled.connect(self._toggle_visible)
        self.password.textChanged.connect(self._update_strength)
        self._update_strength("")

    def text(self) -> str:
        return self.password.text()

    def encrypt_problem(self) -> str | None:
        if not self.password.text():
            return "Enter a password."
        if self.password.text() != self.confirm.text():
            return "The two passwords don't match."
        return None

    def decrypt_problem(self) -> str | None:
        return None if self.password.text() else "Enter the password it was encrypted with."

    def _toggle_visible(self, visible: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        self.password.setEchoMode(mode)
        self.confirm.setEchoMode(mode)

    def _update_strength(self, text: str) -> None:
        if not text:
            self.strength.setText("<i>Longer is stronger: a few random words work well.</i>")
            return
        level, bits = password_strength(text)
        estimate = f" (~{bits:.0f} bits, rough estimate)" if bits else ""
        self.strength.setText(f"Strength: {level_chip(level, PASSWORD_LABELS[level])}{estimate}")
