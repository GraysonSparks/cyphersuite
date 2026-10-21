import pytest
from PySide6.QtWidgets import QFileDialog

from cyphersuite.core import Algorithm, Encoding, Kdf, KdfParams, Mode, decrypt, inspect
from cyphersuite.gui.main_window import MainWindow

PASSWORD = "correct horse battery staple"


@pytest.fixture
def window(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    w.settings_panel.kdf.setCurrentIndex(w.settings_panel.kdf.findData(Kdf.PBKDF2_SHA256))
    w.settings_panel.pbkdf2_iterations.setValue(1_000)  # keep tests fast
    return w


def type_password(box, confirm=True):
    box.password.setText(PASSWORD)
    if confirm:
        box.confirm.setText(PASSWORD)


def wait_idle(qtbot, w):
    qtbot.waitUntil(lambda: not w.jobs.busy, timeout=20_000)


def test_simple_mode_uses_recommended_settings(window):
    window.advanced.setChecked(False)
    assert window.side.isHidden()
    assert window.text_encoding() == Encoding.BASE64
    assert window.current_settings().kdf.kdf == Kdf.ARGON2ID


def test_text_round_trip_through_the_ui(window, qtbot):
    window.advanced.setChecked(True)
    tab = window.text_tab
    tab.input.setPlainText("Meet at the library at 7.")
    type_password(tab.password)
    tab.encrypt_button.click()
    wait_idle(qtbot, window)
    ciphertext = tab.output.toPlainText()
    assert inspect(ciphertext.encode()).kdf == KdfParams.pbkdf2(1_000)

    tab.reuse_button.click()
    tab.decrypt_button.click()
    wait_idle(qtbot, window)
    assert tab.output.toPlainText() == "Meet at the library at 7."


def test_mismatched_passwords_block_encryption(window):
    tab = window.text_tab
    tab.input.setPlainText("x")
    tab.password.password.setText("one")
    tab.password.confirm.setText("two")
    tab.encrypt_button.click()
    assert not window.jobs.busy
    assert "don't match" in tab.message.text()


def test_wrong_password_shows_error(window, qtbot):
    window.advanced.setChecked(True)
    tab = window.text_tab
    tab.input.setPlainText("secret")
    type_password(tab.password)
    tab.encrypt_button.click()
    wait_idle(qtbot, window)
    tab.reuse_button.click()
    tab.password.password.setText("not it")
    tab.decrypt_button.click()
    wait_idle(qtbot, window)
    assert "Wrong password" in tab.message.text()
    assert tab.output.toPlainText() == ""


def test_chacha_locks_mode_and_key_size(window):
    panel = window.settings_panel
    panel.algorithm.setCurrentIndex(panel.algorithm.findData(Algorithm.CHACHA20_POLY1305))
    assert not panel.mode.isEnabled()
    assert panel.cipher_spec().label == "ChaCha20-Poly1305"


def test_ecb_is_flagged_broken(window):
    panel = window.settings_panel
    panel.mode.setCurrentIndex(panel.mode.findData(Mode.ECB))
    assert "Broken" in panel.rating.text()


def test_file_round_trip(window, qtbot, tmp_path, monkeypatch):
    window.advanced.setChecked(True)
    source = tmp_path / "notes.pdf"
    source.write_bytes(bytes(range(256)) * 50)
    encrypted, restored = tmp_path / "notes.pdf.cys", tmp_path / "restored.pdf"
    tab = window.file_tab
    tab.set_path(str(source))
    type_password(tab.password)

    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(encrypted), ""))
    tab.encrypt_button.click()
    wait_idle(qtbot, window)
    assert decrypt(encrypted.read_bytes(), PASSWORD).plaintext == source.read_bytes()

    tab.set_path(str(encrypted))
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(restored), ""))
    tab.decrypt_button.click()
    wait_idle(qtbot, window)
    assert restored.read_bytes() == source.read_bytes()
    assert not list(tmp_path.glob("*.part"))


def test_file_tab_refuses_to_overwrite_source(window, tmp_path, monkeypatch):
    source = tmp_path / "a.txt"
    source.write_text("hi")
    tab = window.file_tab
    tab.set_path(str(source))
    type_password(tab.password)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(source), ""))
    tab.encrypt_button.click()
    assert not window.jobs.busy
    assert source.read_text() == "hi"


def test_chacha_blanks_mode_and_switching_back_restores_gcm(window):
    panel = window.settings_panel
    panel.algorithm.setCurrentIndex(panel.algorithm.findData(Algorithm.CHACHA20_POLY1305))
    assert panel.mode.currentText() == ""
    panel.algorithm.setCurrentIndex(panel.algorithm.findData(Algorithm.AES))
    assert panel.cipher_spec().mode == Mode.GCM
