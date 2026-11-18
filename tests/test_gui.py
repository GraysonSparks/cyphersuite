import pytest
from PySide6.QtWidgets import QFileDialog

from cyphersuite.core import (
    Algorithm,
    Encoding,
    Kdf,
    KdfParams,
    Mode,
    decrypt,
    inspect,
    keys,
    signing,
    stream,
)
from cyphersuite.core.keys import KeyType, RawKey
from cyphersuite.gui.lock import LockMode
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
    # AES-256-GCM to raw output streams with format v2.
    assert stream.decrypt_bytes(encrypted.read_bytes(), PASSWORD) == source.read_bytes()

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


def test_file_v1_when_advanced_cipher_is_not_default(window, qtbot, tmp_path, monkeypatch):
    window.advanced.setChecked(True)
    panel = window.settings_panel
    panel.mode.setCurrentIndex(panel.mode.findData(Mode.CBC))
    source, encrypted = tmp_path / "a.bin", tmp_path / "a.bin.cys"
    source.write_bytes(b"cbc data" * 100)
    tab = window.file_tab
    tab.set_path(str(source))
    type_password(tab.password)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(encrypted), ""))
    tab.encrypt_button.click()
    wait_idle(qtbot, window)
    assert decrypt(encrypted.read_bytes(), PASSWORD).header.cipher.mode == Mode.CBC


# ---------------------------------------------------------------- Project 2

FAST = KdfParams.argon2id(1, 64, 1)


@pytest.fixture
def x25519_keyfile(tmp_path):
    key = keys.generate(KeyType.X25519)
    path = tmp_path / "me.cyskey"
    from cyphersuite.core.ciphers import CipherSpec
    from cyphersuite.core.suite import Settings

    path.write_bytes(keys.save_private_key(key, "keypw", Settings(CipherSpec.aes(), FAST)))
    return key, path


def test_text_public_key_round_trip(window, qtbot, x25519_keyfile):
    key, path = x25519_keyfile
    tab = window.text_tab
    tab.lock.set_mode(LockMode.PUBLIC_KEY)
    tab.lock.public.recipient.setText(keys.public_key_to_text(key.public_key()))
    assert "Fingerprint" in tab.lock.public.fingerprint.text()
    tab.input.setPlainText("for your eyes only")
    tab.encrypt_button.click()
    wait_idle(qtbot, window)
    out = tab.output.toPlainText()
    assert stream.is_v2(stream_unwrap(out))

    tab.reuse_button.click()
    tab.lock.set_mode(LockMode.PASSWORD)  # wrong mode on purpose: the tab switches it
    tab.decrypt_button.click()
    assert tab.lock.mode() == LockMode.PUBLIC_KEY
    assert "public key" in tab.message.text()
    tab.lock.public.key_file.setText(str(path))
    tab.lock.public.key_password.setText("keypw")
    tab.decrypt_button.click()
    wait_idle(qtbot, window)
    assert tab.output.toPlainText() == "for your eyes only"


def stream_unwrap(text):
    from cyphersuite.core import unwrap

    return unwrap(text.encode())


def test_text_raw_key_wrong_key_fails(window, qtbot):
    tab = window.text_tab
    tab.lock.set_mode(LockMode.RAW_KEY)
    tab.lock.raw.key.setText(RawKey.generate().to_text())
    tab.input.setPlainText("hi")
    tab.encrypt_button.click()
    wait_idle(qtbot, window)
    tab.reuse_button.click()
    tab.lock.raw.key.setText(RawKey.generate().to_text())
    tab.decrypt_button.click()
    wait_idle(qtbot, window)
    assert "Wrong key" in tab.message.text()


def test_file_public_key_round_trip(window, qtbot, tmp_path, monkeypatch, x25519_keyfile):
    key, path = x25519_keyfile
    source = tmp_path / "big.bin"
    source.write_bytes(bytes(range(256)) * 1000)
    encrypted, restored = tmp_path / "big.bin.cys", tmp_path / "out.bin"
    tab = window.file_tab
    tab.lock.set_mode(LockMode.PUBLIC_KEY)
    tab.lock.public.recipient.setText(keys.public_key_to_text(key.public_key()))
    tab.set_path(str(source))
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(encrypted), ""))
    tab.encrypt_button.click()
    wait_idle(qtbot, window)
    assert stream.decrypt_bytes(encrypted.read_bytes(), key) == source.read_bytes()

    tab.set_path(str(encrypted))
    tab.lock.public.key_file.setText(str(path))
    tab.lock.public.key_password.setText("keypw")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(restored), ""))
    tab.decrypt_button.click()
    wait_idle(qtbot, window)
    assert restored.read_bytes() == source.read_bytes()


def test_keys_tab_generates_key_file(window, qtbot, tmp_path, monkeypatch):
    target = tmp_path / "k.cyskey"
    tab = window.keys_tab
    tab.key_type.setCurrentIndex(tab.key_type.findData(KeyType.ED25519))
    type_password(tab.password)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(target), ""))
    tab.generate_button.click()
    wait_idle(qtbot, window)
    assert tab.public.text().startswith("csed25519:")
    loaded = keys.load_private_key(target.read_bytes(), PASSWORD)
    assert keys.public_key_to_text(loaded.public_key()) == tab.public.text()


def test_sign_tab_sign_and_verify(window, qtbot, tmp_path):
    key = keys.generate(KeyType.ED25519)
    from cyphersuite.core.ciphers import CipherSpec
    from cyphersuite.core.suite import Settings

    path = tmp_path / "s.cyskey"
    path.write_bytes(keys.save_private_key(key, "pw", Settings(CipherSpec.aes(), FAST)))
    tab = window.sign_tab
    tab.text.setPlainText("I approve this.")
    tab.key_file.setText(str(path))
    tab.key_password.setText("pw")
    tab.sign_button.click()
    wait_idle(qtbot, window)
    assert tab.signature.toPlainText()

    tab.signer.setText(keys.public_key_to_text(key.public_key()))
    tab.verify_button.click()
    wait_idle(qtbot, window)
    assert "Good signature" in tab.message.text()

    tab.text.setPlainText("I approve this!")
    tab.verify_button.click()
    wait_idle(qtbot, window)
    assert "not valid" in tab.message.text()
    assert signing.BLOB_LEN == 101
