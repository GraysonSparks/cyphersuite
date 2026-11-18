"""Drive the real app through the Project 2 walkthrough and save the report screenshots.

Run:  QT_QPA_PLATFORM=offscreen QT_SCALE_FACTOR=1.5 uv run python scripts/report2_screenshots.py
Writes docs/report2/figure-NN.png (1800 x 1200, like the Project 1 report).
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

from PySide6.QtWidgets import QApplication, QFileDialog

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "report2"
OUT.mkdir(parents=True, exist_ok=True)

app = QApplication(sys.argv)
app.setOrganizationName("BE4STM0DE-screenshots")  # do not touch real preferences
app.setApplicationName("CypherSuite")

from cyphersuite.core import keys  # noqa: E402
from cyphersuite.core.keys import KeyType  # noqa: E402
from cyphersuite.gui.lock import LockMode  # noqa: E402
from cyphersuite.gui.main_window import MainWindow  # noqa: E402

work = Path(tempfile.gettempdir()) / "cyphersuite-demo"
work.mkdir(exist_ok=True)
w = MainWindow()
w.advanced.setChecked(False)
w.resize(1200, 800)
w.show()
n = 0


def idle() -> None:
    app.processEvents()
    deadline = time.time() + 120
    while w.jobs.busy and time.time() < deadline:
        app.processEvents()
        time.sleep(0.01)
    for _ in range(5):
        app.processEvents()


def shot(caption: str) -> None:
    global n
    n += 1
    idle()
    path = OUT / f"figure-{n:02d}.png"
    w.grab().save(str(path))
    print(f"{path.name}: {caption}")


def save_dialog(path: Path) -> None:
    QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (str(path), ""))


# ---- 1. Bob makes an encryption key pair
kt = w.keys_tab
w.tabs.setCurrentWidget(kt)
kt.key_type.setCurrentIndex(kt.key_type.findData(KeyType.X25519))
kt.password.password.setText("bob's long key passphrase")
kt.password.confirm.setText("bob's long key passphrase")
bob_file = work / "bob-encryption.cyskey"
save_dialog(bob_file)
kt.generate_button.click()
shot("Bob generates an X25519 key pair")
bob_public = kt.public.text()

# ---- 2. Alice encrypts to Bob's public key
tt = w.text_tab
w.tabs.setCurrentWidget(tt)
tt.lock.set_mode(LockMode.PUBLIC_KEY)
tt.lock.public.recipient.setText(bob_public)
tt.input.setPlainText("Bob, the server password changed. New one is in the vault under 'prod'.")
tt.encrypt_button.click()
shot("Alice encrypts to Bob's public key")
ciphertext = tt.output.toPlainText()

# ---- 3. Bob decrypts with his key file
tt.reuse_button.click()
tt.lock.public.recipient.clear()
tt.lock.public.key_file.setText(str(bob_file))
tt.lock.public.key_password.setText("bob's long key passphrase")
tt.decrypt_button.click()
shot("Bob decrypts with his private key file")

# ---- 4. Eve tries with her own key file
eve = keys.generate(KeyType.X25519)
eve_file = work / "eve.cyskey"
eve_file.write_bytes(keys.save_private_key(eve, "eve"))
tt.output.clear()
tt.input.setPlainText(ciphertext)
tt.lock.public.key_file.setText(str(eve_file))
tt.lock.public.key_password.setText("eve")
tt.decrypt_button.click()
shot("A different private key cannot decrypt")

# ---- 5. Opening v2 data in password mode switches the lock box
tt.lock.set_mode(LockMode.PASSWORD)
tt.decrypt_button.click()
shot("The app reads the header and asks for the right kind of key")

# ---- 6. Raw key
tt.lock.set_mode(LockMode.RAW_KEY)
tt.lock.raw.key.setText(keys.RawKey.generate().to_text())
tt.lock.raw.findChild(type(tt.lock.password.show_box)).setChecked(True)
tt.input.setPlainText("Backup job config: bucket=lab-backups, retention=30d")
tt.output.clear()
tt.encrypt_button.click()
shot("Raw-key mode")

# ---- 7. Large file encrypted to Bob, streamed
ft = w.file_tab
w.tabs.setCurrentWidget(ft)
big = work / "lab-capture.pcap"
with open(big, "wb") as fh:
    for _ in range(256):
        fh.write(os.urandom(1 << 20))  # 256 MiB
ft.set_path(str(big))
ft.lock.set_mode(LockMode.PUBLIC_KEY)
ft.lock.public.recipient.setText(bob_public)
enc = work / "lab-capture.pcap.cys"
save_dialog(enc)
ft.encrypt_button.click()
shot("A 256 MiB file encrypted to Bob in 64 KiB chunks")

# ---- 8. A cut-off copy is refused and leaves no output
cut = work / "lab-capture-cut.pcap.cys"
with open(enc, "rb") as src, open(cut, "wb") as dst:
    dst.write(src.read(enc.stat().st_size - (64 * 1024 + 16) * 3))  # drop the last 3 chunks
ft.set_path(str(cut))
ft.lock.public.key_file.setText(str(bob_file))
ft.lock.public.key_password.setText("bob's long key passphrase")
restored_cut = work / "restored-cut.pcap"
save_dialog(restored_cut)
ft.decrypt_button.click()
shot("A truncated file is refused")
if restored_cut.exists():
    raise SystemExit("a truncated file left output behind")

# ---- 9. The full file decrypts
ft.set_path(str(enc))
restored = work / "restored.pcap"
save_dialog(restored)
ft.decrypt_button.click()
shot("The complete file decrypts")
if restored.read_bytes() != big.read_bytes():
    raise SystemExit("the decrypted file differs")

# ---- 10-12. Signatures
alice_sign = keys.generate(KeyType.ED25519)
alice_file = work / "alice-signing.cyskey"
alice_file.write_bytes(keys.save_private_key(alice_sign, "alice signs"))
st = w.sign_tab
w.tabs.setCurrentWidget(st)
st.text.setPlainText("I approve the firewall change request #4417 for Friday.")
st.key_file.setText(str(alice_file))
st.key_password.setText("alice signs")
st.sign_button.click()
st.signer.setText(keys.public_key_to_text(alice_sign.public_key()))
st.verify_button.click()
shot("Alice signs a message; it verifies against her public key")

st.text.setPlainText("I approve the firewall change request #4417 for Monday.")
st.verify_button.click()
shot("One changed word breaks the signature")

mallory = keys.generate(KeyType.ED25519)
st.text.setPlainText("I approve the firewall change request #4417 for Friday.")
import base64  # noqa: E402

from cyphersuite.core import signing  # noqa: E402

forged = signing.sign(st.text.toPlainText().encode(), mallory)
st.signature.setPlainText(base64.b64encode(forged).decode())
st.verify_button.click()
shot("A valid signature from the wrong key is rejected")

# ---- 13. Learn tab
from PySide6.QtWidgets import QTextBrowser  # noqa: E402

lt = w.tabs.widget(4)
w.tabs.setCurrentWidget(lt)
browser = lt.findChild(QTextBrowser)
browser.scrollToAnchor("")
browser.find("Sharing without a shared password")
cursor = browser.textCursor()
browser.setTextCursor(cursor)
browser.ensureCursorVisible()
cursor.clearSelection()
browser.setTextCursor(cursor)
shot("Learn tab: public keys")

import shutil  # noqa: E402

shutil.rmtree(work)
