"""Plain-English explanations and the algorithm ranking."""

from __future__ import annotations

from html import escape

from PySide6.QtWidgets import QTextBrowser, QVBoxLayout, QWidget

from ..core.catalog import CIPHER_RANKING, GLOSSARY, KDF_RANKING, Entry
from .widgets import level_chip

HOW_IT_WORKS = """
<h2>How CypherSuite protects your data</h2>
<ol>
<li><b>Your password becomes a key.</b> A key derivation function (Argon2id by default)
mixes your password with a random <i>salt</i>. It is deliberately slow and memory-hungry,
so anyone trying to guess your password has to pay that cost for every guess.</li>
<li><b>The key encrypts your data.</b> AES-256 in GCM mode (by default) scrambles your data
using a fresh random <i>nonce</i>, so the same message never encrypts the same way twice.</li>
<li><b>Tampering is detected.</b> An authentication tag, or an HMAC for the older modes, covers
both the ciphertext and the settings. Change a single bit and decryption refuses.</li>
<li><b>The settings travel with the data.</b> The algorithm, KDF costs, salt and nonce are
stored in a small header in front of the ciphertext. None of these are secret. To decrypt,
you only need the password.</li>
</ol>
<p><b>The password is the one thing that matters.</b> If you lose it, the data can't be
recovered: there is no back door. If it's easy to guess, no algorithm can save it. A few
random words ("correct horse battery staple") are both strong and memorable.</p>

<h2>Sharing without a shared password</h2>
<p>A password only works if both people already know it. Public-key cryptography removes
that step.</p>
<ol>
<li><b>Key pairs.</b> In the Keys tab you make a <i>private key</i> (kept in a file, locked
with your password) and a <i>public key</i> (a short <code>csx25519:</code> string you can
post anywhere).</li>
<li><b>Diffie-Hellman (X25519).</b> To encrypt to you, the app makes a one-time key pair and
combines its private half with your public key. You combine your private key with its public
half and get the <i>same</i> secret. An eavesdropper sees both public keys but cannot compute
it.</li>
<li><b>Envelope encryption.</b> That shared secret goes through HKDF to make a file key, and
AES-256-GCM encrypts the data with it. The one-time public key travels in the header.</li>
<li><b>Signatures (Ed25519).</b> Signing proves <i>who</i> sent the data and that nobody
changed it. Anyone with the public key can check it.</li>
</ol>
<p><b>The weak point is the public key itself.</b> If an attacker gives you their key and
says it is your friend's, you encrypt to the attacker. Always compare the <i>fingerprint</i>
with its owner in person or by phone.</p>

<h2>Why files are encrypted in chunks</h2>
<p>A file is cut into 64 KiB chunks, and each chunk has its own authentication tag. The nonce
of each chunk holds its position and a "last chunk" flag. So an attacker cannot reorder, drop
or repeat chunks, and cannot cut the file short. A file of any size uses only a little
memory. This design is called STREAM, and the age tool and Google's Tink use it too.</p>
"""


def _table(title: str, entries: tuple[Entry, ...]) -> str:
    rows = "".join(
        f"<tr><td><b>{escape(e.name)}</b>{'' if e.offered else '<br><i>not offered</i>'}</td>"
        f"<td>{level_chip(e.level)}</td><td>{escape(e.summary)}</td></tr>"
        for e in entries
    )
    return (
        f"<h2>{title}</h2><table cellpadding='6' cellspacing='0' border='0' width='100%'>"
        f"<tr><th align='left'>Name</th><th align='left'>Rating</th><th align='left'>Why</th></tr>"
        f"{rows}</table>"
    )


def learn_html() -> str:
    glossary = "".join(f"<dt><b>{escape(t)}</b></dt><dd>{escape(d)}</dd>" for t, d in GLOSSARY)
    return (
        HOW_IT_WORKS
        + _table("Encryption algorithms, ranked", CIPHER_RANKING)
        + _table("Password-to-key functions, ranked", KDF_RANKING)
        + f"<h2>Glossary</h2><dl>{glossary}</dl>"
    )


class LearnTab(QWidget):
    def __init__(self) -> None:
        super().__init__()
        browser = QTextBrowser(openExternalLinks=True)
        browser.setHtml(learn_html())
        layout = QVBoxLayout(self)
        layout.addWidget(browser)
