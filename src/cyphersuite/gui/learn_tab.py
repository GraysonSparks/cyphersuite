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
