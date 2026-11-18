"""Strength ratings and plain-English explanations shown in the app."""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import IntEnum

from .ciphers import Algorithm, CipherSpec, Mode
from .kdf import Kdf, KdfParams
from .suite import Settings


class Level(IntEnum):
    BROKEN = 0
    WEAK = 1
    ACCEPTABLE = 2
    STRONG = 3

    @property
    def label(self) -> str:
        return self.name.title()


@dataclass(frozen=True)
class Rating:
    level: Level
    notes: tuple[str, ...]


def rate_cipher(spec: CipherSpec) -> Rating:
    if spec.mode == Mode.ECB:
        return Rating(
            Level.BROKEN,
            (
                "ECB encrypts identical 16-byte blocks to identical ciphertext, so patterns in "
                "your data show through. Use it only to see the problem for yourself.",
            ),
        )
    notes = []
    if spec.is_aead:
        notes.append(f"{spec.label} encrypts and authenticates in one step (AEAD).")
    else:
        notes.append(
            f"AES-{spec.mode.name} has no built-in integrity check, so CypherSuite adds "
            "HMAC-SHA256 (encrypt-then-MAC)."
        )
    if spec.key_bits == 128:
        notes.append(
            "128-bit keys are secure today; 256-bit keys add margin against future quantum attacks."
        )
    return Rating(Level.STRONG, tuple(notes))


def rate_kdf(params: KdfParams) -> Rating:
    if params.kdf == Kdf.PBKDF2_SHA256:
        note = (
            "PBKDF2 is not memory-hard, so GPUs can test guesses cheaply. "
            "OWASP recommends at least 600,000 iterations."
        )
        if params.p1 < 100_000:
            return Rating(Level.WEAK, (note,))
        return Rating(Level.ACCEPTABLE, (note,))
    if params.kdf == Kdf.SCRYPT:
        note = "scrypt is memory-hard (RFC 7914). OWASP's minimum is N=2^17, r=8, p=1."
        if params.memory_bytes < 16 * 1024 * 1024:
            return Rating(Level.WEAK, (note, "Under 16 MiB of memory is easy to attack."))
        if params.p1 < 17 or params.p2 < 8:
            return Rating(Level.ACCEPTABLE, (note,))
        return Rating(Level.STRONG, (note,))
    note = "Argon2id is the modern standard (RFC 9106), memory-hard and GPU-resistant."
    if params.p2 < 19 * 1024:
        return Rating(Level.WEAK, (note, "OWASP's minimum is 19 MiB of memory."))
    if params.p2 < 64 * 1024 or params.p1 < 2:
        return Rating(Level.ACCEPTABLE, (note,))
    return Rating(Level.STRONG, (note,))


def rate(settings: Settings) -> Rating:
    cipher, kdf = rate_cipher(settings.cipher), rate_kdf(settings.kdf)
    return Rating(min(cipher.level, kdf.level), cipher.notes + kdf.notes)


_COMMON_PASSWORDS = frozenset(
    {
        "password",
        "123456",
        "12345678",
        "123456789",
        "qwerty",
        "abc123",
        "letmein",
        "iloveyou",
        "admin",
        "welcome",
        "monkey",
        "dragon",
        "football",
        "password1",
    }
)


def password_strength(password: str) -> tuple[Level, float]:
    """A rough estimate of password strength: (level, estimated bits).

    Uses length times the size of the character pool. Real attackers use
    dictionaries, so this is an upper bound; treat it as guidance only.
    """
    if not password:
        return Level.BROKEN, 0.0
    if password.lower() in _COMMON_PASSWORDS or len(set(password)) == 1:
        return Level.BROKEN, 0.0
    pool = 0
    pool += 26 if any(c.islower() for c in password) else 0
    pool += 26 if any(c.isupper() for c in password) else 0
    pool += 10 if any(c.isdigit() for c in password) else 0
    pool += 33 if any(c.isascii() and not c.isalnum() for c in password) else 0
    pool += 100 if any(not c.isascii() for c in password) else 0
    bits = len(password) * math.log2(max(pool, 2))
    if bits < 28:
        return Level.BROKEN, bits
    if bits < 50:
        return Level.WEAK, bits
    if bits < 70:
        return Level.ACCEPTABLE, bits
    return Level.STRONG, bits


@dataclass(frozen=True)
class Entry:
    name: str
    level: Level
    offered: bool
    summary: str


CIPHER_RANKING = (
    Entry(
        "AES-256-GCM",
        Level.STRONG,
        True,
        "The default. AEAD: encrypts and detects tampering in one step. Hardware-accelerated "
        "on nearly every modern CPU. Its one rule is never reusing a nonce with the same key; "
        "CypherSuite picks a fresh random nonce and salt every time.",
    ),
    Entry(
        "ChaCha20-Poly1305",
        Level.STRONG,
        True,
        "AEAD stream cipher used by TLS 1.3 and WireGuard. Fast in software on devices "
        "without AES hardware.",
    ),
    Entry(
        "AES-CBC + HMAC-SHA256",
        Level.STRONG,
        True,
        "Classic block mode with a random IV and padding. Without a MAC it is vulnerable to "
        "padding-oracle attacks, which is why CypherSuite always adds HMAC.",
    ),
    Entry(
        "AES-CTR + HMAC-SHA256",
        Level.STRONG,
        True,
        "Turns AES into a stream cipher: no padding, and the output is the same size as the "
        "input. Reusing a nonce would reveal the XOR of two messages.",
    ),
    Entry(
        "AES-ECB",
        Level.BROKEN,
        True,
        "Each block is encrypted on its own, so repeated plaintext blocks give repeated "
        "ciphertext blocks (the famous 'ECB penguin'). Offered only for demonstration.",
    ),
    Entry(
        "Triple DES (3DES)",
        Level.WEAK,
        False,
        "64-bit blocks make it vulnerable to Sweet32 birthday attacks; NIST disallowed it "
        "for encryption after 2023.",
    ),
    Entry(
        "DES",
        Level.BROKEN,
        False,
        "56-bit key. The EFF's Deep Crack machine brute-forced it in 1998.",
    ),
    Entry("RC4", Level.BROKEN, False, "Biased keystream; prohibited in TLS by RFC 7465."),
)

KDF_RANKING = (
    Entry(
        "Argon2id",
        Level.STRONG,
        True,
        "Winner of the 2015 Password Hashing Competition (RFC 9106). Memory-hard, so "
        "attackers can't cheaply run millions of guesses in parallel on GPUs.",
    ),
    Entry(
        "scrypt",
        Level.STRONG,
        True,
        "Memory-hard KDF from 2009 (RFC 7914), used by many password managers and "
        "cryptocurrencies.",
    ),
    Entry(
        "PBKDF2-HMAC-SHA256",
        Level.ACCEPTABLE,
        True,
        "Widely supported (NIST-approved) but only CPU-hard, so it needs a very high "
        "iteration count to slow GPU attacks.",
    ),
)

GLOSSARY = (
    (
        "Plaintext / ciphertext",
        "The readable data before encryption, and the scrambled result after.",
    ),
    ("Key", "The secret number the cipher uses. CypherSuite derives it from your password."),
    (
        "KDF (key derivation function)",
        "Turns a password into a key, deliberately slowly, "
        "so each guess costs an attacker real time and memory.",
    ),
    (
        "Salt",
        "Random bytes mixed into the KDF so the same password gives a different key "
        "every time, defeating precomputed tables.",
    ),
    (
        "IV / nonce",
        "A random starting value for the cipher, so encrypting the same message "
        "twice gives different ciphertext.",
    ),
    (
        "Mode of operation",
        "How a block cipher like AES, which handles 16 bytes at a time, is applied to longer data.",
    ),
    (
        "AEAD",
        "Authenticated Encryption with Associated Data: encryption that also detects "
        "any change to the ciphertext or the header.",
    ),
    ("MAC / HMAC", "A keyed checksum. If anyone changes a single bit, verification fails."),
    (
        "Public / private key",
        "A key pair. The public key can be shared with anyone; only the private key decrypts "
        "(or signs).",
    ),
    (
        "X25519",
        "Diffie-Hellman key agreement on Curve25519. Two key pairs produce the same shared "
        "secret without sending it.",
    ),
    (
        "Envelope (hybrid) encryption",
        "A public-key step agrees on a random file key, and a fast symmetric cipher (AES-GCM) "
        "encrypts the data with it.",
    ),
    (
        "HKDF",
        "Turns a shared secret into a uniform key. Fast, because the input is already random.",
    ),
    (
        "Ed25519 signature",
        "Proves that the holder of a private key signed exactly this data.",
    ),
    (
        "Fingerprint",
        "A short hash of a public key. People compare it to make sure a key is the real one.",
    ),
    (
        "Raw key",
        "256 random bits used in place of a password. It cannot be guessed, so no slow KDF is "
        "needed.",
    ),
    (
        "Base64 / hex",
        "Ways to write binary ciphertext as plain text so it can be pasted into email or chat.",
    ),
)


def algorithm_display_order() -> tuple[CipherSpec, ...]:
    """Every cipher configuration the app offers, strongest first."""
    return (
        CipherSpec.aes(),
        CipherSpec.chacha20_poly1305(),
        CipherSpec(Algorithm.AES, Mode.CBC, 256),
        CipherSpec(Algorithm.AES, Mode.CTR, 256),
        CipherSpec(Algorithm.AES, Mode.ECB, 256),
    )
