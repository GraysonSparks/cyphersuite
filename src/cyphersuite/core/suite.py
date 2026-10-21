"""High-level encrypt/decrypt. This is the API the GUI (and tests) use.

Layout of the output (before Base64/hex encoding):

    header || ciphertext || tag

* AEAD ciphers (AES-GCM, ChaCha20-Poly1305): the header is the associated
  data and `tag` is the cipher's 16-byte authentication tag.
* Other modes (CBC, CTR, ECB): the KDF output is split into an encryption key
  and an HMAC key, and `tag` is HMAC-SHA256(header || ciphertext)
  (encrypt-then-MAC). Without this, CBC would be open to padding-oracle attacks
  and CTR ciphertext could be bit-flipped undetected.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac

from .ciphers import AEAD_TAG_LEN, CipherSpec, seal, unseal
from .container import SALT_LEN, Header, parse
from .encoding import unwrap
from .errors import DecryptionError, FormatError, SettingsError
from .kdf import KdfParams, derive

MAC_KEY_LEN = 32
MAC_LEN = 32


@dataclass(frozen=True)
class Settings:
    cipher: CipherSpec
    kdf: KdfParams

    def validate(self) -> None:
        self.cipher.validate()
        self.kdf.validate()


# Simple mode uses these. AES-256-GCM plus Argon2id with the RFC 9106 settings
# for memory-constrained environments (3 passes, 64 MiB, 4 lanes).
RECOMMENDED = Settings(CipherSpec.aes(), KdfParams.argon2id())


@dataclass(frozen=True)
class Decrypted:
    plaintext: bytes
    header: Header


def encrypt(plaintext: bytes, password: str, settings: Settings = RECOMMENDED) -> bytes:
    """Encrypt `plaintext` under `password`. Returns the binary blob (header included)."""
    if not password:
        raise SettingsError("Enter a password.")
    settings.validate()
    spec = settings.cipher
    # A fresh random salt and nonce every time: the same message and password
    # never produce the same output, and nonces are never reused under one key.
    header = Header(spec, settings.kdf, os.urandom(SALT_LEN), os.urandom(spec.nonce_len))
    header_bytes = header.pack()
    enc_key, mac_key = _derive_keys(password, header)
    ciphertext = seal(spec, enc_key, header.nonce, plaintext, aad=header_bytes)
    if spec.is_aead:
        return header_bytes + ciphertext
    return header_bytes + ciphertext + _mac(mac_key, header_bytes + ciphertext)


def decrypt(data: bytes, password: str) -> Decrypted:
    """Decrypt CypherSuite output in any encoding (raw, Base64 or hex)."""
    if not password:
        raise SettingsError("Enter the password used to encrypt this.")
    blob = unwrap(data)
    header, header_len = parse(blob)
    spec = header.cipher
    tag_len = AEAD_TAG_LEN if spec.is_aead else MAC_LEN
    if len(blob) < header_len + tag_len:
        raise FormatError("The data is truncated.")

    enc_key, mac_key = _derive_keys(password, header)
    header_bytes = blob[:header_len]
    if spec.is_aead:
        try:
            plaintext = unseal(spec, enc_key, header.nonce, blob[header_len:], aad=header_bytes)
        except InvalidTag:
            raise DecryptionError(_FAILED_MESSAGE) from None
        return Decrypted(plaintext, header)

    ciphertext, tag = blob[header_len:-MAC_LEN], blob[-MAC_LEN:]
    verifier = hmac.HMAC(mac_key, hashes.SHA256())
    verifier.update(header_bytes + ciphertext)
    try:
        verifier.verify(tag)  # constant-time comparison
    except InvalidSignature:
        raise DecryptionError(_FAILED_MESSAGE) from None
    try:
        plaintext = unseal(spec, enc_key, header.nonce, ciphertext, aad=b"")
    except ValueError as exc:  # bad padding/length; unreachable unless our own output was bad
        raise FormatError("The ciphertext is malformed.") from exc
    return Decrypted(plaintext, header)


def inspect(data: bytes) -> Header:
    """Read the settings out of an encrypted blob without decrypting it."""
    return parse(unwrap(data))[0]


_FAILED_MESSAGE = "Wrong password, or the encrypted data was changed or damaged."


def _derive_keys(password: str, header: Header) -> tuple[bytes, bytes]:
    spec = header.cipher
    mac_len = 0 if spec.is_aead else MAC_KEY_LEN
    material = derive(password, header.salt, header.kdf, spec.key_len + mac_len)
    return material[: spec.key_len], material[spec.key_len :]


def _mac(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()
