"""Keys for format v2: X25519 (encryption), Ed25519 (signatures) and raw 256-bit keys.

Public keys and raw keys are short text strings that users can copy and paste:

    csx25519:<base64url>   an X25519 public key (others encrypt to it)
    csed25519:<base64url>  an Ed25519 public key (others verify with it)
    cskey:<base64url>      a raw 256-bit secret key (keep it secret)

A private key file holds the public key in the clear and the private key
encrypted with the Project 1 format (AES-256-GCM, Argon2id). See docs/FORMAT.md.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import struct
from dataclasses import dataclass
from enum import IntEnum

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding as _Enc
from cryptography.hazmat.primitives.serialization import (
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from . import suite
from .errors import DecryptionError, FormatError, SettingsError

KEY_LEN = 32
KEYFILE_MAGIC = b"CYSK"
KEYFILE_VERSION = 1


class KeyType(IntEnum):
    X25519 = 1
    ED25519 = 2

    @property
    def prefix(self) -> str:
        return {KeyType.X25519: "csx25519:", KeyType.ED25519: "csed25519:"}[self]

    @property
    def label(self) -> str:
        return {KeyType.X25519: "X25519 (encryption)", KeyType.ED25519: "Ed25519 (signing)"}[self]


RAW_KEY_PREFIX = "cskey:"

PublicKey = X25519PublicKey | Ed25519PublicKey
PrivateKey = X25519PrivateKey | Ed25519PrivateKey


@dataclass(frozen=True)
class RawKey:
    """A random 256-bit key that is used in place of a password."""

    key: bytes

    def __post_init__(self) -> None:
        if len(self.key) != KEY_LEN:
            raise SettingsError(f"A raw key must be exactly {KEY_LEN} bytes.")

    @classmethod
    def generate(cls) -> RawKey:
        return cls(os.urandom(KEY_LEN))

    def to_text(self) -> str:
        return RAW_KEY_PREFIX + _b64(self.key)

    @classmethod
    def from_text(cls, text: str) -> RawKey:
        body = _strip_prefix(text, RAW_KEY_PREFIX, "a raw key")
        return cls(_unb64(body, "raw key"))

    def __repr__(self) -> str:  # never print the secret by accident
        return "RawKey(<hidden>)"


# ---------------------------------------------------------------- key pairs


def generate(key_type: KeyType) -> PrivateKey:
    if key_type == KeyType.X25519:
        return X25519PrivateKey.generate()
    return Ed25519PrivateKey.generate()


def key_type_of(key: PublicKey | PrivateKey) -> KeyType:
    if isinstance(key, (X25519PublicKey, X25519PrivateKey)):
        return KeyType.X25519
    if isinstance(key, (Ed25519PublicKey, Ed25519PrivateKey)):
        return KeyType.ED25519
    raise SettingsError("Unsupported key type.")


def public_bytes(key: PublicKey) -> bytes:
    return key.public_bytes(_Enc.Raw, PublicFormat.Raw)


def private_bytes(key: PrivateKey) -> bytes:
    return key.private_bytes(_Enc.Raw, PrivateFormat.Raw, NoEncryption())


def public_key_to_text(key: PublicKey) -> str:
    return key_type_of(key).prefix + _b64(public_bytes(key))


def public_key_from_text(text: str) -> PublicKey:
    """Parse a csx25519:/csed25519: string. Raises FormatError on anything else."""
    text = "".join(text.split())
    for key_type in KeyType:
        if text.startswith(key_type.prefix):
            raw = _unb64(text[len(key_type.prefix) :], "public key")
            return _load_public(key_type, raw)
    raise FormatError("A public key starts with csx25519: or csed25519:.")


def fingerprint(key: PublicKey) -> str:
    """A short value that two people compare (by phone, in person) to check a public key.

    SHA-256 over the key type and the raw key, first 16 bytes, in groups of four hex digits.
    """
    digest = hashlib.sha256(bytes([key_type_of(key)]) + public_bytes(key)).hexdigest()[:32]
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


# ---------------------------------------------------------------- private key files

# magic, version, key type
_KEYFILE_FIXED = struct.Struct(">4sBB")


def save_private_key(
    key: PrivateKey, password: str, settings: suite.Settings = suite.RECOMMENDED
) -> bytes:
    """Serialize `key` with its private half encrypted under `password`."""
    key_type = key_type_of(key)
    encrypted = suite.encrypt(private_bytes(key), password, settings)
    return (
        _KEYFILE_FIXED.pack(KEYFILE_MAGIC, KEYFILE_VERSION, key_type)
        + public_bytes(key.public_key())
        + encrypted
    )


def read_key_file_public(data: bytes) -> PublicKey:
    """Read the public key from a private key file. No password is needed."""
    key_type, public_raw, _ = _split_keyfile(data)
    return _load_public(key_type, public_raw)


def load_private_key(data: bytes, password: str) -> PrivateKey:
    key_type, public_raw, encrypted = _split_keyfile(data)
    raw = suite.decrypt(encrypted, password).plaintext
    if len(raw) != KEY_LEN:
        raise FormatError("The key file is damaged.")
    key: PrivateKey = (
        X25519PrivateKey.from_private_bytes(raw)
        if key_type == KeyType.X25519
        else Ed25519PrivateKey.from_private_bytes(raw)
    )
    # The public key and type are outside the encryption, so check that they match.
    if public_bytes(key.public_key()) != public_raw:
        raise DecryptionError("The key file was changed: its public key does not match.")
    return key


def _split_keyfile(data: bytes) -> tuple[KeyType, bytes, bytes]:
    head = _KEYFILE_FIXED.size
    if len(data) < head + KEY_LEN or not data.startswith(KEYFILE_MAGIC):
        raise FormatError("This is not a CypherSuite private key file.")
    _, version, key_type = _KEYFILE_FIXED.unpack_from(data)
    if version != KEYFILE_VERSION:
        raise FormatError(f"Unsupported key file version {version}.")
    try:
        kt = KeyType(key_type)
    except ValueError:
        raise FormatError("The key file has an unknown key type.") from None
    return kt, data[head : head + KEY_LEN], data[head + KEY_LEN :]


# ---------------------------------------------------------------- helpers


def _load_public(key_type: KeyType, raw: bytes) -> PublicKey:
    if len(raw) != KEY_LEN:
        raise FormatError("A public key must be 32 bytes.")
    if key_type == KeyType.X25519:
        return X25519PublicKey.from_public_bytes(raw)
    return Ed25519PublicKey.from_public_bytes(raw)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str, what: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise FormatError(f"The {what} is not valid Base64.") from None


def _strip_prefix(text: str, prefix: str, what: str) -> str:
    text = "".join(text.split())
    if not text.startswith(prefix):
        raise FormatError(f"{what.capitalize()} starts with {prefix}")
    return text[len(prefix) :]
