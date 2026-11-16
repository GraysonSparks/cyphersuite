"""Ed25519 signatures for text and files.

A signature is a separate 102-byte blob (Base64 for text):

    "CYSG" || version (1) || signer's Ed25519 public key (32) || signature (64)

The signed message is a fixed context string plus the SHA-512 of the data, so a
file of any size is hashed in a stream and never loaded into memory. The context
string stops a CypherSuite signature from being valid for any other purpose.

A good signature proves only that the holder of *that* public key signed the data.
The user must still check the signer's fingerprint (see keys.fingerprint).
"""

from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import dataclass
from typing import BinaryIO

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .encoding import _from_base64, _from_hex
from .errors import DecryptionError, FormatError
from .keys import KEY_LEN, public_bytes

MAGIC = b"CYSG"
VERSION = 1
SIG_LEN = 64
CONTEXT = b"CypherSuite signature v1\x00"
_FIXED = struct.Struct(">4sB")
BLOB_LEN = _FIXED.size + KEY_LEN + SIG_LEN


@dataclass(frozen=True)
class Verified:
    signer: Ed25519PublicKey


def sign_stream(src: BinaryIO, key: Ed25519PrivateKey) -> bytes:
    message = CONTEXT + _digest(src)
    return _FIXED.pack(MAGIC, VERSION) + public_bytes(key.public_key()) + key.sign(message)


def sign(data: bytes, key: Ed25519PrivateKey) -> bytes:
    return sign_stream(io.BytesIO(data), key)


def verify_stream(
    src: BinaryIO, signature: bytes, expected: Ed25519PublicKey | None = None
) -> Verified:
    """Check `signature` over the data in `src`.

    If `expected` is given, the signature must also come from that key. Raises
    DecryptionError when the signature does not match.
    """
    blob = _unwrap(signature)
    signer = Ed25519PublicKey.from_public_bytes(blob[_FIXED.size : _FIXED.size + KEY_LEN])
    if expected is not None and public_bytes(expected) != public_bytes(signer):
        raise DecryptionError("This was signed by a different key than the one you expected.")
    try:
        signer.verify(blob[_FIXED.size + KEY_LEN :], CONTEXT + _digest(src))
    except InvalidSignature:
        raise DecryptionError(
            "The signature is not valid: the data or the signature changed."
        ) from None
    return Verified(signer)


def verify(data: bytes, signature: bytes, expected: Ed25519PublicKey | None = None) -> Verified:
    return verify_stream(io.BytesIO(data), signature, expected)


def _digest(src: BinaryIO) -> bytes:
    h = hashlib.sha512()
    while block := src.read(1 << 16):
        h.update(block)
    return h.digest()


def _unwrap(data: bytes) -> bytes:
    """Accept the raw blob, Base64 or hex, with any whitespace."""
    if data.startswith(MAGIC):
        blob = data
    else:
        compact = b"".join(data.split())
        blob = next(
            (d for d in (_from_hex(compact), _from_base64(compact)) if d and d.startswith(MAGIC)),
            b"",
        )
    if not blob.startswith(MAGIC):
        raise FormatError("This is not a CypherSuite signature.")
    if len(blob) != BLOB_LEN:
        raise FormatError("The signature has the wrong length.")
    _, version = _FIXED.unpack_from(blob)
    if version != VERSION:
        raise FormatError(f"Unsupported signature version {version}.")
    return blob
