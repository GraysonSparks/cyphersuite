"""The binary header stored in front of every ciphertext. See docs/FORMAT.md.

The header records every setting needed to decrypt, so the user only has to
remember the password. The whole header is authenticated (AEAD associated
data, or covered by the HMAC), so changing any setting makes decryption fail.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .ciphers import Algorithm, CipherSpec, Mode
from .errors import FormatError, SettingsError
from .kdf import Kdf, KdfParams

MAGIC = b"CYSU"
VERSION = 1
SALT_LEN = 16
MIN_SALT_LEN = 16
MAX_SALT_LEN = 64

# magic, version, algorithm, mode, key bits, kdf, kdf p1, p2, p3, salt length
_FIXED = struct.Struct(">4sBBBHBIIIB")


@dataclass(frozen=True)
class Header:
    cipher: CipherSpec
    kdf: KdfParams
    salt: bytes
    nonce: bytes

    def pack(self) -> bytes:
        fixed = _FIXED.pack(
            MAGIC,
            VERSION,
            self.cipher.algorithm,
            self.cipher.mode,
            self.cipher.key_bits,
            self.kdf.kdf,
            self.kdf.p1,
            self.kdf.p2,
            self.kdf.p3,
            len(self.salt),
        )
        return fixed + self.salt + bytes([len(self.nonce)]) + self.nonce


def parse(blob: bytes) -> tuple[Header, int]:
    """Parse the header at the start of `blob`. Returns (header, header length)."""
    if len(blob) < _FIXED.size or not blob.startswith(MAGIC):
        raise FormatError("This is not CypherSuite output (the CYSU signature is missing).")
    magic, version, alg, mode, key_bits, kdf, p1, p2, p3, salt_len = _FIXED.unpack_from(blob)
    if version == 2:
        raise FormatError(
            "This uses format v2 (a public key, a raw key or a streamed file). "
            "Decrypt it with cyphersuite.core.stream."
        )
    if version != VERSION:
        raise FormatError(
            f"This was made by a newer CypherSuite (format v{version}). Please update."
        )
    try:
        cipher = CipherSpec(Algorithm(alg), Mode(mode), key_bits)
        params = KdfParams(Kdf(kdf), p1, p2, p3)
        cipher.validate()
        params.validate()
    except (ValueError, SettingsError) as exc:
        raise FormatError(f"The header contains invalid settings: {exc}") from exc
    if not MIN_SALT_LEN <= salt_len <= MAX_SALT_LEN:
        raise FormatError("The header has an invalid salt length.")

    offset = _FIXED.size
    salt = blob[offset : offset + salt_len]
    offset += salt_len
    if len(blob) < offset + 1:
        raise FormatError("The data is truncated.")
    nonce_len = blob[offset]
    offset += 1
    if nonce_len != cipher.nonce_len:
        raise FormatError("The header's IV/nonce length does not match its cipher.")
    nonce = blob[offset : offset + nonce_len]
    offset += nonce_len
    if len(salt) != salt_len or len(nonce) != nonce_len:
        raise FormatError("The data is truncated.")
    return Header(cipher, params, salt, nonce), offset
