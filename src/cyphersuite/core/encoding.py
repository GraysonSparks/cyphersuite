"""Output encodings. Ciphertext is binary; Base64 and hex make it copy-pasteable."""

from __future__ import annotations

import base64
import binascii
from enum import Enum

from .container import MAGIC
from .errors import FormatError


class Encoding(str, Enum):
    BASE64 = "base64"
    HEX = "hex"
    RAW = "raw"

    @property
    def label(self) -> str:
        return {"base64": "Base64", "hex": "Hex", "raw": "Raw binary"}[self.value]


def wrap(blob: bytes, encoding: Encoding) -> bytes:
    if encoding == Encoding.BASE64:
        return base64.b64encode(blob)
    if encoding == Encoding.HEX:
        return blob.hex().encode("ascii")
    return blob


def unwrap(data: bytes) -> bytes:
    """Turn raw, Base64 or hex input back into the binary blob, detecting which it is.

    Whitespace and line breaks are ignored, so text mangled by email or chat
    still works. Detection is reliable because a real blob always starts with
    the CYSU signature once decoded.
    """
    if data.startswith(MAGIC):
        return data
    compact = b"".join(data.split())
    for decode in (_from_hex, _from_base64):
        decoded = decode(compact)
        if decoded is not None and decoded.startswith(MAGIC):
            return decoded
    raise FormatError(
        "This doesn't look like CypherSuite output. Paste the whole encrypted text, "
        "exactly as it was produced."
    )


def _from_hex(data: bytes) -> bytes | None:
    try:
        return bytes.fromhex(data.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return None


def _from_base64(data: bytes) -> bytes | None:
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        return None
