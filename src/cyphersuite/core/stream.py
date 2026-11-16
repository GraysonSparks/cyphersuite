"""Format v2: streaming AES-256-GCM with a password, a raw key or an X25519 public key.

The data is cut into chunks (64 KiB by default). Each chunk is sealed on its own
with AES-256-GCM, so a file never has to fit in memory. The chunk nonce is

    11-byte big-endian chunk counter || 1-byte "last chunk" flag

which is the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár, CRYPTO 2015),
the same one that age and Tink use. Because of the counter, chunks cannot be
reordered, dropped or repeated. Because of the last-chunk flag, the stream cannot
be cut short at a chunk boundary. Every chunk also has the whole header as
associated data, so no header field can be changed.

Each stream has a new random 32-byte salt, so each stream has a new file key, and
a counter nonce is never used twice under one key. See docs/FORMAT.md.
"""

from __future__ import annotations

import io
import os
import struct
import tempfile
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .container import MAGIC, MAX_SALT_LEN, MIN_SALT_LEN, SALT_LEN
from .errors import DecryptionError, FormatError, SettingsError
from .kdf import Kdf, KdfParams, derive
from .keys import KEY_LEN, RawKey, public_bytes

VERSION = 2
TAG_LEN = 16
STREAM_SALT_LEN = 32
DEFAULT_CHUNK_LOG2 = 16  # 64 KiB
CHUNK_LOG2_RANGE = (10, 20)  # 1 KiB to 1 MiB; the upper bound limits memory on decryption
COUNTER_LEN = 11
MAX_CHUNKS = 1 << (8 * COUNTER_LEN)

# The Argon2id settings from Project 1 Simple mode.
DEFAULT_KDF = KdfParams.argon2id()

_INFO = b"CypherSuite v2 file key"

# magic, version, key source, log2(chunk size), stream salt
_FIXED = struct.Struct(f">4sBBB{STREAM_SALT_LEN}s")
# kdf, p1, p2, p3, salt length
_PASSWORD = struct.Struct(">BIIIB")


class KeySource(IntEnum):
    PASSWORD = 1
    RAW_KEY = 2
    X25519 = 3

    @property
    def label(self) -> str:
        return {
            KeySource.PASSWORD: "Password",
            KeySource.RAW_KEY: "Raw 256-bit key",
            KeySource.X25519: "Public key (X25519)",
        }[self]


Recipient = str | RawKey | X25519PublicKey
"""What to encrypt to: a password, a raw key or someone's X25519 public key."""

Secret = str | RawKey | X25519PrivateKey
"""What decrypts: the password, the raw key or the recipient's X25519 private key."""


@dataclass(frozen=True)
class StreamHeader:
    source: KeySource
    chunk_log2: int
    stream_salt: bytes
    kdf: KdfParams | None = None  # PASSWORD only
    kdf_salt: bytes = b""  # PASSWORD only
    ephemeral: bytes = b""  # X25519 only: the sender's one-time public key

    @property
    def chunk_size(self) -> int:
        return 1 << self.chunk_log2

    def pack(self) -> bytes:
        out = _FIXED.pack(MAGIC, VERSION, self.source, self.chunk_log2, self.stream_salt)
        if self.source == KeySource.PASSWORD:
            k = self.kdf
            if k is None:
                raise SettingsError("A password header needs KDF settings.")
            out += _PASSWORD.pack(k.kdf, k.p1, k.p2, k.p3, len(self.kdf_salt)) + self.kdf_salt
        elif self.source == KeySource.X25519:
            out += self.ephemeral
        return out


# ---------------------------------------------------------------- public API


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    to: Recipient,
    *,
    kdf: KdfParams = DEFAULT_KDF,
    chunk_log2: int = DEFAULT_CHUNK_LOG2,
) -> StreamHeader:
    """Read plaintext from `src` until EOF and write format v2 output to `dst`."""
    _check_chunk_log2(chunk_log2)
    header, ikm, context = _new_header(to, kdf, chunk_log2)
    header_bytes = header.pack()
    aead = AESGCM(_file_key(ikm, header.stream_salt, context))
    dst.write(header_bytes)

    size = header.chunk_size
    chunk = _read_exact(src, size)
    counter = 0
    while True:
        nxt = _read_exact(src, size) if len(chunk) == size else b""
        last = not nxt
        dst.write(aead.encrypt(_nonce(counter, last), chunk, header_bytes))
        if last:
            return header
        counter += 1
        if counter >= MAX_CHUNKS:  # pragma: no cover - would need about 2^104 bytes
            raise SettingsError("The input is too large.")
        chunk = nxt


def decrypt_stream(src: BinaryIO, dst: BinaryIO, secret: Secret) -> StreamHeader:
    """Decrypt format v2 from `src` to `dst`.

    Each chunk is authenticated before it is written. A cut-off stream is only
    detected at the end, so some plaintext can already be in `dst` when this raises.
    Use `decrypt_file`, which writes to a temporary file, when that matters.
    """
    header, header_bytes = read_header(src)
    ikm, context = _recover_ikm(header, secret)
    aead = AESGCM(_file_key(ikm, header.stream_salt, context))

    size = header.chunk_size + TAG_LEN
    chunk = _read_exact(src, size)
    if len(chunk) < TAG_LEN:
        raise FormatError("The data is truncated.")
    counter = 0
    while True:
        nxt = _read_exact(src, size) if len(chunk) == size else b""
        last = not nxt
        try:
            dst.write(aead.decrypt(_nonce(counter, last), chunk, header_bytes))
        except InvalidTag:
            raise DecryptionError(_failed_message(header.source)) from None
        if last:
            if src.read(1):  # pragma: no cover - unreachable: nxt was empty at EOF
                raise DecryptionError(_failed_message(header.source))
            return header
        counter += 1
        chunk = nxt


def encrypt_bytes(plaintext: bytes, to: Recipient, **kwargs) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(plaintext), out, to, **kwargs)
    return out.getvalue()


def decrypt_bytes(blob: bytes, secret: Secret) -> bytes:
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), out, secret)
    return out.getvalue()


def encrypt_file(src_path: Path | str, dst_path: Path | str, to: Recipient, **kwargs) -> None:
    with open(src_path, "rb") as src:
        _atomic_write(dst_path, lambda dst: encrypt_stream(src, dst, to, **kwargs))


def decrypt_file(src_path: Path | str, dst_path: Path | str, secret: Secret) -> StreamHeader:
    """Decrypt to `dst_path`. On any failure, no output file is left behind."""
    with open(src_path, "rb") as src:
        return _atomic_write(dst_path, lambda dst: decrypt_stream(src, dst, secret))


def is_v2(blob: bytes) -> bool:
    return len(blob) > len(MAGIC) and blob.startswith(MAGIC) and blob[len(MAGIC)] == VERSION


def read_header(src: BinaryIO) -> tuple[StreamHeader, bytes]:
    """Parse a v2 header from the start of `src`. Returns (header, its exact bytes)."""
    fixed = _read_exact(src, _FIXED.size)
    if len(fixed) < len(MAGIC) + 1 or not fixed.startswith(MAGIC):
        raise FormatError("This is not CypherSuite output (the CYSU signature is missing).")
    if len(fixed) < _FIXED.size:
        raise FormatError("The data is truncated.")
    _, version, source, chunk_log2, stream_salt = _FIXED.unpack(fixed)
    if version != VERSION:
        raise FormatError(f"Expected format v2, found v{version}.")
    try:
        source = KeySource(source)
        _check_chunk_log2(chunk_log2)
    except (ValueError, SettingsError) as exc:
        raise FormatError(f"The header contains invalid settings: {exc}") from exc

    raw = fixed
    if source == KeySource.PASSWORD:
        fields = _read_exact(src, _PASSWORD.size)
        if len(fields) < _PASSWORD.size:
            raise FormatError("The data is truncated.")
        kdf_id, p1, p2, p3, salt_len = _PASSWORD.unpack(fields)
        try:
            params = KdfParams(Kdf(kdf_id), p1, p2, p3)
            params.validate()  # refuse absurd costs before any work is done
        except (ValueError, SettingsError) as exc:
            raise FormatError(f"The header contains invalid settings: {exc}") from exc
        if not MIN_SALT_LEN <= salt_len <= MAX_SALT_LEN:
            raise FormatError("The header has an invalid salt length.")
        kdf_salt = _read_exact(src, salt_len)
        if len(kdf_salt) < salt_len:
            raise FormatError("The data is truncated.")
        raw += fields + kdf_salt
        header = StreamHeader(source, chunk_log2, stream_salt, kdf=params, kdf_salt=kdf_salt)
    elif source == KeySource.X25519:
        ephemeral = _read_exact(src, KEY_LEN)
        if len(ephemeral) < KEY_LEN:
            raise FormatError("The data is truncated.")
        raw += ephemeral
        header = StreamHeader(source, chunk_log2, stream_salt, ephemeral=ephemeral)
    else:
        header = StreamHeader(source, chunk_log2, stream_salt)
    return header, raw


def inspect(blob: bytes) -> StreamHeader:
    return read_header(io.BytesIO(blob))[0]


# ---------------------------------------------------------------- key schedule


def _new_header(
    to: Recipient, kdf: KdfParams, chunk_log2: int
) -> tuple[StreamHeader, bytes, bytes]:
    """Make a header for `to`. Returns (header, input key material, HKDF context)."""
    stream_salt = os.urandom(STREAM_SALT_LEN)
    if isinstance(to, str):
        if not to:
            raise SettingsError("Enter a password.")
        kdf.validate()
        kdf_salt = os.urandom(SALT_LEN)
        header = StreamHeader(
            KeySource.PASSWORD, chunk_log2, stream_salt, kdf=kdf, kdf_salt=kdf_salt
        )
        return header, derive(to, kdf_salt, kdf, KEY_LEN), b""
    if isinstance(to, RawKey):
        return StreamHeader(KeySource.RAW_KEY, chunk_log2, stream_salt), to.key, b""
    if isinstance(to, X25519PublicKey):
        # Ephemeral-static Diffie-Hellman: a new key pair for every message, so the
        # sender needs no key of their own and two messages never share a secret.
        ephemeral = X25519PrivateKey.generate()
        eph_pub = public_bytes(ephemeral.public_key())
        shared = _exchange(ephemeral, to)
        header = StreamHeader(KeySource.X25519, chunk_log2, stream_salt, ephemeral=eph_pub)
        return header, shared, eph_pub + public_bytes(to)
    raise SettingsError("Encrypt to a password, a raw key or an X25519 public key.")


def _recover_ikm(header: StreamHeader, secret: Secret) -> tuple[bytes, bytes]:
    source = header.source
    if source == KeySource.PASSWORD:
        if not isinstance(secret, str):
            raise SettingsError("This was encrypted with a password. Enter the password.")
        if not secret:
            raise SettingsError("Enter the password used to encrypt this.")
        if header.kdf is None:  # pragma: no cover - read_header always sets it
            raise FormatError("The header has no KDF settings.")
        return derive(secret, header.kdf_salt, header.kdf, KEY_LEN), b""
    if source == KeySource.RAW_KEY:
        if not isinstance(secret, RawKey):
            raise SettingsError("This was encrypted with a raw key. Enter the cskey: key.")
        return secret.key, b""
    if not isinstance(secret, X25519PrivateKey):
        raise SettingsError("This was encrypted to a public key. Open your private key file.")
    peer = X25519PublicKey.from_public_bytes(header.ephemeral)
    shared = _exchange(secret, peer)
    return shared, header.ephemeral + public_bytes(secret.public_key())


def _exchange(private: X25519PrivateKey, public: X25519PublicKey) -> bytes:
    try:
        return private.exchange(public)
    except ValueError:
        # An all-zero shared secret: the peer key is a low-order point.
        raise DecryptionError("The public key is invalid.") from None


def _file_key(ikm: bytes, stream_salt: bytes, context: bytes) -> bytes:
    # For X25519, both public keys go into `info`, as RFC 9180 (HPKE) and age do.
    hkdf = HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=stream_salt, info=_INFO + context)
    return hkdf.derive(ikm)


# ---------------------------------------------------------------- helpers


def _nonce(counter: int, last: bool) -> bytes:
    return counter.to_bytes(COUNTER_LEN, "big") + (b"\x01" if last else b"\x00")


def _check_chunk_log2(value: int) -> None:
    low, high = CHUNK_LOG2_RANGE
    if not low <= value <= high:
        raise SettingsError(f"log2(chunk size) must be between {low} and {high}.")


def _read_exact(src: BinaryIO, n: int) -> bytes:
    """Read up to n bytes, looping over short reads. Returns fewer only at EOF."""
    parts = []
    remaining = n
    while remaining:
        part = src.read(remaining)
        if not part:
            break
        parts.append(part)
        remaining -= len(part)
    return b"".join(parts)


def _atomic_write(dst_path: Path | str, write):
    dst_path = Path(dst_path)
    fd, tmp = tempfile.mkstemp(prefix=".cyphersuite-", dir=dst_path.parent)
    try:
        with os.fdopen(fd, "wb") as dst:
            result = write(dst)
        os.replace(tmp, dst_path)
        return result
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _failed_message(source: KeySource) -> str:
    what = {
        KeySource.PASSWORD: "Wrong password",
        KeySource.RAW_KEY: "Wrong key",
        KeySource.X25519: "Wrong private key",
    }[source]
    return f"{what}, or the encrypted data was changed, reordered or cut short."
