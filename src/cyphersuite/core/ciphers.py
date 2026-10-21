"""Symmetric ciphers and modes of operation, built on the `cryptography` library."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from .errors import SettingsError

AEAD_TAG_LEN = 16


class Algorithm(IntEnum):
    AES = 1
    CHACHA20_POLY1305 = 2

    @property
    def label(self) -> str:
        return {Algorithm.AES: "AES", Algorithm.CHACHA20_POLY1305: "ChaCha20-Poly1305"}[self]


class Mode(IntEnum):
    NONE = 0  # the algorithm has its mode built in (ChaCha20-Poly1305)
    GCM = 1
    CBC = 2
    CTR = 3
    ECB = 4


AES_MODES = (Mode.GCM, Mode.CBC, Mode.CTR, Mode.ECB)
AES_KEY_BITS = (128, 192, 256)


@dataclass(frozen=True)
class CipherSpec:
    algorithm: Algorithm
    mode: Mode
    key_bits: int

    @classmethod
    def aes(cls, mode: Mode = Mode.GCM, key_bits: int = 256) -> CipherSpec:
        return cls(Algorithm.AES, mode, key_bits)

    @classmethod
    def chacha20_poly1305(cls) -> CipherSpec:
        return cls(Algorithm.CHACHA20_POLY1305, Mode.NONE, 256)

    @property
    def key_len(self) -> int:
        return self.key_bits // 8

    @property
    def nonce_len(self) -> int:
        """Length of the random IV/nonce stored in the header."""
        if self.algorithm == Algorithm.CHACHA20_POLY1305 or self.mode == Mode.GCM:
            return 12  # 96-bit nonces are the standard for GCM and ChaCha20-Poly1305
        if self.mode in (Mode.CBC, Mode.CTR):
            return 16  # one AES block
        return 0  # ECB uses no IV, which is part of why it is insecure

    @property
    def is_aead(self) -> bool:
        """True when the cipher authenticates the data itself (no separate MAC needed)."""
        return self.algorithm == Algorithm.CHACHA20_POLY1305 or self.mode == Mode.GCM

    @property
    def label(self) -> str:
        if self.algorithm == Algorithm.CHACHA20_POLY1305:
            return "ChaCha20-Poly1305"
        name = f"AES-{self.key_bits}-{self.mode.name}"
        return name if self.is_aead else f"{name} + HMAC-SHA256"

    def validate(self) -> None:
        if self.algorithm == Algorithm.AES:
            if self.mode not in AES_MODES:
                raise SettingsError("AES needs a mode of operation (GCM, CBC, CTR or ECB).")
            if self.key_bits not in AES_KEY_BITS:
                raise SettingsError("AES keys are 128, 192 or 256 bits.")
        elif self.algorithm == Algorithm.CHACHA20_POLY1305:
            if self.mode != Mode.NONE or self.key_bits != 256:
                raise SettingsError("ChaCha20-Poly1305 has a fixed mode and a 256-bit key.")
        else:  # pragma: no cover
            raise SettingsError(f"Unknown algorithm {self.algorithm!r}.")


def seal(spec: CipherSpec, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt. For AEAD ciphers the 16-byte tag (covering `aad`) is appended.

    Non-AEAD modes ignore `aad`; the caller must add a MAC.
    """
    if spec.algorithm == Algorithm.CHACHA20_POLY1305:
        return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    if spec.mode == Mode.GCM:
        return AESGCM(key).encrypt(nonce, plaintext, aad)
    if _needs_padding(spec):
        padder = padding.PKCS7(128).padder()
        plaintext = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), _block_mode(spec, nonce)).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def unseal(spec: CipherSpec, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt. Raises cryptography's InvalidTag if an AEAD tag does not verify."""
    if spec.algorithm == Algorithm.CHACHA20_POLY1305:
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    if spec.mode == Mode.GCM:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    decryptor = Cipher(algorithms.AES(key), _block_mode(spec, nonce)).decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    if _needs_padding(spec):
        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(plaintext) + unpadder.finalize()
    return plaintext


def _needs_padding(spec: CipherSpec) -> bool:
    return spec.mode in (Mode.CBC, Mode.ECB)


def _block_mode(spec: CipherSpec, nonce: bytes) -> modes.Mode:
    if spec.mode == Mode.CBC:
        return modes.CBC(nonce)
    if spec.mode == Mode.CTR:
        return modes.CTR(nonce)
    return modes.ECB()  # noqa: S305 - offered on purpose so users can see why it is broken
