"""Password-based key derivation: PBKDF2, scrypt and Argon2id.

A KDF turns a human password plus a random salt into a uniformly random key.
Its cost parameters make every password guess expensive for an attacker.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import IntEnum

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .errors import SettingsError

# Upper bounds protect decryption from a hostile blob that asks for absurd cost.
PBKDF2_MIN_ITERATIONS = 1_000
PBKDF2_MAX_ITERATIONS = 10_000_000
SCRYPT_LOG2_N_RANGE = (10, 22)
SCRYPT_R_RANGE = (1, 32)
SCRYPT_P_RANGE = (1, 16)
SCRYPT_MAX_MEMORY = 1 << 30  # 1 GiB
ARGON2_TIME_RANGE = (1, 20)
ARGON2_PARALLELISM_RANGE = (1, 16)
ARGON2_MAX_MEMORY_KIB = 2 * 1024 * 1024  # 2 GiB


class Kdf(IntEnum):
    PBKDF2_SHA256 = 1
    SCRYPT = 2
    ARGON2ID = 3

    @property
    def label(self) -> str:
        return {
            Kdf.PBKDF2_SHA256: "PBKDF2-HMAC-SHA256",
            Kdf.SCRYPT: "scrypt",
            Kdf.ARGON2ID: "Argon2id",
        }[self]


@dataclass(frozen=True)
class KdfParams:
    """A KDF plus up to three cost parameters, stored as-is in the header.

    PBKDF2:   p1 = iterations
    scrypt:   p1 = log2(N), p2 = r (block size), p3 = p (parallelism)
    Argon2id: p1 = time cost (passes), p2 = memory in KiB, p3 = parallelism
    """

    kdf: Kdf
    p1: int
    p2: int = 0
    p3: int = 0

    @classmethod
    def pbkdf2(cls, iterations: int = 600_000) -> KdfParams:
        return cls(Kdf.PBKDF2_SHA256, iterations)

    @classmethod
    def scrypt(cls, log2_n: int = 17, r: int = 8, p: int = 1) -> KdfParams:
        return cls(Kdf.SCRYPT, log2_n, r, p)

    @classmethod
    def argon2id(
        cls, time_cost: int = 3, memory_kib: int = 64 * 1024, parallelism: int = 4
    ) -> KdfParams:
        return cls(Kdf.ARGON2ID, time_cost, memory_kib, parallelism)

    @property
    def memory_bytes(self) -> int:
        """Approximate RAM one derivation needs (0 for PBKDF2)."""
        if self.kdf == Kdf.SCRYPT:
            return 128 * self.p2 * (1 << self.p1)
        if self.kdf == Kdf.ARGON2ID:
            return self.p2 * 1024
        return 0

    @property
    def label(self) -> str:
        if self.kdf == Kdf.PBKDF2_SHA256:
            return f"PBKDF2-HMAC-SHA256 · {self.p1:,} iterations"
        if self.kdf == Kdf.SCRYPT:
            return f"scrypt · N=2^{self.p1}, r={self.p2}, p={self.p3}"
        return f"Argon2id · t={self.p1}, {_mib(self.p2 * 1024)}, p={self.p3}"

    def validate(self) -> None:
        if self.kdf == Kdf.PBKDF2_SHA256:
            _check("PBKDF2 iterations", self.p1, PBKDF2_MIN_ITERATIONS, PBKDF2_MAX_ITERATIONS)
            if self.p2 or self.p3:
                raise SettingsError("PBKDF2 takes only an iteration count.")
        elif self.kdf == Kdf.SCRYPT:
            _check("scrypt log2(N)", self.p1, *SCRYPT_LOG2_N_RANGE)
            _check("scrypt r", self.p2, *SCRYPT_R_RANGE)
            _check("scrypt p", self.p3, *SCRYPT_P_RANGE)
            if self.memory_bytes > SCRYPT_MAX_MEMORY:
                raise SettingsError(
                    f"scrypt would need {_mib(self.memory_bytes)} of RAM; the limit is "
                    f"{_mib(SCRYPT_MAX_MEMORY)}. Lower N or r."
                )
        elif self.kdf == Kdf.ARGON2ID:
            _check("Argon2 time cost", self.p1, *ARGON2_TIME_RANGE)
            _check("Argon2 parallelism", self.p3, *ARGON2_PARALLELISM_RANGE)
            _check("Argon2 memory (KiB)", self.p2, 8 * self.p3, ARGON2_MAX_MEMORY_KIB)
        else:  # pragma: no cover - IntEnum makes this unreachable
            raise SettingsError(f"Unknown KDF {self.kdf!r}.")


def derive(password: str, salt: bytes, params: KdfParams, length: int) -> bytes:
    """Derive `length` key bytes from `password` and `salt`."""
    params.validate()
    secret = password.encode("utf-8")
    if params.kdf == Kdf.PBKDF2_SHA256:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt, iterations=params.p1)
        return kdf.derive(secret)
    if params.kdf == Kdf.SCRYPT:
        maxmem = min(2**31 - 1, 2 * params.memory_bytes + (1 << 20))
        return hashlib.scrypt(
            secret,
            salt=salt,
            n=1 << params.p1,
            r=params.p2,
            p=params.p3,
            maxmem=maxmem,
            dklen=length,
        )
    return hash_secret_raw(
        secret,
        salt,
        time_cost=params.p1,
        memory_cost=params.p2,
        parallelism=params.p3,
        hash_len=length,
        type=Type.ID,
    )


def _check(name: str, value: int, low: int, high: int) -> None:
    if not low <= value <= high:
        raise SettingsError(f"{name} must be between {low:,} and {high:,} (got {value:,}).")


def _mib(n_bytes: int) -> str:
    mib = n_bytes / (1024 * 1024)
    return f"{mib:,.0f} MiB" if mib >= 1 else f"{n_bytes // 1024} KiB"
