import itertools
import struct

import pytest

from cyphersuite.core import (
    RECOMMENDED,
    CipherSpec,
    DecryptionError,
    Encoding,
    FormatError,
    KdfParams,
    Mode,
    Settings,
    SettingsError,
    decrypt,
    encrypt,
    inspect,
    unwrap,
    wrap,
)
from cyphersuite.core.catalog import algorithm_display_order
from cyphersuite.core.container import MAGIC, parse

# Cheap KDF costs keep the test suite fast; the real defaults are exercised separately.
FAST_KDFS = (
    KdfParams.pbkdf2(1_000),
    KdfParams.scrypt(10, 8, 1),
    KdfParams.argon2id(1, 64, 1),
)
CIPHERS = (
    *algorithm_display_order(),
    CipherSpec.aes(Mode.GCM, 128),
    CipherSpec.aes(Mode.CBC, 192),
    CipherSpec.aes(Mode.CTR, 128),
)
ALL_SETTINGS = [Settings(c, k) for c, k in itertools.product(CIPHERS, FAST_KDFS)]
FAST = Settings(CipherSpec.aes(), FAST_KDFS[2])
MESSAGES = (b"", b"a", b"exactly 16 bytes", b"hello \xf0\x9f\x94\x92 " * 100, bytes(range(256)))


def ids(settings: Settings) -> str:
    return f"{settings.cipher.label}|{settings.kdf.kdf.name}"


@pytest.mark.parametrize("settings", ALL_SETTINGS, ids=ids)
@pytest.mark.parametrize("message", MESSAGES, ids=lambda m: f"{len(m)}B")
def test_round_trip(settings, message):
    blob = encrypt(message, "correct horse battery staple", settings)
    result = decrypt(blob, "correct horse battery staple")
    assert result.plaintext == message
    assert result.header.cipher == settings.cipher
    assert result.header.kdf == settings.kdf


@pytest.mark.parametrize("settings", ALL_SETTINGS, ids=ids)
def test_wrong_password_fails(settings):
    blob = encrypt(b"secret", "right", settings)
    with pytest.raises(DecryptionError):
        decrypt(blob, "wrong")


@pytest.mark.parametrize("settings", ALL_SETTINGS, ids=ids)
def test_every_byte_is_tamper_evident(settings):
    blob = encrypt(b"attack at dawn!!" * 3, "pw", settings)
    for i in range(len(blob)):
        tampered = bytearray(blob)
        tampered[i] ^= 0x01
        with pytest.raises((DecryptionError, FormatError, SettingsError)):
            decrypt(bytes(tampered), "pw")


def test_recommended_defaults_round_trip():
    blob = encrypt(b"hi", "pw")
    header = inspect(blob)
    assert header.cipher == RECOMMENDED.cipher
    assert header.kdf == RECOMMENDED.kdf
    assert decrypt(blob, "pw").plaintext == b"hi"


def test_salt_and_nonce_are_fresh_every_time():
    a, b = encrypt(b"same", "pw", FAST), encrypt(b"same", "pw", FAST)
    assert a != b
    assert inspect(a).salt != inspect(b).salt
    assert inspect(a).nonce != inspect(b).nonce


def test_empty_password_rejected():
    with pytest.raises(SettingsError):
        encrypt(b"x", "", FAST)
    with pytest.raises(SettingsError):
        decrypt(encrypt(b"x", "pw", FAST), "")


@pytest.mark.parametrize("encoding", list(Encoding))
def test_encodings_round_trip(encoding):
    blob = encrypt(b"payload", "pw", FAST)
    wrapped = wrap(blob, encoding)
    assert unwrap(wrapped) == blob
    assert decrypt(wrapped, "pw").plaintext == b"payload"


def test_pasted_text_with_line_breaks_still_decrypts():
    text = wrap(encrypt(b"payload", "pw", FAST), Encoding.BASE64).decode()
    mangled = "\n".join(text[i : i + 40] for i in range(0, len(text), 40)) + "\n  "
    assert decrypt(mangled.encode(), "pw").plaintext == b"payload"


@pytest.mark.parametrize("junk", [b"", b"hello", b"Q1lTVQ==", b"00ff", b"CYSU"])
def test_non_cyphersuite_input_is_a_format_error(junk):
    with pytest.raises(FormatError):
        decrypt(junk, "pw")


def test_truncated_blob_is_rejected():
    blob = encrypt(b"payload", "pw", FAST)
    for cut in (5, 20, 40, len(blob) - 1):
        with pytest.raises((FormatError, DecryptionError)):
            decrypt(blob[:cut], "pw")


def test_hostile_kdf_cost_rejected_before_deriving():
    """A crafted blob must not be able to make us allocate 4 GiB or loop forever."""
    blob = bytearray(encrypt(b"x", "pw", FAST))
    struct.pack_into(">I", blob, 14, 4 * 1024 * 1024)  # Argon2 memory field, in KiB
    with pytest.raises(FormatError):
        decrypt(bytes(blob), "pw")


def test_future_version_rejected():
    blob = bytearray(encrypt(b"x", "pw", FAST))
    blob[4] = 2
    with pytest.raises(FormatError, match="newer"):
        parse(bytes(blob))


def test_header_layout_is_stable():
    """docs/FORMAT.md documents these offsets; keep them in sync."""
    blob = encrypt(b"x", "pw", Settings(CipherSpec.aes(Mode.CBC, 192), KdfParams.scrypt(12, 8, 2)))
    assert blob[:4] == MAGIC
    assert blob[4] == 1  # version
    assert blob[5] == 1  # AES
    assert blob[6] == 2  # CBC
    assert struct.unpack_from(">H", blob, 7)[0] == 192
    assert blob[9] == 2  # scrypt
    assert struct.unpack_from(">III", blob, 10) == (12, 8, 2)
    assert blob[22] == 16  # salt length
    assert blob[39] == 16  # IV length
    _, header_len = parse(blob)
    assert header_len == 56


def test_ecb_leaks_repeated_blocks():
    """The reason ECB is rated Broken, shown concretely."""
    settings = Settings(CipherSpec.aes(Mode.ECB), FAST_KDFS[0])
    blob = encrypt(b"YELLOW SUBMARINE" * 2, "pw", settings)
    _, header_len = parse(blob)
    ct = blob[header_len:]
    assert ct[0:16] == ct[16:32]

    gcm = encrypt(b"YELLOW SUBMARINE" * 2, "pw", FAST)
    _, header_len = parse(gcm)
    ct = gcm[header_len:]
    assert ct[0:16] != ct[16:32]


@pytest.mark.parametrize(
    "bad",
    [
        Settings(CipherSpec.aes(Mode.GCM, 100), FAST_KDFS[0]),
        Settings(CipherSpec.aes(Mode.NONE), FAST_KDFS[0]),
        Settings(CipherSpec(CipherSpec.chacha20_poly1305().algorithm, Mode.GCM, 256), FAST_KDFS[0]),
        Settings(CipherSpec.aes(), KdfParams.pbkdf2(10)),
        Settings(CipherSpec.aes(), KdfParams.scrypt(22, 32, 1)),
        Settings(CipherSpec.aes(), KdfParams.argon2id(1, 4, 1)),
    ],
)
def test_invalid_settings_rejected(bad):
    with pytest.raises(SettingsError):
        encrypt(b"x", "pw", bad)
