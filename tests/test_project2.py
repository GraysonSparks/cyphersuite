"""Tests for Project 2: public-key encryption, signatures, raw keys and streaming (format v2)."""

import io

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from cyphersuite.core import (
    DecryptionError,
    FormatError,
    KdfParams,
    SettingsError,
    decrypt,
    keys,
    signing,
    stream,
)
from cyphersuite.core.ciphers import CipherSpec
from cyphersuite.core.keys import KeyType, RawKey
from cyphersuite.core.stream import KeySource
from cyphersuite.core.suite import Settings

FAST_KDF = KdfParams.argon2id(1, 64, 1)
FAST_SETTINGS = Settings(CipherSpec.aes(), FAST_KDF)
SMALL = 10  # 1 KiB chunks, so tests cross many chunk boundaries quickly
CHUNK = 1 << SMALL
SIZES = (0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 5 * CHUNK + 17)


@pytest.fixture(scope="module")
def alice():
    return keys.generate(KeyType.X25519)


@pytest.fixture(scope="module")
def signer():
    return keys.generate(KeyType.ED25519)


def _data(n: int) -> bytes:
    return bytes(i % 251 for i in range(n))


def _recipients(alice):
    return [
        ("password", "correct horse", "correct horse"),
        ("raw", RawKey(b"k" * 32), RawKey(b"k" * 32)),
        ("x25519", alice.public_key(), alice),
    ]


# ---------------------------------------------------------------- round trips


@pytest.mark.parametrize("size", SIZES)
def test_round_trip_every_source(alice, size):
    data = _data(size)
    for _, to, secret in _recipients(alice):
        blob = stream.encrypt_bytes(data, to, kdf=FAST_KDF, chunk_log2=SMALL)
        assert stream.decrypt_bytes(blob, secret) == data


def test_output_size_is_header_plus_one_tag_per_chunk(alice):
    data = _data(3 * CHUNK)
    blob = stream.encrypt_bytes(data, alice.public_key(), chunk_log2=SMALL)
    header, header_bytes = stream.read_header(io.BytesIO(blob))
    assert header.source == KeySource.X25519
    assert len(blob) == len(header_bytes) + len(data) + 3 * stream.TAG_LEN


def test_same_input_never_gives_same_output(alice):
    a = stream.encrypt_bytes(b"hi", alice.public_key())
    b = stream.encrypt_bytes(b"hi", alice.public_key())
    assert a != b


def test_file_round_trip(tmp_path, alice):
    src, enc, out = tmp_path / "a.bin", tmp_path / "a.cys", tmp_path / "a.out"
    src.write_bytes(_data(4 * CHUNK + 5))
    stream.encrypt_file(src, enc, alice.public_key(), chunk_log2=SMALL)
    stream.decrypt_file(enc, out, alice)
    assert out.read_bytes() == src.read_bytes()


# ---------------------------------------------------------------- attacks


def _blob_and_header_len(alice, n_chunks=4):
    blob = stream.encrypt_bytes(_data(n_chunks * CHUNK), alice.public_key(), chunk_log2=SMALL)
    _, header_bytes = stream.read_header(io.BytesIO(blob))
    return blob, len(header_bytes)


def test_truncation_at_chunk_boundary_is_detected(alice):
    blob, h = _blob_and_header_len(alice)
    step = CHUNK + stream.TAG_LEN
    for n in (1, 2, 3):
        with pytest.raises(DecryptionError):
            stream.decrypt_bytes(blob[: h + n * step], alice)


def test_truncation_inside_a_chunk_is_detected(alice):
    blob, _ = _blob_and_header_len(alice)
    with pytest.raises((DecryptionError, FormatError)):
        stream.decrypt_bytes(blob[:-5], alice)


def test_reordered_chunks_are_detected(alice):
    blob, h = _blob_and_header_len(alice)
    step = CHUNK + stream.TAG_LEN
    c = [blob[h + i * step : h + (i + 1) * step] for i in range(4)]
    swapped = blob[:h] + c[1] + c[0] + c[2] + c[3]
    with pytest.raises(DecryptionError):
        stream.decrypt_bytes(swapped, alice)


def test_dropped_chunk_is_detected(alice):
    blob, h = _blob_and_header_len(alice)
    step = CHUNK + stream.TAG_LEN
    with pytest.raises(DecryptionError):
        stream.decrypt_bytes(blob[: h + step] + blob[h + 2 * step :], alice)


def test_appended_data_is_detected(alice):
    blob, _ = _blob_and_header_len(alice)
    with pytest.raises(DecryptionError):
        stream.decrypt_bytes(blob + b"\x00" * 40, alice)


@pytest.mark.parametrize("position", [5, 6, 10, 45, -1])
def test_any_flipped_byte_is_detected(alice, position):
    blob = bytearray(stream.encrypt_bytes(_data(2 * CHUNK), alice.public_key(), chunk_log2=SMALL))
    blob[position] ^= 0x01
    with pytest.raises((DecryptionError, FormatError, SettingsError)):
        stream.decrypt_bytes(bytes(blob), alice)


def test_wrong_secrets_fail(alice):
    other = keys.generate(KeyType.X25519)
    for to, wrong in (
        ("pw", "PW"),
        (RawKey(b"a" * 32), RawKey(b"b" * 32)),
        (alice.public_key(), other),
    ):
        blob = stream.encrypt_bytes(b"secret", to, kdf=FAST_KDF)
        with pytest.raises(DecryptionError):
            stream.decrypt_bytes(blob, wrong)


def test_wrong_kind_of_secret_gives_clear_error(alice):
    blob = stream.encrypt_bytes(b"x", alice.public_key())
    with pytest.raises(SettingsError, match="public key"):
        stream.decrypt_bytes(blob, "a password")


def test_failed_file_decryption_leaves_no_output(tmp_path, alice):
    enc, out = tmp_path / "a.cys", tmp_path / "a.out"
    blob, _ = _blob_and_header_len(alice)
    enc.write_bytes(blob[:-1])
    with pytest.raises((DecryptionError, FormatError)):
        stream.decrypt_file(enc, out, alice)
    assert not out.exists()
    assert list(tmp_path.iterdir()) == [enc]


def test_low_order_public_key_is_rejected():
    zero = X25519PublicKey.from_public_bytes(bytes(32))
    with pytest.raises(DecryptionError):
        stream.encrypt_bytes(b"x", zero)


def test_hostile_kdf_cost_is_refused_before_derivation():
    blob = bytearray(stream.encrypt_bytes(b"x", "pw", kdf=FAST_KDF))
    p2 = 4 + 1 + 1 + 1 + stream.STREAM_SALT_LEN + 1 + 4  # Argon2 memory field
    blob[p2 : p2 + 4] = (2**31).to_bytes(4, "big")
    with pytest.raises(FormatError):
        stream.decrypt_bytes(bytes(blob), "pw")


def test_v1_reader_explains_v2(alice):
    blob = stream.encrypt_bytes(b"x", alice.public_key())
    with pytest.raises(FormatError, match="v2"):
        decrypt(blob, "pw")


# ---------------------------------------------------------------- keys


def test_raw_key_text_round_trip():
    k = RawKey.generate()
    assert RawKey.from_text(k.to_text()) == k
    assert "hidden" in repr(k)
    with pytest.raises(SettingsError):
        RawKey(b"short")


@pytest.mark.parametrize("key_type", list(KeyType))
def test_public_key_text_round_trip(key_type):
    pub = keys.generate(key_type).public_key()
    text = keys.public_key_to_text(pub)
    assert text.startswith(key_type.prefix)
    assert keys.public_bytes(keys.public_key_from_text(text)) == keys.public_bytes(pub)
    assert len(keys.fingerprint(pub).split()) == 8


@pytest.mark.parametrize("key_type", list(KeyType))
def test_private_key_file_round_trip(key_type):
    key = keys.generate(key_type)
    data = keys.save_private_key(key, "pw", FAST_SETTINGS)
    assert keys.private_bytes(key) not in data
    loaded = keys.load_private_key(data, "pw")
    assert keys.private_bytes(loaded) == keys.private_bytes(key)
    assert keys.public_bytes(keys.read_key_file_public(data)) == keys.public_bytes(key.public_key())
    with pytest.raises(DecryptionError):
        keys.load_private_key(data, "wrong")


def test_private_key_file_with_swapped_public_key_is_rejected():
    key = keys.generate(KeyType.X25519)
    data = bytearray(keys.save_private_key(key, "pw", FAST_SETTINGS))
    data[6:38] = keys.public_bytes(keys.generate(KeyType.X25519).public_key())
    with pytest.raises(DecryptionError):
        keys.load_private_key(bytes(data), "pw")


# ---------------------------------------------------------------- signatures


def test_sign_and_verify(signer):
    sig = signing.sign(b"hello", signer)
    assert len(sig) == signing.BLOB_LEN
    result = signing.verify(b"hello", sig, expected=signer.public_key())
    assert keys.public_bytes(result.signer) == keys.public_bytes(signer.public_key())


def test_signature_text_forms(signer):
    import base64

    sig = signing.sign(b"hello", signer)
    signing.verify(b"hello", base64.b64encode(sig))
    signing.verify(b"hello", sig.hex().encode())


def test_changed_message_fails(signer):
    sig = signing.sign(b"hello", signer)
    with pytest.raises(DecryptionError):
        signing.verify(b"hellO", sig)


def test_changed_signature_fails(signer):
    sig = bytearray(signing.sign(b"hello", signer))
    sig[-1] ^= 1
    with pytest.raises(DecryptionError):
        signing.verify(b"hello", bytes(sig))


def test_unexpected_signer_fails(signer):
    other = keys.generate(KeyType.ED25519)
    sig = signing.sign(b"hello", other)
    with pytest.raises(DecryptionError, match="different key"):
        signing.verify(b"hello", sig, expected=signer.public_key())


def test_garbage_signature_is_format_error():
    with pytest.raises(FormatError):
        signing.verify(b"x", b"not a signature")
