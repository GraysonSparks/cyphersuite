from cyphersuite.core import RECOMMENDED, CipherSpec, KdfParams, Mode, Settings
from cyphersuite.core.catalog import Level, password_strength, rate, rate_cipher, rate_kdf


def test_recommended_settings_rate_strong():
    assert rate(RECOMMENDED).level == Level.STRONG


def test_ecb_is_broken_and_drags_overall_rating_down():
    settings = Settings(CipherSpec.aes(Mode.ECB), KdfParams.argon2id())
    assert rate_cipher(settings.cipher).level == Level.BROKEN
    assert rate(settings).level == Level.BROKEN


def test_kdf_ratings_follow_owasp_minimums():
    assert rate_kdf(KdfParams.pbkdf2(1_000)).level == Level.WEAK
    assert rate_kdf(KdfParams.pbkdf2(600_000)).level == Level.ACCEPTABLE
    assert rate_kdf(KdfParams.scrypt(17, 8, 1)).level == Level.STRONG
    assert rate_kdf(KdfParams.scrypt(10, 8, 1)).level == Level.WEAK
    assert rate_kdf(KdfParams.argon2id(1, 8 * 1024, 1)).level == Level.WEAK
    assert rate_kdf(KdfParams.argon2id(2, 19 * 1024, 1)).level == Level.ACCEPTABLE


def test_password_strength():
    assert password_strength("")[0] == Level.BROKEN
    assert password_strength("password")[0] == Level.BROKEN
    assert password_strength("aaaaaaaaaaaaaaaa")[0] == Level.BROKEN
    assert password_strength("Summer24")[0] == Level.WEAK
    assert password_strength("Tr0ub4dor")[0] == Level.ACCEPTABLE
    assert password_strength("correct horse battery staple")[0] == Level.STRONG
