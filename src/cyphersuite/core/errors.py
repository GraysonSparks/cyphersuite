"""Exceptions raised by the CypherSuite core. Messages are written to be shown to users."""


class CypherSuiteError(Exception):
    """Base class for every error the core raises on purpose."""


class SettingsError(CypherSuiteError, ValueError):
    """The chosen algorithm, mode, key size or KDF cost is not allowed."""


class FormatError(CypherSuiteError):
    """The input is not CypherSuite output, or it was truncated."""


class DecryptionError(CypherSuiteError):
    """Wrong password, or the ciphertext/header was modified.

    These two cases are deliberately indistinguishable: telling an attacker
    *which* one happened would leak information.
    """
