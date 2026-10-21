# CypherSuite file format, version 1

Every encryption produces one binary blob:

```
header || ciphertext || tag
```

For text, the blob is then written as Base64 (default) or hex. Files are written as raw
binary by default. On decryption the encoding is detected automatically, and
whitespace and line breaks are ignored.

## Header

All integers are big-endian.

| Offset | Size | Field | Values |
|-------:|-----:|-------|--------|
| 0  | 4 | magic | ASCII `CYSU` |
| 4  | 1 | version | `1` |
| 5  | 1 | algorithm | `1` AES, `2` ChaCha20-Poly1305 |
| 6  | 1 | mode | `0` none (ChaCha20-Poly1305), `1` GCM, `2` CBC, `3` CTR, `4` ECB |
| 7  | 2 | key bits | AES: 128 / 192 / 256; ChaCha20-Poly1305: 256 |
| 9  | 1 | KDF | `1` PBKDF2-HMAC-SHA256, `2` scrypt, `3` Argon2id |
| 10 | 4 | KDF p1 | PBKDF2 iterations · scrypt log2(N) · Argon2 time cost |
| 14 | 4 | KDF p2 | unused (0) · scrypt r · Argon2 memory in KiB |
| 18 | 4 | KDF p3 | unused (0) · scrypt p · Argon2 parallelism |
| 22 | 1 | salt length *S* | 16 (16–64 accepted) |
| 23 | *S* | salt | random |
| 23+*S* | 1 | nonce length *L* | GCM/ChaCha: 12, CBC/CTR: 16, ECB: 0 |
| 24+*S* | *L* | IV / nonce | random |

The header is 40 + *L* bytes with the default 16-byte salt (52 for GCM).

## Keys

```
key material = KDF(password (UTF-8), salt, cost params)
```

* **AEAD (GCM, ChaCha20-Poly1305):** the key material is the cipher key (16, 24 or 32 bytes). The
  header is passed as *associated data*, and `tag` is the 16-byte AEAD tag.
* **CBC, CTR, ECB:** the key material is `cipher key || 32-byte HMAC key`.
  `tag = HMAC-SHA256(hmac key, header || ciphertext)`, i.e. encrypt-then-MAC. CBC and ECB use
  PKCS#7 padding.

Because the header is authenticated, changing any setting (for example lowering the KDF cost)
makes decryption fail just as a wrong password does.

## Limits enforced when reading

A blob from an untrusted source could ask for absurd KDF costs to freeze or crash the app, so
the reader rejects anything outside these limits *before* deriving a key:

| KDF | Limit |
|-----|-------|
| PBKDF2 | 1,000 – 10,000,000 iterations |
| scrypt | log2(N) 10–22, r 1–32, p 1–16, and 128·r·N ≤ 1 GiB |
| Argon2id | time 1–20, parallelism 1–16, memory 8·p KiB – 2 GiB |

`tests/test_suite.py::test_header_layout_is_stable` pins these offsets.
