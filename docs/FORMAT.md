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

---

# Format version 2 (Project 2)

Version 2 is used for public-key encryption, raw-key encryption and streamed files.
Version 1 data still decrypts with the version 1 code. The byte after the `CYSU`
magic tells the two versions apart. Code: `src/cyphersuite/core/stream.py`.

```
header || chunk 0 || chunk 1 || ... || last chunk
```

## Header

All integers are big-endian.

| Offset | Size | Field | Values |
|-------:|-----:|-------|--------|
| 0 | 4 | magic | ASCII `CYSU` |
| 4 | 1 | version | `2` |
| 5 | 1 | key source | `1` password, `2` raw 256-bit key, `3` X25519 public key |
| 6 | 1 | log2(chunk size) | 10–20 (default 16 = 64 KiB) |
| 7 | 32 | stream salt | random, new for each stream |
| 39 | … | key-source fields | see below |

Key-source fields:

* **Password (`1`):** KDF (1 byte), p1, p2, p3 (4 bytes each), salt length *S* (1 byte), salt
  (*S* bytes). These are the same KDF fields and limits as version 1.
* **Raw key (`2`):** none.
* **X25519 (`3`):** the sender's ephemeral X25519 public key (32 bytes).

## Keys

The input key material (IKM) depends on the key source:

| Source | IKM |
|---|---|
| Password | `KDF(password, salt, params)`, 32 bytes |
| Raw key | the 32-byte key |
| X25519 | `X25519(ephemeral private, recipient public)`. An all-zero result is rejected. |

```
file key = HKDF-SHA256(IKM, salt = stream salt, info = "CypherSuite v2 file key" || context)
```

For X25519, `context` is `ephemeral public || recipient public` (as in HPKE, RFC 9180).
For the other sources, `context` is empty. The sender makes a new ephemeral key pair
for each message, so the sender needs no key pair.

## Chunks

The plaintext is cut into chunks of the chunk size. The last chunk can be shorter, and
it is empty only when the whole plaintext is empty. Each chunk is sealed with
AES-256-GCM under the file key:

```
nonce = 11-byte big-endian chunk counter || 1-byte last flag (0x00, or 0x01 on the last chunk)
AAD   = the full header
chunk = AES-256-GCM ciphertext || 16-byte tag
```

This is the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizár, CRYPTO 2015).
`age` and Tink use the same construction. It gives these properties:

* The counter stops chunks from being reordered, dropped or repeated.
* The last flag stops a stream from being cut short at a chunk boundary.
* The AAD stops any header field from being changed.
* Each stream has a new file key, so a counter nonce is never used twice under one key.

A reader authenticates each chunk before it releases the chunk. It can only find a
cut-off stream at the end. Thus `decrypt_file` writes to a temporary file and renames it
only after the last chunk is good.

# Keys and signatures

Code: `src/cyphersuite/core/keys.py` and `src/cyphersuite/core/signing.py`.

## Text forms

| Prefix | Holds |
|---|---|
| `csx25519:` | X25519 public key, Base64url without padding |
| `csed25519:` | Ed25519 public key, Base64url without padding |
| `cskey:` | raw 256-bit secret key, Base64url without padding |

The fingerprint of a public key is the first 16 bytes of `SHA-256(key type || key)`,
in 8 groups of 4 hex digits. Users compare fingerprints to check a public key.

## Private key file

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 4 | ASCII `CYSK` |
| 4 | 1 | version `1` |
| 5 | 1 | key type: `1` X25519, `2` Ed25519 |
| 6 | 32 | public key |
| 38 | … | the 32-byte private key, encrypted as a version 1 blob (default: AES-256-GCM, Argon2id) |

The public key is not encrypted, so the app can show it without the password. After
decryption, the reader derives the public key again and rejects the file if it is
different.

## Signature

A signature is a separate 102-byte blob (Base64 for text):

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 4 | ASCII `CYSG` |
| 4 | 1 | version `1` |
| 5 | 32 | signer's Ed25519 public key |
| 37 | 64 | Ed25519 signature |

```
signed message = "CypherSuite signature v1" || 0x00 || SHA-512(data)
```

The data is hashed in a stream, so a file of any size can be signed. The context string
stops the signature from being valid for any other purpose. A valid signature proves only
that the holder of that public key signed the data. The user must still check the
signer's fingerprint.
