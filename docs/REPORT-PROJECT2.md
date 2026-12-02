# CypherSuite: Project 2 Report

COMP 5370/6370 Computer and Network Security · Team BE4STM0DE: Jackson Mondy, Grayson Sparks, Matthew Quivey, Brandon Washburn

Code: <https://github.com/GraysonSparks/cyphersuite> (branch `main`)

December 2026

## Summary

Project 2 extends CypherSuite, the password encryption app we delivered for Project 1, with public-key cryptography. In Project 1 every key came from a password, so two people could only share a secret if they first agreed on a password some other way. CypherSuite now lets a user generate a key pair, publish the public half as a short string, and receive data that only their private key can open. It also signs and verifies text and files, accepts a random 256-bit key in place of a password, and encrypts files in authenticated chunks so that a file no longer has to fit in memory.

All four core features from our proposal were delivered. They share one new output format (version 2), and data encrypted with Project 1 still decrypts unchanged. As in Project 1, we implemented no cryptographic primitive ourselves: X25519, Ed25519, HKDF and AES-256-GCM all come from the `cryptography` library. The code base grew to about 2,850 lines of Python, and the test suite grew from 204 to 248 tests, including tests that truncate, reorder, drop and flip bits in encrypted streams.

## Introduction and goals

Password encryption has one structural weakness that no cipher choice can fix: both sides need the password. If Alice wants to send Bob a file, she must first get a password to him over some other channel, and anyone who sees that channel can read everything. Public-key cryptography removes that step. Bob publishes a public key; Alice encrypts to it; only Bob's private key can decrypt.

Our proposal set out to learn three things by building them: Diffie-Hellman key exchange on elliptic curves, envelope (hybrid) encryption, and digital signatures. We also kept the goals from Project 1: Simple mode should let someone encrypt to a friend's public key without knowing what X25519 is, and the Learn tab should explain what is happening and why it is safe.

| Proposed | Delivered |
| --- | --- |
| Public-key encryption: X25519 key pairs, envelope encryption with X25519, HKDF and AES-256-GCM | Yes, for text and files |
| Private key stored encrypted under a password with our Argon2id code | Yes: `.cyskey` files use the Project 1 format with Argon2id |
| Digital signatures with Ed25519, for text and files | Yes, with an optional expected-signer check |
| Raw key mode: a random 256-bit key in place of a password | Yes, for text and files |
| Streaming file encryption: chunks with their own tag and counter, resistant to reorder, drop and truncation | Yes, following the published STREAM construction |
| Version 2 header; Project 1 data still decrypts | Yes, and the app detects which version and key type it is given |
| Automated tests for tampering, wrong keys and truncated files | Yes: 44 new tests |
| Stretch: attack demo tab | Not delivered; the walkthrough below demonstrates the attacks instead |
| Stretch: packaged installers, breached-password checks | Not delivered |

## Background

Project 2 builds on the public-key part of the course: Diffie-Hellman, public-key encryption and digital signatures, and the problem of trusting a public key.

**Diffie-Hellman on an elliptic curve (X25519).** Each party has a private scalar and a public point. Combining your private scalar with the other side's public point gives the same shared secret on both sides, while an eavesdropper who sees both public points cannot compute it. X25519 is this exchange on Curve25519, standardized in RFC 7748. It is fast, has 128-bit security, and its design avoids many implementation pitfalls of older curves.

**Ephemeral-static exchange.** To encrypt to Bob, the sender makes a brand-new key pair for that one message, combines its private half with Bob's static public key, and puts the one-time public half in the header. Bob combines it with his private key to get the same secret. The sender needs no key pair of their own, and no two messages share a secret.

**Envelope (hybrid) encryption.** Public-key operations are slow and work on small values, so they are only used to agree on a key. The shared secret goes through HKDF (RFC 5869), which turns it into a uniform 256-bit file key, and a fast symmetric cipher, AES-256-GCM, encrypts the data with that key. HPKE (RFC 9180) and the `age` tool both work this way.

**Digital signatures (Ed25519).** A signature is made with a private key and checked with the public key. A valid signature proves that the holder of that private key signed exactly this data. Ed25519 (RFC 8032) is the Edwards-curve signature scheme on the same curve family as X25519.

**Streaming authenticated encryption.** Sealing a large file as one AEAD message needs the whole file in memory and gives no answer until the end. Sealing it as independent chunks is easy to get wrong: an attacker can reorder chunks, drop some, or cut off the end. The STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizár, CRYPTO 2015) fixes this by putting a counter and a "last chunk" flag in each chunk's nonce.

**Trusting a public key.** Encryption to a public key is only as good as the key. If an attacker convinces Alice that the attacker's key is Bob's, Alice encrypts to the attacker. Without a certificate authority, the standard defense is a fingerprint: a short hash of the key that Alice and Bob compare over a channel they already trust, such as in person or by phone.

## Design

### Format version 2

Everything that is new in Project 2 writes one format. The byte after the `CYSU` signature is now `2`, so old and new data can be told apart before anything else is parsed. Version 2 always uses AES-256-GCM; the cipher choices of Project 1 stay in version 1, where Advanced mode can still demonstrate them.

| Bytes | Field | Values |
| --- | --- | --- |
| 0–3 | Signature | ASCII `CYSU` |
| 4 | Version | 2 |
| 5 | Key source | 1 = password, 2 = raw 256-bit key, 3 = X25519 public key |
| 6 | Chunk size | log2 of the size, 10–20 (default 16 = 64 KiB) |
| 7–38 | Stream salt | 32 random bytes, new for every stream |
| 39 onward | Key-source fields | password: KDF and cost as in version 1, salt; raw key: none; X25519: the sender's one-time public key (32 bytes) |

A public-key header is 71 bytes. The full layout is in our GitHub repo at: [https://github.com/GraysonSparks/cyphersuite/blob/main/docs/FORMAT.md](https://github.com/GraysonSparks/cyphersuite/blob/main/docs/FORMAT.md).

**Key schedule.** The input key material depends on the key source: the KDF output for a password, the key itself for a raw key, or the X25519 shared secret. HKDF-SHA256 then derives the file key, with the stream salt as the HKDF salt. For X25519, both public keys go into the HKDF `info` field, as HPKE does, so the key is bound to this exact sender and recipient pair.

**Chunks.** The plaintext is cut into 64 KiB chunks, and each chunk is sealed with AES-256-GCM:

```
nonce = 11-byte chunk counter || 1-byte last flag (0x01 on the final chunk only)
AAD   = the whole header
chunk = ciphertext || 16-byte tag
```

The counter means a chunk only decrypts in its own position, so reordering, dropping or repeating chunks fails. The last flag means a stream cut at a chunk boundary fails, because the new final chunk was sealed with flag 0. The header as associated data means no header field can be changed. Every stream has a new random salt and therefore a new file key, so a counter nonce is never used twice under one key.

### Keys and signatures

| Item | Form |
| --- | --- |
| Public encryption key | `csx25519:` followed by the 32-byte key in Base64url, about 52 characters |
| Public signing key | `csed25519:` followed by the 32-byte key |
| Raw key | `cskey:` followed by the 32-byte key |
| Fingerprint | first 16 bytes of SHA-256(key type ‖ key), as 8 groups of 4 hex digits |
| Private key file (`.cyskey`) | `CYSK`, version, key type, the public key in the clear, then the private key encrypted with the Project 1 format (AES-256-GCM, Argon2id) |
| Signature (`.cysig`) | `CYSG`, version, the signer's public key and a 64-byte Ed25519 signature: 101 bytes, shown as Base64 |

The signed message is a fixed context string followed by SHA-512 of the data. Hashing first lets the app sign a file of any size without loading it, and the context string stops a CypherSuite signature from being valid in any other protocol.

**Key decisions.**

- **One format for every new feature.** Public keys, raw keys and streamed password files all write version 2 and differ only in the key-source field, so there is one parser and one set of tests for the chunk logic.
- **Ephemeral-static X25519, as in HPKE and `age`.** The sender needs no key pair, every message has its own shared secret, and both public keys are bound into the file key.
- **A published streaming design, not our own.** Our proposal named chunked encryption as the riskiest part. We followed STREAM exactly rather than invent a scheme.
- **No partial output on failure.** A reader can only detect a cut-off stream at the end, so file decryption writes to a temporary file and renames it only after the final chunk is verified.
- **The public key in a key file is checked.** It is stored in the clear so the app can show it without the password, so after decrypting the private key the app derives the public key again and rejects the file if they differ.
- **Bounded costs, as in Project 1.** The chunk size is limited to 1 MiB and the password KDF fields use the version 1 limits, so a crafted file cannot exhaust memory.
- **The app tells the user which key is needed.** Decryption reads the key source from the header and switches the "Lock with" box to match, instead of failing with a generic error.

## Implementation

The new code follows the Project 1 split: the cryptographic core has no interface code, and the interface calls only the core's functions. X25519, Ed25519, HKDF and AES-GCM come from the `cryptography` library (version 50.0, backed by OpenSSL), Argon2id from `argon2-cffi` (25.1) and the interface from PySide6 (Qt 6.12).

![CypherSuite architecture after Project 2](report2/architecture.png)

| Module | Responsibility | Lines |
| --- | --- | --- |
| `core/stream.py` | Format v2: header, key schedule, chunked AES-256-GCM, atomic file output | 277 |
| `core/keys.py` | Key pairs, text forms, fingerprints, private key files, raw keys | 148 |
| `core/signing.py` | Ed25519 signatures over SHA-512, signature blobs | 77 |
| `gui/lock.py` | The "Lock with" box shared by the Text and Files tabs | 235 |
| `gui/keys_tab.py` | Making and opening key pairs and raw keys | 172 |
| `gui/sign_tab.py` | Signing and verifying text and files | 237 |
| `gui/text_tab.py`, `gui/file_tab.py` | Updated to choose v1 or v2 and to detect the key type on decrypt | 396 |
| `tests/test_project2.py` | Core tests for format v2, keys and signatures | 187 |

Lines exclude blanks and comments. The Files tab now streams by default: a password with the recommended settings, a public key or a raw key all write version 2. Advanced mode choices other than AES-256-GCM with raw output still write version 1, so the comparisons from Project 1 (ECB, CBC with HMAC, ChaCha20) remain available. In our test, encrypting and decrypting a 200 MiB file peaked at about 38 MB of memory for the whole process.

## Security analysis

We keep the Project 1 threat model: the attacker can read and change anything we output, in transit or in storage, but cannot run code on the user's machine. Project 2 adds two new kinds of asset, private keys and signatures, and one new attack surface, the stream structure.

| Attack | Defense in CypherSuite |
| --- | --- |
| Reading data sent to someone else's public key | X25519 shared secret known only to the sender's one-time key and the recipient's private key |
| Reusing one message's key for another | A new ephemeral key pair and a new stream salt for every message |
| Reordering, dropping or repeating chunks | The chunk counter is in the nonce; any change fails the tag |
| Cutting a file short at a chunk boundary | The last-chunk flag; a stream without a flagged final chunk fails |
| Appending data after the end | Anything after the flagged final chunk fails |
| Changing the header (key source, chunk size, salt, one-time key) | The header is associated data for every chunk |
| Using decrypted data from a stream that later fails | File output goes to a temporary file and is renamed only after full verification |
| A low-order X25519 public key that forces a known shared secret | An all-zero shared secret is rejected |
| Stealing a private key file | The private key is encrypted with Argon2id and AES-256-GCM under its own password |
| Swapping the public key inside a key file | The public key is derived again from the decrypted private key and compared |
| Forging or altering a signed message | Ed25519; a changed message or signature fails verification |
| Presenting a valid signature from a different key | An optional expected-signer check; the signer's fingerprint is always shown |
| Reusing a signature in another protocol | The signed message starts with a CypherSuite-specific context string |
| A crafted file that demands huge memory | Chunk size limited to 1 MiB; KDF costs checked before any work |

**What CypherSuite still does not protect against:**

- **A fake public key.** There is no certificate authority or web of trust. If a user accepts an attacker's key as a friend's, encryption to it is readable by the attacker. The app shows fingerprints and tells users to compare them, but it cannot enforce that.
- **Key storage.** A private key file is only as strong as its password, and malware on the user's machine can read the key once it is unlocked.
- **Forward secrecy for the recipient.** If Bob's private key is stolen later, every message ever sent to it can be decrypted. Only an interactive protocol with ephemeral keys on both sides avoids this.
- **Metadata.** A version 2 file shows that it was encrypted to a public key and roughly how large it is.
- **Raw keys handled carelessly.** A raw key cannot be guessed, but anyone who copies it can decrypt.

## Testing

All 248 automated tests pass on Linux, and the linter reports no problems. GitHub Actions runs both on every push, as in Project 1. The 44 new tests are:

| What is tested | Tests | How |
| --- | --- | --- |
| Encrypt, then decrypt, gives back the original | 10 | All three key sources at 7 sizes around the chunk boundary (empty, 1 byte, one chunk minus one, exactly one chunk, one plus one, 3 and 5 chunks); output size; different output every time; files on disk |
| Stream attacks are detected | 10 | Truncation at every chunk boundary and inside a chunk, swapped chunks, a dropped chunk, appended bytes, and a flipped bit in the key source, the chunk size, the salt, the one-time public key and the last tag |
| Wrong or hostile input is rejected | 6 | Wrong password, wrong raw key and wrong private key; wrong kind of secret; a low-order public key; a crafted header with an absurd Argon2 memory cost; a failed decryption leaves no file; the version 1 reader explains version 2 data |
| Keys | 6 | Text forms round-trip for both key types; key files round-trip and reject a wrong password; a key file with a swapped public key is rejected |
| Signatures | 6 | Sign and verify; Base64 and hex forms; a changed message; a changed signature; a signature from an unexpected key; garbage input |
| User interface | 6 | Drives the real window: public-key text round trip including the automatic switch to the right key type, raw-key wrong key, public-key file round trip, key generation, sign and verify, and the Advanced-mode fallback to version 1 |

One existing Project 1 test changed: it had used version byte 2 as "a future version", which is now real, so it uses 3.

We also ran the walkthrough below by hand on Linux. The screenshots were taken by a script, `scripts/report2_screenshots.py`, that drives the real application through each scenario with real keys and a real 256 MiB file.

## Walkthrough

The screenshots follow Alice and Bob from making a key pair, through public-key and raw-key encryption, to large files and signatures. Eve and Mallory play the attackers.

### Key pairs and public-key encryption

![Bob generates a key pair](report2/figure-01.png)

*Figure 1. Bob makes an encryption key pair. The private key is saved to `bob-encryption.cyskey`, locked with his password. The public key is the `csx25519:` string he can post anywhere, and the fingerprint is what Alice should check with him.*

![Alice encrypts to Bob's public key](report2/figure-02.png)

*Figure 2. Alice sets "Lock with" to Public key and pastes Bob's key. The fingerprint appears under it so she can compare it with Bob. No password is involved.*

![Bob decrypts](report2/figure-03.png)

*Figure 3. Bob pastes the output, opens his key file and enters its password. The message is restored.*

### Failure cases

![Eve's key cannot decrypt](report2/figure-04.png)

*Figure 4. Eve has her own valid key pair, but her private key cannot decrypt a message sent to Bob. No partial output is shown.*

![The app asks for the right kind of key](report2/figure-05.png)

*Figure 5. Pasting version 2 data while "Lock with" is set to Password: the app reads the key source from the header, switches the box to Public key and asks for the key file.*

### Raw keys

![Raw-key mode](report2/figure-06.png)

*Figure 6. Raw-key mode with a generated `cskey:` key, shown here with Show checked. The key is 256 random bits, so no slow key derivation is needed.*

### Large files

![A 256 MiB file encrypted to Bob](report2/figure-07.png)

*Figure 7. A 256 MiB file encrypted to Bob's public key. It is read and written in 64 KiB chunks, so memory use stays small. The output is 65,607 bytes larger than the input: 4,096 chunks with a 16-byte tag each, plus the 71-byte header.*

![A truncated file is refused](report2/figure-08.png)

*Figure 8. The last three chunks were cut off the encrypted file. Every remaining chunk is genuine, but the new final chunk does not carry the last-chunk flag, so decryption fails, and no output file is left behind.*

![The complete file decrypts](report2/figure-09.png)

*Figure 9. The complete file decrypts to a byte-for-byte copy of the original.*

### Signatures

![A good signature](report2/figure-10.png)

*Figure 10. Alice signs a message with her Ed25519 key. Verifying against her public key reports a good signature and her fingerprint.*

![One changed word](report2/figure-11.png)

*Figure 11. Changing "Friday" to "Monday" makes the same signature invalid.*

![A signature from the wrong key](report2/figure-12.png)

*Figure 12. Mallory signs the original text with his own key. The signature is valid in itself, but it is not from the key the user expected, so it is rejected.*

### The Learn tab

![The Learn tab on public keys](report2/figure-13.png)

*Figure 13. The Learn tab has two new sections: how public keys, Diffie-Hellman, envelope encryption and signatures work, and why files are encrypted in chunks. The glossary gained seven terms.*

## Limitations and future work

- **No trust model.** Users exchange public keys by hand and compare fingerprints. Key signing between users, or a simple contact list that remembers verified keys and warns when one changes, would be the next step.
- **No forward secrecy.** A stolen private key exposes past messages. Short-lived keys or an interactive protocol would address this.
- **Run from source.** There is still no packaged installer for Windows or Linux.
- **Password meter.** It still judges length and character variety and does not check breached-password lists.
- **Attack demo tab.** Our stretch goal of an interactive attack tab was replaced by the walkthrough above; a tab that lets users truncate or reorder a file themselves would make the lesson hands-on.

## Team contributions and AI use

| Team member | Contributions |
| --- | --- |
| Jackson Mondy | Report Review, Code (together in person) |
| Grayson Sparks | Report, Submission Repo, Code (together in person) |
| Matthew Quivey | Report Review, Code (together in person) |
| Brandon Washburn | Report Review, Code (together in person) |

**AI use statement.** As in Project 1, we used Claude, an AI assistant made by Anthropic, during this project. Through prompting, we generated most of the Project 2 code, the automated tests, the screenshot script and the first draft of this report. We updated the documentation for the tool in the submission repo, using Claude. The team tested code, wrote out the scopes, made design changes, and iterated upon solutions throughout the project.

## References

1. Langley, Hamburg, Turner. [RFC 7748: Elliptic Curves for Security](https://www.rfc-editor.org/rfc/rfc7748.html) (X25519), 2016.
2. Josefsson, Liusvaara. [RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032.html), 2017.
3. Krawczyk, Eronen. [RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869.html), 2010.
4. Barnes, Bhargavan, Lipp, Wood. [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html), 2022.
5. Hoang, Reyhanitabar, Rogaway, Vizár. [Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance](https://eprint.iacr.org/2015/189), CRYPTO 2015. Defines the STREAM construction.
6. Valsorda, Cartwright-Cox. [The age file encryption format (C2SP spec)](https://c2sp.org/age). Uses X25519 recipients and STREAM chunks, a model for our design.
7. Dworkin. [NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final), 2007.
8. Biryukov, Dinu, Khovratovich, Josefsson. [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106.html), 2021.
9. [pyca/cryptography documentation](https://cryptography.io/en/latest/): X25519, Ed25519, HKDF and AESGCM.
10. CypherSuite Project 1 Report, [https://github.com/GraysonSparks/cyphersuite/blob/main/docs/REPORT.md](https://github.com/GraysonSparks/cyphersuite/blob/main/docs/REPORT.md).
11. COMP 5370/6370 lectures (Fall 2026): public-key cryptography, Diffie-Hellman and digital signatures.
