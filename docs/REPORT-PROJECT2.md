# CypherSuite: Project 2 Report

COMP 5370/6370 Computer and Network Security · Team BE4STM0DE: Jackson Mondy, Grayson Sparks, Matthew Quivey, Brandon Washburn

Code: <https://github.com/GraysonSparks/cyphersuite> (branch `main`)

December 2026

## Summary

For Project 2 we added public-key cryptography to CypherSuite, the password encryption app we built for Project 1. In Project 1 every key came from a password. That meant two people could only share a secret if they had already agreed on a password some other way. Now a user can make a key pair, share the public key as a short string, and receive data that only their private key can open. The app can also sign and verify text and files, use a random 256-bit key instead of a password, and encrypt large files in small pieces so the whole file never has to fit in memory.

We delivered all four core features from our proposal. They all use one new output format (version 2), and anything encrypted with Project 1 still decrypts. Like last time, we did not write any cryptographic primitives ourselves. X25519, Ed25519, HKDF and AES-256-GCM all come from the `cryptography` library. The code grew to about 2,850 lines of Python. The test suite grew from 204 to 248 tests, and the new ones include tests that cut off, reorder, drop and flip bits in encrypted files.

## Introduction and goals

Password encryption has a problem that no choice of cipher can fix. Both people need the password. If Alice wants to send Bob a file, she first has to get a password to him some other way, and anyone who sees that message can read everything after it. Public-key cryptography removes that step. Bob publishes a public key, Alice encrypts to it, and only Bob's private key can decrypt it.

In our proposal we wanted to learn three things by building them. These were Diffie-Hellman key exchange on elliptic curves, envelope (hybrid) encryption, and digital signatures. We also kept two goals from Project 1. Simple mode should let someone encrypt to a friend's public key without knowing what X25519 is, and the Learn tab should explain what the app is doing and why it is safe.

| Proposed | Delivered |
| --- | --- |
| Public-key encryption with X25519 key pairs, using X25519, HKDF and AES-256-GCM | Yes, for text and files |
| Private key stored encrypted under a password with our Argon2id code | Yes. `.cyskey` files use the Project 1 format with Argon2id |
| Digital signatures with Ed25519, for text and files | Yes, with an optional check for the expected signer |
| Raw key mode, a random 256-bit key in place of a password | Yes, for text and files |
| Streaming file encryption in chunks that resist reordering, dropping and truncation | Yes, using the published STREAM design |
| Version 2 header, with Project 1 data still decrypting | Yes, and the app detects the version and key type on its own |
| Automated tests for tampering, wrong keys and truncated files | Yes, 44 new tests |
| Stretch goal: attack demo tab | Not delivered. The walkthrough below shows the attacks instead |
| Stretch goals: installers, breached-password checks | Not delivered |

## Background

Project 2 builds on the public-key part of the course. That covers Diffie-Hellman, public-key encryption, digital signatures, and the question of how to trust a public key.

**Diffie-Hellman on an elliptic curve (X25519).** Each person has a private number and a public point. If you combine your private number with the other person's public point, you both get the same shared secret. Someone listening in sees both public points but still cannot compute that secret. X25519 is this exchange on Curve25519, defined in RFC 7748. It is fast, gives 128-bit security, and avoids many of the mistakes that are easy to make with older curves.

**Ephemeral-static exchange.** To encrypt to Bob, the sender makes a new key pair just for that one message. The sender combines its private half with Bob's public key and puts the one-time public half in the header. Bob then combines that with his private key and gets the same secret. The sender does not need a key pair of their own, and no two messages share a secret.

**Envelope (hybrid) encryption.** Public-key operations are slow and only work on small values, so we use them only to agree on a key. HKDF (RFC 5869) turns the shared secret into an even 256-bit file key. Then a fast symmetric cipher, AES-256-GCM, encrypts the actual data with that key. HPKE (RFC 9180) and the `age` tool both work this way.

**Digital signatures (Ed25519).** A signature is made with a private key and checked with the matching public key. If the signature checks out, the owner of that private key signed exactly this data. Ed25519 (RFC 8032) is a signature scheme built on the same family of curves as X25519.

**Streaming authenticated encryption.** Encrypting a large file as one AEAD message means the whole file has to be in memory, and you get no answer until the very end. Encrypting it as separate chunks is easy to get wrong. An attacker could reorder chunks, remove some, or cut off the end. The STREAM design (Hoang, Reyhanitabar, Rogaway and Vizár, CRYPTO 2015) fixes this by putting a counter and a "last chunk" flag in each chunk's nonce.

**Trusting a public key.** Encrypting to a public key only helps if it is the right key. If an attacker convinces Alice that the attacker's key belongs to Bob, Alice ends up encrypting to the attacker. Without a certificate authority, the usual defense is a fingerprint. This is a short hash of the key that Alice and Bob compare in a way they already trust, like in person or over the phone.

## Design

### Format version 2

All the new features in Project 2 write the same format. The byte after the `CYSU` signature is now `2`, so the app can tell old data from new data before it reads anything else. Version 2 always uses AES-256-GCM. The other cipher choices from Project 1 stay in version 1, where Advanced mode can still show them.

| Bytes | Field | Values |
| --- | --- | --- |
| 0–3 | Signature | ASCII `CYSU` |
| 4 | Version | 2 |
| 5 | Key source | 1 = password, 2 = raw 256-bit key, 3 = X25519 public key |
| 6 | Chunk size | log2 of the size, 10–20 (default 16 = 64 KiB) |
| 7–38 | Stream salt | 32 random bytes, new for every stream |
| 39 onward | Key-source fields | Password: KDF and cost as in version 1, then the salt. Raw key: nothing. X25519: the sender's one-time public key (32 bytes) |

A public-key header is 71 bytes. The full layout is in our GitHub repo at [https://github.com/GraysonSparks/cyphersuite/blob/main/docs/FORMAT.md](https://github.com/GraysonSparks/cyphersuite/blob/main/docs/FORMAT.md).

**Key schedule.** The starting key material depends on the key source. For a password it is the KDF output, for a raw key it is the key itself, and for a public key it is the X25519 shared secret. HKDF-SHA256 then turns that into the file key, using the stream salt as the HKDF salt. For X25519 we also put both public keys into the HKDF `info` field, the same way HPKE does. This ties the file key to this exact sender and recipient.

**Chunks.** The plaintext is split into 64 KiB chunks, and each chunk is encrypted with AES-256-GCM like this.

```
nonce = 11-byte chunk counter || 1-byte last flag (0x01 on the final chunk only)
AAD   = the whole header
chunk = ciphertext || 16-byte tag
```

Because of the counter, a chunk only decrypts in its own position. Reordering, dropping or repeating chunks makes decryption fail. Because of the last flag, a file that is cut off at a chunk boundary also fails, since the new final chunk was encrypted with the flag set to 0. Because the header is the associated data, no header field can be changed either. Every stream gets a new random salt and therefore a new file key, so the same counter nonce is never used twice with one key.

### Keys and signatures

| Item | Form |
| --- | --- |
| Public encryption key | `csx25519:` followed by the 32-byte key in Base64url, about 52 characters |
| Public signing key | `csed25519:` followed by the 32-byte key |
| Raw key | `cskey:` followed by the 32-byte key |
| Fingerprint | First 16 bytes of SHA-256(key type ‖ key), written as 8 groups of 4 hex digits |
| Private key file (`.cyskey`) | `CYSK`, version, key type, the public key in the clear, then the private key encrypted with the Project 1 format (AES-256-GCM, Argon2id) |
| Signature (`.cysig`) | `CYSG`, version, the signer's public key and a 64-byte Ed25519 signature. That is 101 bytes, shown as Base64 |

What actually gets signed is a fixed context string followed by the SHA-512 hash of the data. Hashing first lets the app sign a file of any size without loading all of it. The context string makes sure a CypherSuite signature cannot be reused as a valid signature in some other protocol.

**Key decisions.**

- **One format for every new feature.** Public keys, raw keys and streamed password files all write version 2. The only difference is the key-source field, so there is one parser and one set of tests for the chunk logic.
- **Ephemeral-static X25519, like HPKE and `age`.** The sender does not need a key pair, every message gets its own shared secret, and both public keys are tied into the file key.
- **A published streaming design instead of our own.** Our proposal called chunked encryption the riskiest part of the project. We followed STREAM exactly instead of making up our own scheme.
- **No partial output when something fails.** The app can only tell that a file was cut short once it reaches the end. So file decryption writes to a temporary file and only renames it after the final chunk checks out.
- **The public key in a key file gets checked.** We store it in the clear so the app can show it without asking for the password. After the private key is decrypted, the app computes the public key again and rejects the file if the two do not match.
- **Limits on cost, like in Project 1.** The chunk size is capped at 1 MiB and the password KDF settings use the version 1 limits. A crafted file cannot use up all the memory.
- **The app tells the user which key it needs.** When decrypting, the app reads the key source from the header and switches the "Lock with" box to match. The user does not just get a generic error.

## Implementation

The new code follows the same split as Project 1. The cryptographic core has no interface code, and the interface only calls functions in the core. X25519, Ed25519, HKDF and AES-GCM come from the `cryptography` library (version 50.0, backed by OpenSSL). Argon2id comes from `argon2-cffi` (25.1), and the interface uses PySide6 (Qt 6.12).

![CypherSuite architecture after Project 2](report2/architecture.png)

| Module | What it does | Lines |
| --- | --- | --- |
| `core/stream.py` | Format v2 header, key schedule, chunked AES-256-GCM, safe file output | 277 |
| `core/keys.py` | Key pairs, text forms, fingerprints, private key files, raw keys | 148 |
| `core/signing.py` | Ed25519 signatures over SHA-512, signature format | 77 |
| `gui/lock.py` | The "Lock with" box shared by the Text and Files tabs | 235 |
| `gui/keys_tab.py` | Making and opening key pairs and raw keys | 172 |
| `gui/sign_tab.py` | Signing and verifying text and files | 237 |
| `gui/text_tab.py`, `gui/file_tab.py` | Updated to pick v1 or v2 and to detect the key type when decrypting | 396 |
| `tests/test_project2.py` | Core tests for format v2, keys and signatures | 187 |

Line counts do not include blank lines or comments. The Files tab now streams by default. A password with the recommended settings, a public key, or a raw key all write version 2. Other Advanced mode choices still write version 1, so the Project 1 comparisons (ECB, CBC with HMAC, ChaCha20) are still there. In our test, encrypting and decrypting a 200 MiB file used at most about 38 MB of memory for the whole app.

## Security analysis

We kept the same threat model as Project 1. The attacker can read and change anything we output, whether it is being sent or stored, but cannot run code on the user's computer. Project 2 adds two new things to protect, private keys and signatures, and one new way to attack, the structure of the stream.

| Attack | How CypherSuite defends against it |
| --- | --- |
| Reading data sent to someone else's public key | The X25519 shared secret is known only to the sender's one-time key and the recipient's private key |
| Reusing one message's key for another | Every message gets a new ephemeral key pair and a new stream salt |
| Reordering, dropping or repeating chunks | The chunk counter is in the nonce, so any change fails the tag check |
| Cutting a file short at a chunk boundary | A stream without a final chunk marked with the last flag fails |
| Adding data after the end | Anything after the flagged final chunk fails |
| Changing the header (key source, chunk size, salt, one-time key) | The header is associated data for every chunk |
| Using decrypted data from a stream that later fails | Output goes to a temporary file that is only renamed after everything checks out |
| A low-order X25519 public key that forces a known shared secret | The app rejects an all-zero shared secret |
| Stealing a private key file | The private key is encrypted with Argon2id and AES-256-GCM under its own password |
| Swapping the public key inside a key file | The app computes the public key again from the decrypted private key and compares them |
| Forging or changing a signed message | Ed25519 verification fails if the message or signature changed |
| Showing a valid signature from a different key | An optional expected-signer check, and the signer's fingerprint is always shown |
| Reusing a signature in another protocol | The signed message starts with a context string that only CypherSuite uses |
| A crafted file that asks for huge amounts of memory | Chunk size is capped at 1 MiB, and KDF costs are checked before any work starts |

**What CypherSuite still does not protect against**

- **A fake public key.** There is no certificate authority or web of trust. If a user accepts an attacker's key as their friend's key, the attacker can read what they encrypt. The app shows fingerprints and tells users to compare them, but it cannot make them do it.
- **Key storage.** A private key file is only as strong as its password. Malware on the user's computer can read the key once it is unlocked.
- **Forward secrecy for the recipient.** If someone steals Bob's private key later, they can decrypt every message ever sent to that key. Only an interactive protocol, with temporary keys on both sides, avoids this.
- **Metadata.** A version 2 file shows that it was encrypted to a public key and about how large it is.
- **Careless handling of raw keys.** Nobody can guess a raw key, but anyone who copies it can decrypt.

## Testing

All 248 automated tests pass on Linux, and the linter reports no problems. GitHub Actions runs both on every push, the same as in Project 1. The table below lists the 44 new tests.

| What is tested | Tests | How |
| --- | --- | --- |
| Encrypting and then decrypting gives back the original | 10 | All three key sources at 7 sizes around the chunk boundary (empty, 1 byte, one chunk minus one, exactly one chunk, one chunk plus one, 3 chunks and 5 chunks). Also output size, different output every time, and files on disk |
| Stream attacks are caught | 10 | Cutting the file at every chunk boundary and inside a chunk, swapping chunks, dropping a chunk, adding bytes, and flipping a bit in the key source, chunk size, salt, one-time public key and last tag |
| Wrong or hostile input is rejected | 6 | Wrong password, wrong raw key and wrong private key. Wrong kind of secret. A low-order public key. A crafted header with an absurd Argon2 memory cost. A failed decryption leaves no file behind. The version 1 reader explains version 2 data |
| Keys | 6 | Text forms convert back and forth for both key types. Key files save and load, and reject a wrong password. A key file with a swapped public key is rejected |
| Signatures | 6 | Sign and verify, Base64 and hex forms, a changed message, a changed signature, a signature from an unexpected key, and garbage input |
| User interface | 6 | These drive the real window. Public-key text round trip (including the automatic switch to the right key type), raw key with the wrong key, public-key file round trip, key generation, sign and verify, and the Advanced mode fallback to version 1 |

One Project 1 test had to change. It used version byte 2 as "a future version," and version 2 is now real, so the test uses 3 instead.

We also ran the walkthrough below by hand on Linux. A script, `scripts/report2_screenshots.py`, took the screenshots. It drives the real app through each scenario with real keys and a real 256 MiB file.

## Walkthrough

The screenshots follow Alice and Bob as they make a key pair, encrypt with a public key and a raw key, and then work with large files and signatures. Eve and Mallory play the attackers.

### Key pairs and public-key encryption

![Bob generates a key pair](report2/figure-01.png)

*Figure 1. Bob makes an encryption key pair. The private key is saved to `bob-encryption.cyskey` and locked with his password. The `csx25519:` string is his public key, which he can post anywhere. Alice should check the fingerprint with him.*

![Alice encrypts to Bob's public key](report2/figure-02.png)

*Figure 2. Alice sets "Lock with" to Public key and pastes in Bob's key. The fingerprint shows up under it so she can compare it with Bob. There is no password involved.*

![Bob decrypts](report2/figure-03.png)

*Figure 3. Bob pastes the output, opens his key file and types its password. He gets the original message back.*

### Failure cases

![Eve's key cannot decrypt](report2/figure-04.png)

*Figure 4. Eve has her own valid key pair, but her private key cannot decrypt a message sent to Bob. The app shows no partial output.*

![The app asks for the right kind of key](report2/figure-05.png)

*Figure 5. Here version 2 data is pasted in while "Lock with" is set to Password. The app reads the key source from the header, switches the box to Public key and asks for the key file.*

### Raw keys

![Raw-key mode](report2/figure-06.png)

*Figure 6. Raw-key mode with a generated `cskey:` key. Show is checked so the key is visible. The key is 256 random bits, so the app does not need a slow key derivation step.*

### Large files

![A 256 MiB file encrypted to Bob](report2/figure-07.png)

*Figure 7. A 256 MiB file encrypted to Bob's public key. The app reads and writes it in 64 KiB chunks, so memory use stays small. The output is 65,607 bytes larger than the input. That is 4,096 chunks with a 16-byte tag each, plus the 71-byte header.*

![A truncated file is refused](report2/figure-08.png)

*Figure 8. We cut the last three chunks off the encrypted file. Every chunk that is left is genuine, but the new final chunk does not have the last-chunk flag. Decryption fails and no output file is left behind.*

![The complete file decrypts](report2/figure-09.png)

*Figure 9. The complete file decrypts to an exact copy of the original.*

### Signatures

![A good signature](report2/figure-10.png)

*Figure 10. Alice signs a message with her Ed25519 key. Checking it against her public key shows a good signature and her fingerprint.*

![One changed word](report2/figure-11.png)

*Figure 11. Changing "Friday" to "Monday" makes the same signature invalid.*

![A signature from the wrong key](report2/figure-12.png)

*Figure 12. Mallory signs the original text with his own key. The signature is valid on its own, but it did not come from the key the user expected, so the app rejects it.*

### The Learn tab

![The Learn tab on public keys](report2/figure-13.png)

*Figure 13. The Learn tab has two new sections. One explains how public keys, Diffie-Hellman, envelope encryption and signatures work. The other explains why files are encrypted in chunks. The glossary also has seven new terms.*

## Limitations and future work

- **No trust model.** Users swap public keys by hand and compare fingerprints. The next step would be key signing between users, or a contact list that remembers verified keys and warns when one changes.
- **No forward secrecy.** A stolen private key exposes old messages. Short-lived keys or an interactive protocol would fix this.
- **Runs from source.** There is still no installer for Windows or Linux.
- **Password meter.** It still only looks at length and character variety. It does not check lists of breached passwords.
- **Attack demo tab.** We replaced our stretch goal of an interactive attack tab with the walkthrough above. A tab where users can cut off or reorder a file themselves would make the lesson more hands-on.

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
6. Valsorda, Cartwright-Cox. [The age file encryption format (C2SP spec)](https://c2sp.org/age). Uses X25519 recipients and STREAM chunks, and was a model for our design.
7. Dworkin. [NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final), 2007.
8. Biryukov, Dinu, Khovratovich, Josefsson. [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106.html), 2021.
9. [pyca/cryptography documentation](https://cryptography.io/en/latest/) for X25519, Ed25519, HKDF and AESGCM.
10. CypherSuite Project 1 Report, [https://github.com/GraysonSparks/cyphersuite/blob/main/docs/REPORT.md](https://github.com/GraysonSparks/cyphersuite/blob/main/docs/REPORT.md).
11. COMP 5370/6370 lectures (Fall 2026) on public-key cryptography, Diffie-Hellman and digital signatures.
