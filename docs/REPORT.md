# CypherSuite: Project 1 Report

COMP 5370/6370 Computer and Network Security · Team BE4STM0DE: Jackson Mondy, Grayson Sparks, Matthew Quivey, Brandon Washburn

October 2026

## Summary

CypherSuite is a desktop app that encrypts text and files with a password, delivered as proposed with the core scope and two stretch goals. A first-time user can encrypt a message in three steps: type it, enter a password, and click Encrypt. A more experienced user can switch to Advanced mode and pick the cipher (AES or ChaCha20-Poly1305), the mode of operation (GCM, CBC, CTR or ECB), the key size, the password-based key derivation function (Argon2id, scrypt or PBKDF2) and its cost, and the output encoding.

Every output carries its own settings, salt and nonce in an authenticated header, so decrypting needs only the password. Changing any byte of the output, including the header, makes decryption fail. The app rates the strength of each configuration and explains why, and a Learn tab ranks the algorithms in plain English. The code is about 1,800 lines of Python, covered by 204 automated tests that run on Windows and Linux.

## Introduction and goals

Encrypting data well takes more than picking a strong cipher. Command-line tools such as OpenSSL expect the user to know which mode to choose, how to turn a password into a key, and which flags to pass. Choose wrong and the result looks encrypted but isn't safe: ECB leaks patterns, an unauthenticated mode lets an attacker alter data unnoticed, and a fast hash turns a password into a key an attacker can brute-force.

Our proposal set three goals:

1. Learn how the major symmetric algorithms, modes and key derivation functions work by implementing a tool around them.
2. Give users of any skill level a friendly interface, so nobody has to memorize command-line arguments.
3. Inform users about the strength of what they choose, especially less technical users.

| Proposed | Delivered |
| --- | --- |
| Symmetric encryption of text (AES) | Yes: AES-128/192/256 plus ChaCha20-Poly1305 |
| Selectable mode of operation | Yes: GCM, CBC, CTR, ECB |
| Password-based keys via PBKDF2, scrypt, Argon2 | Yes, with adjustable cost parameters |
| Random salt and IV stored as a header | Yes, and the header is authenticated |
| Output encoding: hex, raw, Base64 | Yes, with automatic detection on decrypt |
| Stretch: file encryption | Yes |
| Stretch: Simple and Advanced modes | Yes |
| Stretch: strength ranking and algorithm information | Yes: per-configuration rating and a Learn tab |
| Stretch: asymmetric and raw-key encryption | Deferred to Project 2 |

## Background

CypherSuite puts into practice the material from the course's cryptography unit: block cipher modes (Lecture 5), message integrity and MACs (Lectures 5–8), and the recommendation to use AES-256 in GCM mode.

**Block ciphers and modes.** AES encrypts one 16-byte block at a time. A mode of operation decides how longer data is handled:

- **ECB** encrypts each block independently, so identical plaintext blocks produce identical ciphertext blocks. That leaks structure, which our walkthrough shows directly.
- **CBC** XORs each block with the previous ciphertext block, starting from a random IV. It needs padding, and without a MAC it is open to padding-oracle attacks.
- **CTR** encrypts a counter to make a keystream, turning AES into a stream cipher. Reusing a nonce under the same key reveals the XOR of two plaintexts.
- **GCM** is CTR plus a built-in authentication tag. This is authenticated encryption with associated data (AEAD): it detects any change to the ciphertext, and to extra data such as a header.

**ChaCha20-Poly1305** is an AEAD stream cipher used in TLS 1.3 and WireGuard. It is fast on hardware without AES instructions.

**MACs.** A message authentication code is a keyed checksum. With CBC and CTR we apply HMAC-SHA256 to the ciphertext after encrypting (encrypt-then-MAC), the order that resists padding-oracle and bit-flipping attacks.

**Key derivation.** A password is not a key: it is short, guessable and not uniformly random. A key derivation function (KDF) mixes the password with a random salt and is deliberately expensive, so each attacker guess costs real time. PBKDF2 is only CPU-hard; scrypt and Argon2id are also memory-hard, which blunts GPU and ASIC attacks. The salt makes the same password produce a different key every time, and the nonce (or IV) makes the same message encrypt differently every time.

## Design

The user supplies only a password; everything else needed to decrypt travels inside the output. Encryption runs in five steps:

1. Generate a fresh random 16-byte salt and a random nonce or IV (12 bytes for GCM and ChaCha20, 16 for CBC and CTR, none for ECB).
2. Run the chosen KDF on the password and salt. For AEAD ciphers it produces the cipher key; for CBC, CTR and ECB it produces the cipher key plus a separate 32-byte HMAC key.
3. Build the header: a `CYSU` signature, a version number, the cipher, mode, key size, KDF and its three cost parameters, the salt and the nonce.
4. Encrypt. AEAD ciphers take the header as associated data; the other modes encrypt, then compute HMAC-SHA256 over the header and ciphertext.
5. Output `header || ciphertext || tag`, then encode it as Base64 (the default for text), hex, or raw bytes (the default for files).

Decryption reverses this: detect the encoding, parse the header, derive the key with the stored settings, and verify the tag before releasing any plaintext.

| Bytes | Field | Values |
| --- | --- | --- |
| 0–3 | Signature | ASCII `CYSU` |
| 4 | Version | 1 |
| 5 | Algorithm | 1 = AES, 2 = ChaCha20-Poly1305 |
| 6 | Mode | 0 = built in, 1 = GCM, 2 = CBC, 3 = CTR, 4 = ECB |
| 7–8 | Key size (bits) | 128, 192 or 256 |
| 9 | KDF | 1 = PBKDF2, 2 = scrypt, 3 = Argon2id |
| 10–21 | KDF cost | three 32-bit values, e.g. Argon2id time, memory (KiB), parallelism |
| 22 onward | Salt, nonce | length-prefixed, 16-byte salt and 0–16-byte nonce |

A GCM header is 52 bytes. The full layout is in [`docs/FORMAT.md`](FORMAT.md).

**Key decisions.**

- **The header is authenticated.** Because it is AEAD associated data or covered by the HMAC, an attacker can't lower the KDF cost or switch the mode without decryption failing.
- **No mode ships without integrity.** CBC, CTR and ECB always get encrypt-then-MAC with a key separate from the encryption key.
- **One error for two failures.** A wrong password and tampered data produce the same message, so the app doesn't tell an attacker which happened.
- **Safe defaults.** Simple mode uses AES-256-GCM with Argon2id at 3 passes, 64 MiB and 4 lanes, a recommended setting from RFC 9106. The other KDF defaults follow the OWASP Password Storage Cheat Sheet: PBKDF2 at 600,000 iterations and scrypt at N = 2^17, r = 8, p = 1.
- **Bounded costs.** The app rejects KDF parameters outside fixed ranges (for example Argon2id memory up to 2 GiB) before deriving anything, so a crafted file can't make it hang or exhaust memory.
- **ECB stays in, labeled Broken.** It exists to demonstrate the weakness, matching the proposal's education goal.

## Implementation

CypherSuite is written in Python 3 and split into a cryptographic core with no interface code and a desktop interface on top of it. We implemented no cryptographic primitive ourselves. AES, ChaCha20-Poly1305, PBKDF2 and HMAC come from the `cryptography` library (version 50, backed by OpenSSL), Argon2id from `argon2-cffi` (25.1), and scrypt from Python's `hashlib`. Our code is the protocol around those primitives: key derivation, the header, the MAC, encoding and the user interface.

The interface uses PySide6 (Qt 6.12), the official Python binding for Qt, which looks native on Windows and Linux. Key derivation runs on a background thread, because a strong KDF setting deliberately takes noticeable time and would otherwise freeze the window. Dependencies are pinned in a lock file and managed with uv, so every teammate installs identical versions.

![CypherSuite architecture: interface, core, libraries](report/architecture.png)

Only the core touches key material, and only the KDF and cipher modules call the cryptographic libraries.

| Module | Responsibility | Lines |
| --- | --- | --- |
| `core/kdf.py` | PBKDF2, scrypt and Argon2id; allowed parameter ranges | 122 |
| `core/ciphers.py` | AES modes and ChaCha20-Poly1305; padding | 99 |
| `core/container.py` | Packing and parsing the header | 69 |
| `core/encoding.py` | Base64, hex and raw, with auto-detection | 47 |
| `core/suite.py` | `encrypt()` and `decrypt()`: KDF, cipher and HMAC together | 90 |
| `core/catalog.py` | Strength ratings, rankings, glossary text | 234 |
| `gui/main_window.py` | Window, Simple/Advanced switch, tabs | 89 |
| `gui/settings_panel.py` | Advanced settings, live rating, KDF timing | 230 |
| `gui/text_tab.py`, `gui/file_tab.py` | Encrypting and decrypting text and files | 281 |
| `gui/learn_tab.py`, `gui/widgets.py`, `gui/jobs.py` | Learn tab, password strength meter, background work | 188 |
| `tests/` | Automated tests | 279 |

Lines exclude blanks and comments.

## Security analysis

With the default settings, an attacker who holds the encrypted output can recover the plaintext only by guessing the password, and every guess costs a full Argon2id derivation. We assume the attacker can read and modify the output at will (in email, chat or cloud storage), but cannot see the password or run code on the user's machine.

| Attack | Defense in CypherSuite |
| --- | --- |
| Offline password guessing | Memory-hard KDF (Argon2id, 64 MiB per guess by default); the app measures and reports guesses per day |
| Precomputed tables (rainbow tables) | A random 16-byte salt per encryption |
| Same message gives same output | A random nonce or IV per encryption |
| Modifying ciphertext (bit-flipping in CTR) | GCM and Poly1305 tags; HMAC-SHA256 for CBC and CTR |
| Padding oracle on CBC | Encrypt-then-MAC: the MAC is checked before any unpadding |
| Downgrading the settings in the header | The header is authenticated, so any change fails decryption |
| Learning whether the password or the data was wrong | One identical error for both |
| A crafted file that demands huge KDF cost | Parameters checked against fixed limits before any work |
| Pattern leakage from ECB | Rated Broken in the app and shown in the walkthrough |

**What CypherSuite does not protect against:**

- **Weak passwords.** No KDF saves a password like `password`. The strength meter warns about it but doesn't block it.
- **A compromised computer.** Malware or a keylogger can capture the password as it's typed.
- **Plaintext left in memory.** Python can't reliably wipe secrets from memory once they're used.
- **Nonce collisions at huge scale.** Random 96-bit nonces are safe for any realistic number of messages per password, since every encryption also gets a fresh salt and therefore a fresh key.

## Testing

All 204 automated tests pass on both Windows and Linux. They run on every push to GitHub through GitHub Actions, with Python 3.12, alongside a linter. Most tests are generated by running one check against all 24 combinations of cipher configuration (8) and KDF (3).

| What is tested | Tests | How |
| --- | --- | --- |
| Encrypt, then decrypt, gives back the original | 125 | All 24 combinations × 5 messages (empty, 1 byte, exactly one block, multi-block Unicode, all 256 byte values), plus every encoding |
| Wrong password is rejected | 24 | Every combination |
| Tampering is detected | 24 | Flips each byte of a sample output in turn, over 3,000 modified outputs in all; each must fail |
| Bad or hostile input is rejected | 15 | Invalid settings, non-CypherSuite text, truncated data, excessive KDF cost, a future format version, empty password |
| Format properties | 3 | Header byte layout matches the spec; salt and nonce differ every time; ECB repeats blocks while GCM does not |
| Strength ratings | 4 | Defaults rate Strong, ECB rates Broken, KDF thresholds follow OWASP, password estimates |
| User interface | 9 | Drives the real window: text and file round trips, wrong password message, mismatched passwords, ECB warning, ChaCha20 controls, refusing to overwrite the source file |

The interface tests run Qt without a visible window, so they also run on the GitHub servers. We also tested by hand on Linux: launching the app, then each scenario shown in the walkthrough below.

## Walkthrough

The screenshots below follow a user from a first encryption in Simple mode, through the failure cases, to Advanced mode, files and the Learn tab. All were taken from the running app on Linux.

### Simple mode

![Simple mode after encrypting a message](report/figure-01.png)

*Figure 1. Simple mode after encrypting a message. The user typed a message and a password; the output is Base64 that can be pasted into email or chat. The message under the output names the settings used.*

![The same message decrypted](report/figure-02.png)

*Figure 2. Clicking "Move to input" and then Decrypt restores the message. No settings were chosen: they were read from the header.*

### Failure cases

![Decrypting with the wrong password](report/figure-03.png)

*Figure 3. Decrypting with the wrong password fails and shows no partial output.*

![Decrypting after one character was changed](report/figure-04.png)

*Figure 4. One character of the ciphertext was changed and the correct password entered. The authentication tag no longer matches, so decryption is refused with the same message as a wrong password.*

![A weak password with a mismatched confirmation](report/figure-05.png)

*Figure 5. The strength meter flags "password" as very weak, and encryption is blocked because the confirmation doesn't match.*

### Advanced mode

![Advanced mode with the recommended settings](report/figure-06.png)

*Figure 6. Advanced mode opens the settings panel on the recommended configuration, rated Strong, with the reasons listed.*

![ChaCha20-Poly1305 with scrypt and hex output](report/figure-07.png)

*Figure 7. ChaCha20-Poly1305 with scrypt and hex output. The mode box is empty because ChaCha20-Poly1305 has its mode built in; the panel shows scrypt's memory cost (128 MiB).*

![ECB revealing repeated blocks](report/figure-08.png)

*Figure 8. Why ECB is rated Broken. The input repeats the 16-byte block "YELLOW SUBMARINE" four times, and the hex output repeats the same 32-character group (`802db251…845ef638`) four times. Anyone can see the plaintext's structure without the key.*

![A weak KDF setting and its measured cost](report/figure-09.png)

*Figure 9. PBKDF2 at 10,000 iterations is rated Weak. Measuring shows 1.2 ms per derivation, about 75 million password guesses a day per CPU core. The recommended Argon2id setting took about 30 ms per guess on the same machine, roughly 25 times slower for an attacker.*

### Files and the Learn tab

![Encrypting a file](report/figure-10.png)

*Figure 10. Encrypting a file saves a new .cys file and leaves the original untouched.*

![Decrypting the file](report/figure-11.png)

*Figure 11. Decrypting the .cys file restores a byte-for-byte copy of the original.*

![The Learn tab](report/figure-12.png)

*Figure 12. The Learn tab explains in four steps how the app protects data.*

![Algorithm rankings in the Learn tab](report/figure-13.png)

*Figure 13. The rankings cover the ciphers we offer and legacy ones we deliberately don't (3DES, DES, RC4), with the reason for each rating.*

## Limitations and future work

The main limits of this version are practical rather than cryptographic:

- **Files are processed in memory.** Very large files need as much RAM as their size; the app warns above 1 GiB. Streaming encryption in fixed-size chunks would remove this limit.
- **Run from source.** Teammates and users install Python dependencies with uv; there is no installer yet.
- **Rough password estimate.** The strength meter judges length and character variety; it doesn't check dictionaries or breached-password lists.
- **No key management.** Every key comes from a password; there is no way to use a raw key or a key pair.

The proposal's remaining stretch goals make a natural Project 2:

1. Public-key encryption (X25519 key exchange or RSA-OAEP), with key generation, import and export.
2. A raw-key mode for users who manage their own keys.
3. Streaming file encryption, so file size is no longer limited by memory.
4. Packaged installers for Windows and Linux.

## Team contributions and AI use

| Team member | Contributions |
| --- | --- |
| Jackson Mondy | [to fill in] |
| Grayson Sparks | [to fill in] |
| Matthew Quivey | [to fill in] |
| Brandon Washburn | [to fill in] |

**AI use statement (draft, edit to match what you did).** We used Claude, an AI assistant made by Anthropic, during this project. It generated most of the application code, the automated tests, the screenshots in the walkthrough and a first draft of this report. [Describe how the team directed, reviewed, tested and revised that work.]

## References

1. Biryukov, Dinu, Khovratovich, Josefsson. [RFC 9106: Argon2 Memory-Hard Function for Password Hashing](https://www.rfc-editor.org/rfc/rfc9106.html), 2021. Section 4 gives the t = 3, 64 MiB, p = 4 setting used as our default.
2. OWASP. [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Source of the Argon2id (19 MiB, t = 2, p = 1), scrypt (N = 2^17, r = 8, p = 1) and PBKDF2 (600,000 iterations) minimums.
3. Percival, Josefsson. [RFC 7914: The scrypt Password-Based Key Derivation Function](https://www.rfc-editor.org/rfc/rfc7914.html), 2016.
4. Nir, Langley. [RFC 8439: ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html), 2018.
5. Dworkin. [NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final), 2007.
6. Dworkin. [NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation](https://csrc.nist.gov/pubs/sp/800/38/a/final), 2001.
7. Krawczyk, Bellare, Canetti. [RFC 2104: HMAC](https://www.rfc-editor.org/rfc/rfc2104.html), 1997.
8. [pyca/cryptography documentation](https://cryptography.io/en/latest/).
9. [argon2-cffi documentation](https://argon2-cffi.readthedocs.io/).
10. [Qt for Python (PySide6) documentation](https://doc.qt.io/qtforpython-6/).
11. COMP 5370/6370 lectures 5–8 (Fall 2026): block cipher modes, MACs and authenticated encryption.
