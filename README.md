# CypherSuite

A desktop app for **password and public-key encryption** that is friendly to people who have
never used a command-line crypto tool, and informative for people who want to see how it works.

COMP 5370/6370 Computer and Network Security, Auburn University, Fall 2026.
Team **BE4STM0DE**: Jackson Mondy, Grayson Sparks, Matthew Quivey, Brandon Washburn.

The project reports, with screenshots of the app in use:

- Project 1 (password encryption): [docs/REPORT.md](docs/REPORT.md)
- Project 2 (public keys, signatures, raw keys, streaming): [docs/REPORT-PROJECT2.md](docs/REPORT-PROJECT2.md)

## Features

- **Simple mode:** type a message (or pick a file), enter a password, and click Encrypt. It uses
  AES-256-GCM, with the key derived from the password by Argon2id.
- **Advanced mode** lets you choose:
  - Algorithm: AES or ChaCha20-Poly1305
  - Mode of operation: GCM, CBC, CTR or ECB. CBC and CTR are automatically paired with
    HMAC-SHA256; ECB is offered only to demonstrate why it is insecure.
  - Key size: 128, 192 or 256 bits
  - Key derivation function and its cost: Argon2id (time, memory, parallelism), scrypt (N, r, p)
    or PBKDF2-HMAC-SHA256 (iterations)
  - Output encoding: Base64, hex or raw binary
- **A strength rating** for the chosen settings, with the reasons behind it, plus a button that
  measures how long one password guess takes on your computer.
- **Self-describing output:** a random salt and IV/nonce plus every setting are stored in an
  authenticated header. To decrypt, paste the blob back in and enter the password; there are
  no settings to remember.
- **Tamper detection:** changing any byte of the output, header included, makes decryption fail.
- **File encryption** (drag and drop), written atomically so a crash never leaves a half-written
  file.
- **Public-key encryption (Project 2):** make an X25519 key pair in the Keys tab, share the
  `csx25519:` public key, and anyone can encrypt text or files that only your private key opens.
  It uses envelope encryption: X25519, then HKDF-SHA256, then AES-256-GCM. The private key file
  (`.cyskey`) is locked with Argon2id and AES-256-GCM under its own password.
- **Signatures (Project 2):** sign and verify text or files with Ed25519 in the Sign tab, with an
  optional check that the signature comes from the key you expect.
- **Raw-key mode (Project 2):** use a random 256-bit `cskey:` key in place of a password.
- **Streaming files (Project 2):** files are encrypted in 64 KiB chunks (the STREAM
  construction), so they never have to fit in memory. Reordered, dropped or cut-off chunks are
  detected, and a failed decryption leaves no partial file.
- **Fingerprints:** every public key shows a short fingerprint to compare with its owner.
- **Backward compatible:** data from Project 1 (format v1) still decrypts. The app reads the
  header and asks for the right password or key.
- **Learn tab:** a plain-English explanation of how it works, including public keys and chunked
  files, the algorithms ranked (including ones we deliberately don't offer, like DES and RC4),
  and a glossary.

## Getting started

### 1. Install the tools (one time)

You need [Git](https://git-scm.com/downloads) and
[uv](https://docs.astral.sh/uv/). uv installs the right Python version for you, so you don't
need to install Python separately.

| System | Install uv |
|--------|-----------|
| Windows (PowerShell) | `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 \| iex"` |
| macOS / Linux | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |

Close and reopen your terminal afterwards so the `uv` command is found.

### 2. Get the code

The repo is private, so first accept the collaborator invite in the email
GitHub sent you. Then run:

```bash
git clone https://github.com/GraysonSparks/cyphersuite.git
cd cyphersuite
```

Git will ask you to sign in to GitHub the first time. If you have the
[GitHub CLI](https://cli.github.com/), `gh repo clone GraysonSparks/cyphersuite` works too.

### 3. Install and run

```bash
uv sync                 # first time only: creates .venv and installs everything from uv.lock
uv run cyphersuite      # launches the app
```

To pick up teammates' changes later, run `git pull`, then `uv sync`, then `uv run cyphersuite`.

<details>
<summary>Without uv (plain pip)</summary>

Requires Python 3.10 or newer.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
cyphersuite                      # or: python -m cyphersuite
```
</details>

### Troubleshooting

- **Linux: "could not load the Qt platform plugin xcb"** means some Qt libraries are missing.
  On Ubuntu/Debian, run
  `sudo apt install libxcb-cursor0 libxkbcommon-x11-0 libegl1`.
- **`uv: command not found`**: reopen the terminal after installing uv.

## Development

```bash
uv run pytest           # 248 tests: every cipher × KDF round trip, tampering, wrong
                        # passwords and keys, stream truncation and reordering,
                        # signatures, hostile headers, and the GUI itself
uv run ruff check .     # lint
uv run ruff format .    # auto-format
```

GitHub Actions runs the tests on Linux and Windows for every push and pull request.

Workflow: create a branch, push it, open a pull request, and merge once CI is green.

## Layout

```
src/cyphersuite/
  core/                 cryptography; no GUI code, fully unit-tested
    kdf.py              PBKDF2 / scrypt / Argon2id, parameter limits
    ciphers.py          AES (GCM/CBC/CTR/ECB) and ChaCha20-Poly1305
    container.py        the binary header (see docs/FORMAT.md)
    encoding.py         Base64 / hex / raw, with auto-detection
    suite.py            encrypt() / decrypt(): format v1 (password)
    stream.py           format v2: X25519 / raw key / password, chunked AES-256-GCM
    keys.py             key pairs, text forms, fingerprints, private key files
    signing.py          Ed25519 signatures
    catalog.py          strength ratings, rankings, glossary text
  gui/                  PySide6 (Qt) desktop interface
    main_window.py      Simple/Advanced switch, tabs, settings panel
    text_tab.py, file_tab.py, keys_tab.py, sign_tab.py, learn_tab.py, settings_panel.py
    lock.py             the "Lock with" box: password, public key or raw key
    jobs.py             runs key derivation off the UI thread
tests/
docs/FORMAT.md          byte-level spec of formats v1 and v2, key files and signatures
scripts/                report screenshot script
```

## Design decisions

- **We use vetted libraries only.** The cryptographic primitives come from
  [`cryptography`](https://cryptography.io) (OpenSSL) and
  [`argon2-cffi`](https://argon2-cffi.readthedocs.io). CypherSuite's own code is the protocol
  around them: key derivation, header, MAC and encoding.
- **Defaults follow current guidance:** Argon2id with t=3, 64 MiB and p=4, one of the
  recommended settings in RFC 9106. The other defaults are PBKDF2 at 600,000 iterations and
  scrypt at N=2^17, r=8, p=1, following the OWASP Password Storage Cheat Sheet. The ratings
  use the same sources.
- **Unauthenticated modes are never shipped bare:** CBC, CTR and ECB get encrypt-then-MAC with
  a separate HMAC key, so there are no padding oracles and no undetected bit-flipping.
- **"Wrong password" and "tampered" give the same error** on purpose.
- **Published designs for the new parts:** ephemeral-static X25519 with both public keys in the
  HKDF context (as in HPKE, RFC 9180, and `age`), and the STREAM construction for chunks.
- **No trust model:** users exchange public keys by hand and compare fingerprints. The app
  cannot tell a real key from a fake one, and says so.

## Roadmap

- A contact list that remembers verified public keys and warns when one changes
- Packaged installers for Windows and Linux
- A password meter that checks breached-password lists
- An attack demo tab (truncate or reorder a file and watch decryption fail)
