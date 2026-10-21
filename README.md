# CypherSuite

A desktop app for **password-based encryption** that is friendly to people who have never used
a command-line crypto tool, and informative for people who want to see how it works.

COMP 5370/6370 Computer and Network Security, Auburn University, Fall 2026.
Team **BE4STM0DE**: Jackson Mondy, Grayson Sparks, Matthew Quivey, Brandon Washburn.

The project report, with screenshots of the app in use, is in [docs/REPORT.md](docs/REPORT.md).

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
- **Learn tab:** a plain-English explanation of how it works, the algorithms ranked (including
  ones we deliberately don't offer, like DES and RC4), and a glossary.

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
uv run pytest           # 200+ tests: every cipher × KDF round trip, tampering, wrong
                        # passwords, encodings, hostile headers, and the GUI itself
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
    suite.py            encrypt() / decrypt(): the API everything else uses
    catalog.py          strength ratings, rankings, glossary text
  gui/                  PySide6 (Qt) desktop interface
    main_window.py      Simple/Advanced switch, tabs, settings panel
    text_tab.py, file_tab.py, learn_tab.py, settings_panel.py
    jobs.py             runs key derivation off the UI thread
tests/
docs/FORMAT.md          byte-level spec of the output format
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

## Roadmap (candidates for Project 2)

- Public-key (asymmetric) encryption: X25519 / RSA-OAEP key pairs, key import and export
- Raw-key mode (bring your own key, no KDF)
- Streaming encryption for very large files (currently processed in memory)
