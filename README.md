# WalletTg Vanity Studio

**Vanity TON addresses for the native Telegram Gram wallet.**
A Windows desktop tool that searches for TON wallets whose address ends with the text you want —
`...TUGITA`, `...777777`, `...-SOL-` — and gives you a fully standard wallet (12 words, BIP39)
that the Telegram Gram wallet accepts, plus a fully independent verification of every match.

```
12 words (BIP39) → PBKDF2-HMAC-SHA512 ×2048 → SLIP-0010 m/44'/607'/0'
   → Ed25519 → WalletTrampoline StateInit (subwallet id 0x7FFF7F11)
   → SHA-256 → CRC16 → base64url address
```

---

## The problem it solves

TON addresses are random: the chance that a freshly generated wallet ends with six specific
characters is 1 in 64⁶ ≈ 1 : 68.7 billion. Picking a "beautiful" address by hand is impossible,
and hand-picked addresses cannot be spent.

This tool brute-forces wallets **at the hardware limit**, keeps the ones that match your pattern,
and — this is the important part — lets you **restore the resulting wallet from its 12 words in the
native Telegram Gram wallet**. The address you see in the app is the address you get in Telegram,
with the same private key.

Validated in practice: wallets generated here were imported into the native Telegram Gram wallet
and received GRAM; the address stayed identical.

Two search modes:

| Mode | Wallet format | Speed on RTX 4060 Laptop |
|---|---|---|
| **12 words · BIP39** (standard) | 12-word phrase, restorable in Telegram | ~242 000 keys/s (≈484 000 addresses/s) |
| **No 12 words · private key** (test) | 32-byte private key, no phrase | ~1 400 000 keys/s (≈2 800 000 addresses/s) |

---

## Features

* **Literal text** — `TUGITA`, `777777`, `AAA999`, `-SOL-` (1–12 Base64url characters).
* **Structural mask** — `A` uppercase, `a` lowercase, `9` digit, `-`/`_` literal, `?` any.
* **Character records** — 26 metrics: most digits, longest uppercase run, most repeated letters,
  case alternation, distinct symbols, and more.
* **Wanted character anywhere** — count occurrences across the 46 mutable address symbols.
* **Positions** — end, start after `UQ`, anywhere; four case modes.
* **Near matches** — store wallets where N of the positions matched, keep the best 500.
* **Two address formats in one pass** — `UQ…` and `EQ…` are two legal text forms of the same
  account; checking both **doubles** the hit rate for suffixes at zero extra cost.
* **Expected search time** — median, average and the 90 % mark, recalculated from the real
  measured speed (`eta.py`).
* **38 ready templates**, editable after choosing.
* **Independent verification** — every candidate is re-derived with Node.js/OpenSSL (`@scure/bip39`,
  `node:crypto`, `@ton/core`) before it is written to the database. A mismatch stops the search.
* **Encrypted secrets** — BIP39 entropy and test-mode keys are protected with Windows DPAPI
  (current user account); only ciphertext is stored.
* **Bilingual UI** — English by default, one click to Russian (`ui_settings.json` remembers it).
* **Live telemetry** — keys/s, GPU load, temperature, power, VRAM, SM clock.
* **GPU self-test** — 64 wallets, four crypto stages and a reference fingerprint on every start.

---

## How fast is it, and why not 10× faster

The honest numbers from an RTX 4060 Laptop (24 SMs, CUDA 13.4, `sm_89`):

| Search | Keys/s | Median time to the first hit |
|---|---:|---|
| `AA9999` at the end | ~242 000 | seconds |
| `TUGITA` at the end | ~242 000 | ~27 hours |
| `TUGITA`, case-insensitive | ~242 000 | ~26 minutes |
| `TUGITA`, no 12 words mode | ~1 400 000 | ~4.7 hours |

BIP39 mandates 2048 PBKDF2 iterations = 4096 SHA-512 compressions per wallet = 10.75 million
rotate/logic operations, against roughly 3.3·10¹² such operations per second on this GPU.
That puts the hardware ceiling at ≈300 000 keys/s — the application already runs at ~80 % of it.
Removing PBKDF2 completely (test mode) yields the expected 6×, not more. A faster address requires
faster hardware, not a cleverer algorithm; this is documented in the code and measured with
dedicated benchmarks.

Practical lever: **cooling**. A hot laptop loses ~14 % of its speed (2355 MHz vs 3105 MHz).

---

## Requirements

* Windows 10/11, 64-bit
* NVIDIA GeForce RTX (build targets `sm_89`)
* Current NVIDIA driver (`nvidia-smi` recommended for telemetry)
* CUDA Toolkit 13.4 (`nvcc`) — a different version works via the `NVCC` environment variable
* Microsoft Visual Studio 2022 Build Tools (`vcvars64.bat`)
* Python 3.10+ with Tkinter
* Node.js 18+

---

## Installation

1. Clone and enter the folder:

   ```
   git clone https://github.com/<you>/walletg-vanity-studio.git
   cd walletg-vanity-studio
   ```

2. Install the Node dependencies (needed by the independent verifier):

   ```
   install-deps.cmd
   ```

   or manually: `cd baseline && npm install`

3. Check the environment:

   ```
   TEST_STUDIO.cmd
   ```

   Expected: `[OK] Source wiring, two kernels, ...` and `[OK] WalletTrampoline contract present`.

4. Start:

   ```
   START_GUI.cmd
   ```

   Alternatives: `python app.py` (English), `python app.py --raw` (opens the private-key tab).

The CUDA kernels are **built on the first click of START SEARCH** (5–15 minutes, no timeout,
logs in `v20_builds/<kernel>/compile.log`). To build them explicitly:
`BUILD_TWO_KERNELS.cmd`, and for the test mode `BUILD_RAW.cmd`.

---

## Quick start

1. **Search type** → `Literal text / suffix`.
2. **Target characters** → `TUGITA`.
3. Watch the **Expected time** line; it adapts to your measured speed.
4. Press **START SEARCH**. Matches appear in the table; double-click for the card.
5. **Show 12 words**, write them down, import them into the native Telegram Gram wallet.

Full walkthrough: [docs/tutorial.en.md](docs/tutorial.en.md) · Установка и туториал по-русски:
[docs/install.ru.md](docs/install.ru.md), [docs/tutorial.ru.md](docs/tutorial.ru.md).

---

## Documentation

| File | Language | Content |
|---|---|---|
| [docs/install.en.md](docs/install.en.md) | English | requirements, installation, first run, updating, uninstall, troubleshooting |
| [docs/install.ru.md](docs/install.ru.md) | Русский | то же самое |
| [docs/tutorial.en.md](docs/tutorial.en.md) | English | step-by-step usage of both tabs, records, near matches, safety, FAQ |
| [docs/tutorial.ru.md](docs/tutorial.ru.md) | Русский | то же самое |

---

## Technology

| Layer | Stack |
|---|---|
| UI | Python 3.10+, Tkinter/ttk, SQLite (WAL) |
| GPU search | CUDA C++ (`baseline/v12.cu`), `sm_89`, NVCC + MSVC |
| Crypto on GPU | own SHA-512/PBKDF2 (`v20/`), SLIP-0010, TweetNaCl-style Ed25519, SHA-256 for the TON cell |
| Verification | Node.js, OpenSSL via `node:crypto`, `@scure/bip39`, `@ton/core` |
| Secrets | Windows DPAPI (`CryptProtectData`) through `ctypes` |
| Build system | `run_v20.py` — parallel NVCC, build cache keyed by SHA-256 of the inputs, RAM guard |
| Estimates | `eta.py` — geometric distribution, binomial tails |

---

## Repository layout

```
START_GUI.cmd  TEST_STUDIO.cmd  BUILD_TWO_KERNELS.cmd  BUILD_RAW.cmd  install-deps.cmd
app.py            main window, tabs, tables, cards, log
raw_tab.py        "no 12 words" tab
i18n.py           RU↔EN translations and the language switch
eta.py            expected search time
secure_store.py   DPAPI encryption of secrets
run_v20.py        CUDA build/benchmark orchestration
cpu_build.py      CPU/RAM aware build plan
check_studio.py   preflight checks
baseline/         CUDA sources (v12.cu, filters, Ed25519, TON cell), run.mjs, raw_verify.mjs,
                  WalletTrampoline.boc, package.json
v20/              SHA-512 / PBKDF2 / SLIP-0010 engine
research/         raw-key kernel (raw_search.cu) and benchmark harnesses
docs/             installation and tutorial, English and Russian
results/          created at first run: the encrypted SQLite database
```

---

## Security

* The 12 words and the private key **are** the wallet. Never send them to anyone, never keep them
  in a cloud plaintext file, never show them while sharing your screen.
* Secrets are encrypted with Windows DPAPI for the current user. Reinstalling Windows or moving the
  database to another account makes them unreadable — keep an offline copy of the 12 words.
* The database uses WAL: copy `wallets_dpapi.sqlite3` **together with** `-wal` and `-shm`.
* "Clear screen" only hides rows. "Delete everything from DB" is irreversible and asks for two
  confirmations.
* This repository intentionally contains **no** database and **no** compiled binaries; results stay
  on your machine.

---

## Disclaimer

The tool generates wallets **for you** — it does not attack, scan or interact with anybody else's
wallets or keys. Using it against other people's funds is illegal. Vanity addresses do not add
privacy or security: treat the 12 words as the only thing that matters. Use at your own risk;
no warranty is provided.
