# WalletTg Vanity Studio

**Vanity TON addresses for the native Telegram Gram wallet.**
A Windows application that finds TON wallets whose address ends with the text you choose
(`...TUGITA`, `...777777`, `...-SOL-`) and gives you a standard wallet that the Telegram Gram
wallet accepts, with every match verified independently before it is saved.

![WalletTg Vanity Studio: TON suffix search running](docs/images/window.png)

```
12 words (BIP39) -> PBKDF2-HMAC-SHA512 x2048 -> SLIP-0010 m/44'/607'/0'
   -> Ed25519 -> WalletTrampoline StateInit (subwallet id 0x7FFF7F11)
   -> SHA-256 -> CRC16 -> base64url address
```

## What it does

TON addresses are random, so the chance that a new wallet ends with six chosen characters is
1 in 68.7 billion. Picking such an address by hand is impossible, and an address chosen by hand
cannot be spent.

The application generates wallets in a continuous stream, keeps the ones that match your pattern,
and lets you **restore the resulting wallet in the native Telegram Gram wallet from its 12 words**.
The address in the app is the address in Telegram, backed by the same private key.

Verified in practice: wallets generated here were imported into the native Telegram Gram wallet,
received GRAM, and kept the same address.

Two wallet formats:

| Mode | Wallet | Speed on RTX 4060 Laptop |
|---|---|---|
| **12 words, BIP39** (standard) | 12-word phrase, restorable in Telegram | about 242 000 keys/s (484 000 addresses/s) |
| **Private key** (no phrase) | 32-byte key, no 12 words | about 1 400 000 keys/s (2 800 000 addresses/s) |

## Features

* **Literal text**: any ending you like, 1 to 12 Base64url characters. Popular choices: `_TON`, `_Gram`, `_DoG`, `_7777`, `_SOL_`, `TUGITA`, `777777`, `AAA999`, `-SOL-`.
* **Structural mask**: `A` uppercase, `a` lowercase, `9` digit, `-` and `_` literal, `?` any.
* **Character records**: 26 metrics, including most digits, longest uppercase run, most repeated
  letters, case alternation and distinct symbols.
* **Wanted character anywhere**: counts occurrences across the 46 mutable address symbols.
* **Positions**: end of the address, start after `UQ`, or anywhere; four case modes.
* **Near matches**: stores wallets where N of the positions matched and keeps the best 500.
* **Both address formats in one pass**: `UQ...` and `EQ...` are two forms of the same account,
  so checking both doubles the hit rate for suffixes at no extra cost.
* **Expected search time**: median, average and the 90 percent mark, recalculated from the real
  measured speed.
* **38 ready templates**, editable after choosing.
* **Independent verification**: every candidate is re-derived with Node.js and OpenSSL
  (`@scure/bip39`, `node:crypto`, `@ton/core`) before it reaches the database.
* **Encrypted secrets**: BIP39 entropy and private keys are stored only as Windows DPAPI
  ciphertext for the current user account.
* **Two languages**: English by default, Russian with one click, the choice is remembered.
* **Live telemetry**: keys per second, GPU load, temperature, power, VRAM, SM clock.
* **Self-test on start**: 64 wallets through four crypto stages plus a reference fingerprint.

### Example endings

| Ending | Symbols | Median time to the first hit on an RTX 4060 Laptop |
|---|---:|---|
| `_TON` | 4 | 24 seconds |
| `_DoG` | 4 | 24 seconds |
| `_7777` | 5 | 26 minutes |
| `_Gram` | 5 | 26 minutes |
| `_SOL_` | 5 | 26 minutes |
| `TUGITA` | 6 | 27 hours |

Every extra character multiplies the expected time by about 64. The app shows the estimate for the
pattern you type and updates it from the live speed.

## Performance

Measured on a laptop RTX 4060 (24 SMs, CUDA 13.4):

| Search | Type | Odds per key | Median time to the first hit |
|---|---|---:|---|
| `AA9999`, any two uppercase letters and four digits | Mask | 1 in 5 083 | under a second |
| `_TON` at the end | Literal | 1 in 8 388 608 | 24 seconds |
| `_7777` at the end | Literal | 1 in 536 870 912 | 26 minutes |
| `TUGITA`, case-insensitive | Literal | 1 in 536 870 912 | 26 minutes |
| `TUGITA` at the end | Literal | 1 in 34 359 738 368 | 27 hours |
| `TUGITA`, private key mode | Literal | 1 in 34 359 738 368 | 4.7 hours |

The rate is 242 000 keys per second, which is 484 000 addresses per second because UQ and EQ are checked together. The private key mode runs at 1 400 000 keys per second.

Case-insensitive matching accepts all 64 case variants of a six-letter pattern (`tugita`, `TuGiTa` and so on), two choices for each of the six letters, so its odds are 64 times better than the exact match. That is why the same word needs 27 hours in one mode and 26 minutes in the other.

In a structural mask `A` stands for any uppercase letter (26 of 64 symbols) and `9` for any digit (10 of 64), which is why `AA9999` matches one key in 5 083. Typed as literal text the same six characters would mean exactly `A`, `A`, `9`, `9`, `9`, `9`, a 34 billion to one chance, about 27 hours. Checked on the GPU: 96 hits in 500 000 keys for the mask, none for the literal.

Speed scales with the graphics card: a desktop RTX 4090 or 5090 produces several times more.
The app shows the expected time for the selected pattern and updates it from the live speed.
Keep the laptop cool: a hot GPU drops to about 2355 MHz from 3105 MHz and loses around 14 percent.

## Requirements

* Windows 10 or 11, 64-bit
* NVIDIA GeForce RTX (the build targets `sm_89`)
* Current NVIDIA driver (`nvidia-smi` recommended for telemetry)
* CUDA Toolkit 13.4 (`nvcc`); another version works through the `NVCC` environment variable
* Microsoft Visual Studio 2022 Build Tools (`vcvars64.bat`)
* Python 3.10 or newer with Tkinter
* Node.js 18 or newer

## Two ways to install

**Ready-to-run package.** Download the ZIP from
[Releases](https://github.com/tugita/wallettg-vanity-studio/releases/latest). The CUDA kernels are already built, so only Python 3.10+ and Node.js 18+ are
required: unpack, run `TEST_STUDIO.cmd`, then `START_GUI.cmd`. No CUDA Toolkit and no Visual Studio
Build Tools for this download.

**From source.** Clone the repository and let the app build the kernels on the first search, which
needs the CUDA Toolkit and the C++ build tools. This is the path described below.

## Installation

1. Clone the repository and enter the folder:

   ```
   git clone https://github.com/tugita/wallettg-vanity-studio.git
   cd wallettg-vanity-studio
   ```

2. Install the Node dependencies used by the verifier:

   ```
   install-deps.cmd
   ```

   or manually: `cd baseline` then `npm install`.

3. Check the environment:

   ```
   TEST_STUDIO.cmd
   ```

   Expected: `[OK] Source wiring, two kernels, ...` and `[OK] WalletTrampoline contract present`.

4. Start the application:

   ```
   START_GUI.cmd
   ```

   Alternatives: `python app.py` for the English interface, `python app.py --raw` to open the
   private key tab directly.

When you install from source, the CUDA kernels are compiled on the first click of START SEARCH
(5 to 15 minutes, no timeout, logs in `v20_builds/<kernel>/compile.log`). Compiled binaries are
not stored in git because they are tied to the GPU architecture and toolchain; the release ZIP
already contains them for `sm_89`. To build them explicitly, run `BUILD_TWO_KERNELS.cmd`,
and `BUILD_RAW.cmd` for the private key kernel.

## Quick start

1. Set **Search type** to `Literal text / suffix`.
2. Type the ending into **Target characters**: `_TON` takes seconds, `_7777` or `_Gram` about half an hour, `TUGITA` about a day.
3. Read the **Expected time** line under the settings.
4. Press **START SEARCH**. Matches appear in the table; double-click a row for the wallet card.
5. Press **Show 12 words**, write them down, import them into the native Telegram Gram wallet.

Full walkthrough: [docs/tutorial.en.md](docs/tutorial.en.md). Russian documentation:
[docs/install.ru.md](docs/install.ru.md) and [docs/tutorial.ru.md](docs/tutorial.ru.md).

## Documentation

| File | Language | Content |
|---|---|---|
| [docs/install.en.md](docs/install.en.md) | English | requirements, installation, first run, updating, uninstall, troubleshooting |
| [docs/install.ru.md](docs/install.ru.md) | Russian | requirements, installation, first run, updating, uninstall, troubleshooting |
| [docs/tutorial.en.md](docs/tutorial.en.md) | English | step-by-step usage of both tabs, records, near matches, safety, FAQ |
| [docs/tutorial.ru.md](docs/tutorial.ru.md) | Russian | step-by-step usage of both tabs, records, near matches, safety, FAQ |

## Technology

| Layer | Stack |
|---|---|
| Interface | Python 3.10+, Tkinter/ttk, SQLite with WAL |
| GPU search | CUDA C++ (`baseline/v12.cu`), `sm_89`, NVCC and MSVC |
| Crypto on GPU | own SHA-512 and PBKDF2 (`v20/`), SLIP-0010, TweetNaCl-style Ed25519, SHA-256 for the TON cell |
| Verification | Node.js, OpenSSL through `node:crypto`, `@scure/bip39`, `@ton/core` |
| Secrets | Windows DPAPI (`CryptProtectData`) through `ctypes` |
| Build system | `run_v20.py`: parallel NVCC, build cache keyed by SHA-256 of the inputs, RAM guard |
| Time estimates | `eta.py`: geometric distribution and binomial tails |

## Repository layout

```
START_GUI.cmd  TEST_STUDIO.cmd  BUILD_TWO_KERNELS.cmd  BUILD_RAW.cmd  install-deps.cmd
app.py            main window, tabs, tables, cards, log
raw_tab.py        private key tab
i18n.py           RU and EN translations with the language switch
eta.py            expected search time
secure_store.py   DPAPI encryption of secrets
run_v20.py        CUDA build and benchmark orchestration
cpu_build.py      CPU and RAM aware build plan
check_studio.py   preflight checks
baseline/         CUDA sources (v12.cu, filters, Ed25519, TON cell), run.mjs, raw_verify.mjs,
                  WalletTrampoline.boc, package.json
v20/              SHA-512, PBKDF2 and SLIP-0010 engine
research/         private key kernel (raw_search.cu) and benchmark harnesses
docs/             installation and tutorial in English and Russian
results/          created at the first run: the encrypted SQLite database
```

## Security

* The 12 words and the private key are the wallet. Never send them to anyone, never keep them in a
  cloud plaintext file, never show them while sharing your screen.
* Secrets are encrypted with Windows DPAPI for the current user. Reinstalling Windows or moving the
  database to another account makes them unreadable, so keep an offline copy of the 12 words.
* The database uses WAL: copy `wallets_dpapi.sqlite3` together with `-wal` and `-shm`.
* "Clear screen" only hides rows. "Delete everything from DB" is irreversible and asks for two
  confirmations.
* The repository contains no database and no compiled binaries; results stay on your machine.

## Disclaimer

The tool generates wallets for you. It does not attack, scan or interact with anybody else's
wallets or keys, and using it against other people's funds is illegal. A vanity address adds no
privacy or security: the 12 words are the only thing that matters. Use at your own risk, no
warranty is provided.

## License

MIT, see [LICENSE](LICENSE). It covers the code written for this project: the CUDA kernels,
the application, the verifier, the build system and the documentation.

Third-party parts keep their own terms:

* the BIP39 English word list follows the BIP39 specification;
* `WalletTrampoline.boc` is the contract artifact from the TON wallet contract repository;
* the Ed25519 formulas follow TweetNaCl, which is in the public domain, and the comb tables are
  generated inside this project;
* `@scure/bip39` and `@ton/core` are npm dependencies used under their own licenses.
