# WalletTg Vanity Studio

**Vanity address generator for the native TON wallet in Telegram (Gram Wallet).**
A local Windows application that finds a wallet with a chosen address ending and returns a standard
12-word BIP39 phrase that imports into Gram Wallet. Keys never leave the machine.

Short description for the project card: it finds a TON wallet whose address ends with `..._TON`,
`..._7777` or `...TUGITA` on the GPU, verifies every hit with an independent code path, and returns
a standard 12-word phrase that restores in the native Telegram wallet.

---

## Problem

A TON address is 48 characters long: impossible to memorise and hard to check by eye. That creates
two real problems for users:

1. **Address substitution.** Malware, clipboard hijacking or a fake support message replace the
   address with a look-alike, and the transfer goes to the wrong place. A meaningful ending makes
   the substitution visible immediately.
2. **Recognisability.** For a brand, an author or a project in Telegram an address should be
   memorable: `_TON`, `_Gram`, `_DoG`, `_7777` instead of a random string.

Such an address cannot be produced by hand: six chosen characters occur roughly once in 68.7 billion
attempts. Public generators either run in the cloud and ask for the seed, which is unacceptable for
a wallet, or build addresses of a different contract, so the wallet does not restore in Gram Wallet.

## Solution

The application generates wallets in a continuous GPU stream, keeps the ones matching the pattern,
and presents the result as an ordinary 12-word phrase. The wallet format is fully standard:

```
BIP39 (12 words) -> PBKDF2-HMAC-SHA512 x2048 -> SLIP-0010 m/44'/607'/0'
   -> Ed25519 -> WalletTrampoline StateInit (subwallet id 0x7FFF7F11)
   -> SHA-256 -> CRC16 -> base64url address
```

Nothing is shortened or replaced: 2048 PBKDF2 iterations, the standard derivation path, the
WalletTrampoline contract. The wallet therefore imports into the native Gram Wallet by its 12 words,
and the address matches what the application shows. Verified in practice: generated wallets received
GRAM and the address stayed the same.

## How it works

1. The user sets an ending (`_TON`, `_7777`, `_Gram`), a structural mask (`AA9999`) or a record
   metric (most digits, longest run, and so on).
2. CUDA kernels generate wallets on the GPU and discard everything that does not match the filter.
3. Every candidate is **re-verified by a second, independent code path** in Node.js and OpenSSL
   (`@scure/bip39`, `node:crypto`, `@ton/core`): the private key, the public key and the address are
   derived again. A mismatch stops the search.
4. Only after verification the entropy is encrypted with Windows DPAPI and stored in SQLite.
5. The application shows the expected time to a hit, live counters, GPU telemetry and a wallet card
   with the "Show 12 words" button.

## Key features

* **Four search types**: literal text, structural mask, 26 record metrics, a single character
  anywhere in the address.
* **Both address formats in one pass**: `UQ...` and `EQ...` are two representations of the same
  account, so checking both doubles the hit rate for suffixes at no extra cost.
* **Expected time**: median, average and the 90 percent mark, recalculated from the measured speed.
* **38 ready templates**, editable after choosing.
* **Near matches**: stores variants where N positions matched, the best 500.
* **Independent verification** of every hit instead of trusting the GPU.
* **DPAPI encryption** of secrets, SQLite with WAL, careful confirmations before deletion.
* **Two languages**: English by default, Russian with one click.
* **Mandatory self-test on start**: 64 wallets through four crypto stages plus a reference
  fingerprint. The search stays blocked until it passes.
* **Private key mode**: a wallet without BIP39, about 6 times faster, when only speed matters.

## Why the TON and Telegram ecosystem needs it

Gram Wallet is the mass entry point to TON inside Telegram. The clearer the address, the fewer
mistakes and losses for ordinary users: a person sees their own `_TON` and notices a substitution.
The tool is fully local and free, with no cloud and no seed handed to a third party.

## Technology stack

| Layer | Stack |
|---|---|
| Interface | Python 3.10+, Tkinter/ttk, event queue, SQLite in WAL mode |
| GPU search | CUDA C++, `sm_89` target, NVCC 13.x, MSVC 2022 Build Tools |
| Crypto on GPU | own SHA-512 and PBKDF2, SLIP-0010, Ed25519, SHA-256 for the TON cell |
| Independent verification | Node.js, OpenSSL via `node:crypto`, `@scure/bip39`, `@ton/core` |
| Secret protection | Windows DPAPI (`CryptProtectData`) through `ctypes` |
| Build system | `run_v20.py`: parallel NVCC, cache keyed by SHA-256 of the inputs, RAM guard |
| Time estimates | `eta.py`: geometric distribution and binomial tails |

## Results

Measured on a laptop RTX 4060 (24 SMs, CUDA 13.4):

| Ending | Keys/s | Addresses/s (UQ+EQ) | Median time to a hit |
|---|---:|---:|---|
| `_TON`, `_DoG` | 242 000 | 484 000 | 24 seconds |
| `_7777`, `_Gram`, `_SOL_` | 242 000 | 484 000 | 26 minutes |
| `TUGITA` | 242 000 | 484 000 | 27 hours |
| `TUGITA` in private key mode | 1 400 000 | 2 800 000 | 4.7 hours |

Speed scales with the graphics card: desktop RTX 4090 and 5090 cards deliver several times more.
The estimate for any pattern is visible in the application before starting.

## How to run and what it needs

* Windows 10 or 11, 64-bit
* NVIDIA RTX graphics card, driver, CUDA Toolkit 13.4, Visual Studio 2022 Build Tools
* Python 3.10+ with Tkinter, Node.js 18+

Three steps: `install-deps.cmd`, then `TEST_STUDIO.cmd` (environment check), then `START_GUI.cmd`.
CUDA kernels are built on the first click of START SEARCH, 5 to 15 minutes, logs in
`v20_builds/<kernel>/compile.log`. Documentation and a tutorial in English and Russian are in the
`docs` folder.

## Roadmap

* An `.exe` installer so Python and Node.js are not required.
* 24-word BIP39 support and multiple GPUs.
* A CLI mode for batch generation and a QR export of the address.

## Links

* Repository: https://github.com/tugita/wallettg-vanity-studio
* Documentation: `docs/install.en.md`, `docs/tutorial.en.md` (Russian versions next to them)
* Screenshot: `docs/images/window.png`
