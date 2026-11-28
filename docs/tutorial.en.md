# Tutorial · Туториал

A practical walkthrough of WalletTg Vanity Studio V22.1.
Практическое руководство по WalletTg Vanity Studio V22.1.

![Main window](images/window.png)

---

## 1. The two tabs · Две вкладки

| Tab | What it does |
|---|---|
| `12 words · BIP39` | standard wallets: BIP39 mnemonic, PBKDF2 2048, SLIP-0010, Ed25519 → ~242 000 keys/s |
| `No 12 words · private key` | private key mode: a random 32-byte key, no PBKDF2 → ~1 400 000 keys/s, no mnemonic exists |

The black tab strip at the very top switches the whole window, including its settings and counters.
Каждая вкладка имеет собственные настройки, счётчики, таблицу и журнал.

---

## 2. Your first search (12 words) · Первый поиск (12 слов)

1. **Search type** → `Literal text / suffix`.
2. **Target characters**: the ending you want. `_TON` and `_DoG` take seconds, `_7777`, `_Gram` and `_SOL_` about half an hour, `TUGITA` about a day. 1 to 12 Base64url symbols.
3. **Match position** → `At the end`.
4. **Case** → `Exact case`.
5. **Ready templates** - optional; picking one fills the fields, and you may edit them afterwards.
6. Read the **Expected time** line under the settings. It shows median, average and the 90 % mark,
   recalculated from the real measured speed.
7. Press **START SEARCH**. The counter `Keys checked` and `Keys/s` start moving.

> The BOTH format is always on: every key is checked as `UQ…` and `EQ…` - two legal text forms of
> the same account. For suffixes this **doubles** the chance at no extra cost.

---

## 3. Reading the counters · Как читать счётчики

| Tile | Meaning |
|---|---|
| `Keys checked` | generated keys |
| `Keys/s` | generation speed |
| `Addresses checked (UQ+EQ)` | keys × 2 - the real number of candidate strings |
| `GPU load`, `GPU °C`, `Power`, `VRAM`, `SM MHz` | hardware telemetry (needs `nvidia-smi`) |
| `Exact`, `Near` | saved exact results / saved near matches |

If `GPU load` is 0 % and the numbers stand still, no search is running - check the **Log** tab.

---

## 4. A match has been found · Найдена находка

* The wallet appears in **Exact matches and records** (or **Near wallets**).
* **Double-click** a row to open the card: the full address and the buttons.
* **Copy address** puts the address on the clipboard.
* **Show 12 words** asks for confirmation, decrypts the entropy in memory and shows the phrase.

**Write the 12 words down before you send anything to the address.** Without them the wallet cannot
be restored; the clipboard warning is there for a reason.

---

## 5. Records mode · Режим рекордов

**Search type** → `Character records`, then pick one of the 26 metrics (digits, uppercase runs,
dash runs, case alternation, …).

* `Minimum = 0` - save only each new maximum of the current run (recommended, full speed).
* `Minimum = N` - save everything at or above N. With a low threshold the GPU produces thousands of
  hits and the speed drops sharply, because every hit is independently verified.

---

## 6. Near matches · Похожие

Tick **Also store near matches** and set **Minimum matched positions** (for `TUGITA`, 4 means
"4 or more of the 6 positions match"). Full matches go to the exact tab, partial ones to the near
tab, where only the best 500 are kept. A low threshold slows the search down considerably - the
program warns you about it.

---

## 7. Private key mode (no 12 words) · Режим с приватным ключом

Second tab, same filters (text, mask, character, 26 records, near, all 38 templates).

1. Pick the search type and the target.
2. Press **START (no 12 words)** - about 6× faster, because PBKDF2 is skipped entirely.
3. A hit appears in the table with the type `exact` / `near` / `record`.
4. **Show private key** reveals the 32-byte key - the *only* way to control this wallet.

**Trade-off:** there is no mnemonic. A phrase import into regular TON wallets will not work, so
verify your client can import a raw key, and test with a small amount first: send a little, then
spend it back. Do not keep large amounts on such a wallet.

---

## 8. Language · Язык

Top-right button: `Русский` switches to Russian, `English` back. The choice is stored in
`ui_settings.json`. Switching rebuilds the window and **stops a running search** (already saved
results stay in the database).

---

## 9. Safety rules · Правила безопасности

* 12 words and private keys are the wallet. Never send them to anyone, never keep them in a cloud
  plaintext file, never show them while screen sharing.
* Secrets are encrypted with Windows DPAPI for your user account. Reinstalling Windows or moving
  the database to another account makes them unreadable - keep an offline copy.
* The database runs in WAL mode: copy `wallets_dpapi.sqlite3` **together with** `-wal` and `-shm`.
* **Clear screen** only hides rows. **Delete everything from DB** is irreversible and asks for two
  confirmations.

---

## 10. What to expect · Чего ожидать

| Search | Keys/s | Median time to the first hit |
|---|---:|---|
| `TUGITA` at the end, 12 words | ~242 000 | ~27 hours |
| `TUGITA`, case-insensitive | ~242 000 | ~26 minutes |
| `AA9999` at the end | ~242 000 | seconds |
| `TUGITA`, no 12 words | ~1 400 000 | ~4.7 hours |

Cooling matters: a hot laptop loses about 14 % of its speed. Aim for 70 °C or less.

---

## 11. FAQ

**The search does not start.** Check the Log tab; usually the kernels are being built, or the GPU
self-test failed.

**The address starts with `EQ` instead of `UQ`.** Both are the same account; the wallet apps show
both forms.

**`Keys/s` is much lower than 242 000.** Check the GPU temperature, close other GPU consumers, and
make sure the search is actually running (`GPU load` near 99 %).

**The program refuses to delete the database.** Stop the search first - deletion is blocked on
purpose.

**Where are the results?** `results\wallets_dpapi.sqlite3`; the GUI reads it, and the address
list can be refreshed with **Show saved / refresh**.
