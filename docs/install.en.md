# Installation · Установка

WalletTg Vanity Studio V22.1 - Windows 10/11 x64 + NVIDIA RTX.

---

## 1. What you need · Что нужно

| Component | Requirement | Why |
|---|---|---|
| OS | Windows 10 or 11, 64-bit | DPAPI secret encryption is Windows-only |
| GPU | NVIDIA GeForce RTX (build targets `sm_89`, Ada) | CUDA search kernels |
| Driver | current NVIDIA driver, `nvidia-smi` recommended | telemetry only, search works without it |
| CUDA Toolkit | 13.4 (`nvcc`); another version is fine via the `NVCC` environment variable | compiling the kernels once |
| C++ build tools | Microsoft Visual Studio 2022 Build Tools (`vcvars64.bat`) | NVCC needs the host compiler |
| Python | 3.10 or newer, with Tkinter (default in the python.org installer) | the GUI |
| Node.js | 18 or newer (tested on 24.x) | independent verification of every hit |
| Disk | ~150 MB + space for the database | |

The repository does not ship `node_modules` - run `install-deps.cmd` once (it calls `npm install` in `baseline/`). Without it the verifier cannot start.

---

## 2. Install

Two options:

* **Ready-to-run package**: download the ZIP from [Releases](https://github.com/tugita/wallettg-vanity-studio/releases/latest). The kernels are already
  built, so Python and Node.js are enough. Unpack and continue with step 3.
* **From source**: clone the repository, run `install-deps.cmd`, and the app builds the
  kernels on the first search (CUDA Toolkit and Build Tools required).
 · Установка

1. Copy or clone the project to a path without Cyrillic characters, for example
   `D:\TONWALLET\VanityStudio`. Do not rename or delete `baseline\`, `v20\`, `v20_builds\`,
   `research\`.
2. Open a command prompt in that folder and run the preflight check:

   ```
   TEST_STUDIO.cmd
   ```

   Expected output ends with:
   `[OK] Source wiring, two kernels, character/mask filters, no imposed compiler timeout`
   and `[OK] WalletTrampoline contract present`.

   If you see `[FAIL]`, fix that item first (most often Node.js is missing from `PATH`).

3. Install the Node dependencies (once):

   ```
   install-deps.cmd
   ```

4. Start the program:

   ```
   START_GUI.cmd
   ```

   Alternatives: `python app.py` (English UI), `python app.py --raw` (opens the second tab).

---

## 3. First run · Первый запуск

* The UI appears in **English**. The button `Русский` in the top-right corner switches to Russian;
  the choice is saved in `ui_settings.json` and restored on the next start.
* Press **START SEARCH**. If the compiled kernels do not match the sources (SHA-256 check),
  both kernels are built automatically: 5–15 minutes, no timeout, logs in
  `v20_builds\<kernel>\compile.log`.
* Before any search the GPU runs a mandatory self-test: 64 wallets, four crypto stages
  (SHA-512, PBKDF2, SLIP-0010, Ed25519) plus a reference fingerprint. Only after it passes
  does the search begin. If it fails, the search is blocked - this is protection, not a bug.
* To build manually: `BUILD_TWO_KERNELS.cmd` (search kernels) and `BUILD_RAW.cmd`
  (the private key kernel).

---

## 4. Updating · Обновление

* Replace the program files, **keep** `results\` (your database) and `v20_builds\` (built kernels).
* If the CUDA sources changed, the next start rebuilds the kernels automatically.
* Delete `ui_settings.json` to return to the English default.

---

## 5. Uninstall · Удаление

1. Close the program.
2. **Before deleting the folder**, save the 12 words of any wallet you care about, and copy
   `results\wallets_dpapi.sqlite3` together with `-wal` and `-shm` if you want a backup.
3. Delete the folder. Secrets are encrypted with Windows DPAPI for your user account, so a backup
   restored under another Windows account cannot be decrypted.

---

## 6. Install problems · Проблемы установки

| Symptom | Cause and fix |
|---|---|
| `[FAIL] Node verifier syntax` | Node.js missing or older than 18 - install it and reopen the console |
| `[FAIL] Python GUI syntax` | Python below 3.10, or the file was edited incorrectly |
| `Build failed: see compile.log` | `vcvars64.bat` path or `nvcc` missing; check the log for the first `error:` line |
| `nvcc not found` | add CUDA `bin` to `PATH` or set `NVCC=C:\...\nvcc.exe` |
| GPU self-test mismatch | the binary does not match its sources; rebuild the kernels |
| GUI does not start | run `python app.py` from a console and read the traceback |
| No GPU telemetry | `nvidia-smi` not in `PATH`; the search itself is unaffected |
| Program freezes on the first search | a kernel build is running - watch the Log tab and `compile.log` |
