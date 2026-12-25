# SMB PKG Store for PS5 (`smb-pkg-store.elf`)

A lightweight, read-only PlayStation 5 homebrew payload (FW 14.00+) that lets you browse any SMB2/SMB3 share on your local network and stream `.pkg` files straight into your existing **`pkg-manager`** (`:9090`) — with **no PC**, **no internet**, and **no double storage copy on `/data`**.

Built with [`ps5-payload-dev/sdk`](https://github.com/ps5-payload-dev/sdk) v0.50 and [`sahlberg/libsmb2`](https://github.com/sahlberg/libsmb2) 6.2.

---

## Features
- **Direct SMB → HTTP Range Streaming Proxy:** Serves a clean dark TV/controller-friendly web UI on `:8888` and proxies `.pkg` files over HTTP/1.1 `206 Partial Content` directly from `libsmb2` (`O_RDONLY`) into `pkg-manager` (`127.0.0.1:9090`).
- **Live Queue Panel:** Shows real-time install progress, speed, and Pause / Resume / Retry / Stop / Remove / Clear controls proxied from `pkg-manager`.
- **Zero Internet / Zero External Assets:** Single self-contained `.elf` (~307 KB, ~5 MB RAM at runtime). Embedded HTML/CSS/JS with no CDNs or external requests. All traffic stays strictly on your local LAN and PS5 loopback (`127.0.0.1`).
- **Zero Hardcoded Credentials:** Configure your NAS/server IP, share, subfolder, username, and password right in the **Settings** dialog (kept in RAM only) — or optionally prefill via a read-only config file at `/data/smb-pkg-store/config.ini`.
- **Folder Browser & Search:** Breadcrumb navigation, instant folder filter, file sizes, and automatic `.pkg` / archive classification.
- **Duplicate-Launch Guard:** Launching the `.elf` while it's already running won't crash — it displays a toast and reopens the browser.

---

## Safety Guarantees
- **No kernel code of its own:** `src/main.c` makes no kernel calls and applies no patches (checked by `build.py` against `main.o`). Like every payload built with `ps5-payload-sdk`, the final `.elf` also contains the SDK's standard startup runtime (`crt1`), which uses the jailbreak's kernel read/write primitive at launch for library resolution and process setup. That code comes from the SDK, not from this project, and it is the same in any SDK payload.
- **Zero writes to PS5 storage:** Never creates, modifies, or deletes files on the console (`/data/smb-pkg-store/config.ini` is opened strictly read-only with `"r"`). Never modifies `app.db` or installs Home Screen icons.
- **Zero writes to SMB:** Compiled against `libsmb2` using only `O_RDONLY`; automated build audit verifies zero `smb2_write`, `smb2_pwrite`, `smb2_mkdir`, `smb2_rmdir`, `smb2_unlink`, `smb2_rename`, or local write symbols exist in `main.o`.
- **Strict path sanitization:** Rejects `..`, `.`, backslashes, colons, control chars, and null bytes on all listing, install, and stream routes.
- **Non-persistent:** Exists purely in RAM while running. Stopping the store or rebooting leaves no trace on the console.

---

## Security Notes (read before use)
- **The web UI has no authentication.** The payload listens on `0.0.0.0:8888`. Anyone who can reach that port on your network can browse the configured share, stream files from it, change the SMB settings, queue installs, or stop the payload. A web page open in a browser on your LAN can also send requests to it.
- **Only run it on a network you trust.** Do not use it on shared, public, or guest Wi-Fi, and do not forward port 8888 from your router.
- **Use a dedicated read-only SMB account** limited to the share that holds your `.pkg` files. The password is kept in RAM only and is never returned by the API (`/api/status` reports only `has_password`).
- Stop the payload (**Stop Store**) when you are not installing.
- Only install packages you are entitled to install. This tool is a transport between your own file share and `pkg-manager`. It does not check or verify package contents.

---

## Requirements
- Jailbroken PS5 (tested on **FW 14.00**) with:
  - An ELF loader (`elfldr` on `:9021`, `pldmgr`, PS5 Upload, etc.)
  - `pkg-manager` running on `:9090` (for one-click `.pkg` installs)
- An SMB2/SMB3 share on your local network (NAS, Raspberry Pi, Windows/Linux share). A **read-only** SMB account is recommended.

---

## Quick Start
1. Download `smb-pkg-store.elf` from Releases (or build it yourself below) and send it to your PS5 via `elfldr` (`:9021`), `pldmgr`, or PS5 Upload.
2. On launch, the payload shows a toast (`SMB PKG Store v1.0.0 ready on :8888`) and opens `http://127.0.0.1:8888/` in the PS5 browser (also accessible from your phone/PC at `http://<PS5_IP>:8888/`).
3. Click **Settings**, enter your SMB server IP, share name, optional starting subfolder, username, and password, then click **Test SMB** → **Apply**.
   - *(Optional)* To skip entering settings after reboots, copy `config.ini.example` to `/data/smb-pkg-store/config.ini` (`chmod 600`) on your PS5.
4. Browse to any `.pkg` and click **Install**.
   - **Browser tab:** You can close the PS5 browser tab after clicking **Install** — the payload keeps streaming in the background.
   - **Store payload:** Do **not** click **Stop Store** (or reboot the PS5) until the install finishes, because `pkg-manager` streams chunks live from `:8888`.
   - *Tip:* If your `pkg-manager` build cannot reach `127.0.0.1:8888`, set **Stream Host for Installer** in Settings to your PS5's LAN IP.

---

## Building from Source
Dependencies (placed under `./deps`, or pass `--deps-dir <path>`):
- [`ps5-payload-sdk` v0.50](https://github.com/ps5-payload-dev/sdk/releases/download/v0.50/ps5-payload-sdk.zip) extracted to `deps/ps5-payload-sdk/`
- [`libsmb2` 6.2](https://github.com/sahlberg/libsmb2/archive/refs/tags/libsmb2-6.2.tar.gz) extracted to `deps/libsmb2-libsmb2-6.2/`
- LLVM 18 (`clang`, `ld.lld`, `llvm-ar`, `llvm-readelf`, `llvm-nm`) — on Windows, extract [`llvm-mingw` 20240619 UCRT x86_64](https://github.com/mstorsjo/llvm-mingw/releases/tag/20240619) into `deps/` (no global install needed); on Linux/macOS, install LLVM 18 on `PATH`.

```bash
python3 build.py
# Or on Windows with an existing deps directory:
py -3 build.py --deps-dir path/to/deps
```

`build.py` automatically:
1. Embeds `src/store_ui.html` into `src/store_ui.h`
2. Cross-compiles `libsmb2` into `build/libsmb2.a`
3. Compiles `src/main.c` with `-Wall -Wextra -Werror` and links `smb-pkg-store.elf`
4. Audits `main.o` for forbidden kernel/write symbols
5. Verifies every imported symbol in `smb-pkg-store.elf` resolves against PS5 `.sprx` stubs

---

## Notes & Scope
- Intended strictly for **`.pkg`** files on your own local network share. For unpacked PS5 game folder dumps, use a dedicated SMB mounter such as ShadowMountPlus.
- Reported tested on PS5 FW 14.00 by the author for launching, embedded web UI, `pkg-manager` `:9090` queue proxying, and live SMB2/3 directory listing (~4.9 MB RAM). Always test with a small `.pkg` first on your firmware/setup.
- The published `.elf` was built from this source with the toolchain described above. SHA-256 is given in each GitHub Release.
- Use at your own risk. There is no warranty (see `LICENSE`).

---

## Credits & License
- [`ps5-payload-dev/sdk`](https://github.com/ps5-payload-dev/sdk) — GPL-3.0+
- [`sahlberg/libsmb2`](https://github.com/sahlberg/libsmb2) — LGPL-2.1+
- Compatible with `ItsJokerZz`'s `pkg-manager` / `nexHEN` web queue API on `:9090`

Because this binary statically links against `ps5-payload-sdk` (GPL-3.0+) and `libsmb2` (LGPL-2.1+), this project and its distributed `.elf` binary are licensed under **GPL-3.0-or-later**. The full GNU GPLv3 text is in `LICENSE`.
