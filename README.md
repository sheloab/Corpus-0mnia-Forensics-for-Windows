# Corpus-0mnia Forensics (C0F) — Windows

> *Looking for the Linux collector? See [C0F-Linux](https://github.com/sheloab/Corpus-0mnia-Forensics).*

**When a system is compromised, you can no longer trust its own tools. Zero trust in the host—full integrity for the evidence.**

**Corpus-0mnia Forensics (C0F)** is a portable **Windows live-response evidence collector**: one folder, one command, any Windows host.

* **Self-Contained & Signature-Verified:** C0F brings its own standalone tools (`x64`, `x86`) and checks their cryptographic signatures at every start—so you need not trust native Windows binaries that may have been tampered with.
* **Cryptographic Chain of Custody:** Every collected file receives a **SHA-256** hash before the archive is made, proving later that the evidence was not altered after collection.
* **Full Execution Transparency:** A few items still rely on native OS utilities or system APIs. C0F's own tools are listed in the result with their SHA-256.

**Start here: [docs/STEP-BY-STEP.md](docs/STEP-BY-STEP.md)** - download, verify, run with one command, read the result.

What is new, what was tested and the known limits: [docs/RELEASE-NOTES.md](docs/RELEASE-NOTES.md). Signed kits are under
**Releases**; the source here can be newer than the latest signed kit. More: [docs/GUIDE.md](docs/GUIDE.md),
[docs/REFERENCE.md](docs/REFERENCE.md).

> **IMPORTANT - STORAGE: a collection needs extra disk space.** `c0f.exe` writes the evidence to a working folder
> *before* packing it, so the folder and the finished archive exist at the same time: plan for about **twice the
> collected size**, plus the **RAM image (as large as the installed memory)**. A small server needs a few GB; a busy
> system (large event logs, `$MFT`, browser profiles, databases, containers) can need tens of GB or more. Choose
> an output folder on a **separate disk** (USB disk, network share), not the disk you are examining. The start screen shows the space
> needed and the free space; if space runs low the run stops cleanly and archives what it has.

> **ANTIVIRUS / EDR.** `c0f-ntfs` reads the volume directly and WinPmem loads a kernel driver, so security products can treat
> them as suspicious: Microsoft Defender has flagged a build of `c0f-ntfs` with a generic machine-learning detection
> (`Trojan:Win32/Bearfoos.A!ml`, a known false-positive class) and quarantined it. If a kit file is quarantined, `c0f.exe`
> reports a failed kit check: the collection still runs and the report says so, but the result is less trustworthy. Before an acquisition: run from external media, ask the
> security team to allow the kit folder (or its SHA-256 values from `SHA256SUMS`), and confirm with `c0f.exe --verify`.
> Do not turn protection off system-wide on the machine you are examining. A detection of the RAM driver or of a file with a
> spoofed name inside the evidence is expected: the copy is reported as failed with the reason, not hidden.

## Quick start: one command collects everything

You do **not** name any file, folder or system: the collection list is built in.

1. Copy the whole `C0F-KIT` folder to external media (a USB disk with free space; see the storage notice above).
2. On the target Windows system, open the `C0F-KIT` folder and **double-click `C0F.cmd`** (it asks for Administrator rights by itself),
   or run `c0f.exe` from an elevated prompt.
3. C0F checks its own files first (a failed check shows a warning and the run continues), then asks seven questions. Press **Enter** at each one to accept the default:

| # | Question | Default if you press Enter |
|---|---|---|
| 1 | Memory dump (the screen shows the installed RAM; about the same amount of extra storage is needed) | the dump is taken; `N` skips it |
| 2 | Incident ID (letters, digits, `.` `_` `-`, max 64) | date-time stamp, e.g. `20261217-101530` |
| 3 | Incident name (free text, max 120) | `C0F for Windows on 2026-12-17 10:15:30` |
| 4 | Collector name (free text, max 64) | `anonymous` |
| 5 | Output folder | `<kit folder>\<hostname>`; `N` lets you type another path |
| 6 | Containers: also the container filesystems and volume data (asked only if Docker or Podman is found; images are not saved) | `N` (no answer in 2 minutes = `N`) |
| 7 | Database forensic data (asked only if a database is found) | `N` (no answer in 2 minutes = `N`) |

4. Type `YES` at the warning screen (`NO`, `X` or Ctrl+C leaves) and wait; a line shows the progress. `errors.csv` lists the likely cause and the fix of every error. The result is **one encrypted archive** next to the kit (password = the real short host
   name), with a report, a chain-of-custody file and a SHA-256 file beside it.

![C0F for Windows: a normal run from the start to the archive](docs/demo-c0f.svg)

*A real run of C0F 0.4.3 on Windows 11 (38 min 33 s from `YES` to the end with 6 GB of memory, 22 min of it for the encrypted archive and its test; the waiting times are shortened in the animation). The same run as text:
[docs/DEMO-C0F.md](docs/DEMO-C0F.md).*

Without questions: copy `c0f.conf.template` to `c0f.conf`, write the answers, and run `c0f.exe --unattended` (or `--unattended E:\answers.conf`).
To check the kit only: `c0f.exe --verify` (writes `kit_verify_report.log`).

### If something goes wrong

Start C0F with a double-click on `C0F.cmd`. It asks for Administrator rights by itself.

| What you see | Why | What to do |
|---|---|---|
| `WARNING: C0F is NOT running with administrator rights` | `c0f.exe` was started from a normal prompt, or the question of Windows was answered with No | the run continues, but memory, the raw disk and some system data are missing: start `C0F.cmd` and answer Yes |
| `WARNING: THE KIT CHECK FAILED` | a kit file is missing or changed, often removed by the antivirus | allow the kit files in the antivirus / EDR (SHA-256 values in `SHA256SUMS`), copy a fresh kit, check it with `c0f.exe --verify` |
| `WARNING: probably not enough free space` | the output disk may be too small | type `N` at the output folder question and choose a bigger external disk |
| `C0F-E010` in `errors.csv` or a log | a helper program was blocked or removed, usually by antivirus, EDR or AppLocker | look in the log of that product, allow the kit files, run again |
| `C0F-E017` in `errors.csv` or a log | the memory driver did not load (Secure Boot, HVCI or a security product) | allow the driver, or take the memory from the hypervisor; everything else is still collected |
| the progress line stands still | one very large step or a slow disk | wait: the clock in the line keeps counting |
| exit code 6 | the archive could not be created | free space and run again; the working folder is kept and is **not encrypted** |

All messages and error codes: [docs/STEP-BY-STEP.md](docs/STEP-BY-STEP.md). Need help? Send `C0F_<run ID>.support.log`, which is beside the archive. It
holds no host name, address, user name or password.

`c0f-ntfs` (below) is a separate **advanced** tool for an analyst who wants one specific file or the `$MFT`; it is not needed for a normal collection.

## c0f-ntfs (advanced: copy one specific file)

Opens the volume (`\\.\X:`) read-only and copies files straight from the NTFS structures, so files that Windows
keeps locked (registry hives, event logs, `$MFT`, `$UsnJrnl`, `pagefile.sys`) can be collected without any Windows tool.

| Command | What it does |
|---|---|
| `c0f-ntfs info X:` | volume details |
| `c0f-ntfs copy X: <path-in-volume> <out-file> [stream]` | copy one file (or one alternate data stream) |
| `c0f-ntfs list X: <list-file> <out-dir> <log.csv>` | copy every path in a list (one `path[\|stream]` per line, UTF-8), with a log |
| `c0f-ntfs mft X: <out-dir>` | copy `$MFT`, then write `mft.csv` and a bodyfile **from that copy** (every hard-link name gets a row) |
| `c0f-ntfs usn X: <out-file>` | copy `$Extend\$UsnJrnl:$J` (sparse head skipped) |
| `c0f-ntfs memscan <out-dir>` | live memory of the running programs: `injected-code.csv` (code outside the program files, hidden images, threads) and `code-patches.csv` (system libraries that differ from the file on disk) |
| `c0f-ntfs handles <out-dir>` | `handles.csv` (open handles with their target) and `named-pipes.csv` |
| `c0f-ntfs kernel <out-dir>` | `kernel-modules.csv` (loaded kernel modules) and `kernel-state.csv` (trust state of the kernel) |

In the kit the program is `bin\c0f-ntfs-x86_64.exe` (`bin\c0f-ntfs-i686.exe` on 32-bit Windows). Run it from an Administrator prompt and
write the output to another disk. `memscan`, `handles` and `kernel` need no drive letter; the folder must exist. `c0f.exe` runs all of this by itself.

- Every file is hashed (SHA-256 + MD5) while reading and verified after writing; nothing is ever written to the examined volume.
- Every run starts with a `tool=` line naming the program and its own hash, to compare with the signed `SHA256SUMS`.
- Exit codes: `0` ok, `1` partial (see the log), `2` usage, `3` volume error.
- Static programs for x86_64 and i686; only `KERNEL32.DLL` and `MSVCRT.DLL` are imported (checked at build time).
- Hostile or damaged records are bounds-checked and must not crash the program (fuzz tests in `tests/`).

![c0f-ntfs demo run](docs/demo.svg)

*A real run on a Windows Server 2022 volume: [docs/DEMO.md](docs/DEMO.md) has the full transcript.*

**Tested on:** Windows Server 2022 and 2012 R2, Windows 11, Windows 10 32-bit (both programs, real volumes) and Wine. On Server 2022 copies equal Windows' own SHA-256
for normal files, hard links, sparse files, alternate data streams, Unicode names and a 334-character path;
locked registry hives, event logs and `pagefile.sys` copy.

## c0f.exe

One folder, one command, own trusted static programs, no dependency on the programs of the machine under examination:

* catalog-driven collection in order of volatility, per-item time limit, failures and not-collected lists, chain of custody, tools-used list, disk-space estimate before the run
* RAM image first (WinPmem; question 1 skips it), then live data: processes, modules, injected code, open handles, network (IPv4 and IPv6), SMB sessions and shares, services, scheduled tasks, WMI subscriptions, drives, users, registry values, updates, BitLocker, Defender, installed programs
* the same collection from a mounted disk image or a disk of another computer, without live data: `c0f.exe --image E:`
* raw copy (through the raw NTFS reader, so locked files work) of registry hives with transaction logs, event logs (all `.evtx` files, original plus parsed CSV), Prefetch, LNK and Jump Lists, SRUM, browser data, WebCache, Windows Search, scheduled tasks, WMI, PowerShell history, and of IIS, SQL Server, MySQL, MariaDB, PostgreSQL, MongoDB, web-application, Docker, Podman and Kubernetes files where present
* accounts in one table: enabled, disabled or locked, password set and reset, created when and by whom; security products (antivirus, EDR) with version
* a clock from `YES` to the end, a progress bar with the file C0F works on, and two logs: the evidence log in the archive and a support log without host name, address, users and case, to send when something went wrong
* parsers, with the raw copy kept beside them: event logs (all `.evtx` files, original plus parsed CSV), Prefetch, offline registry (UserAssist, BAM, ShimCache, Amcache), `$MFT` listing, USN journal, browser password keys
* analysis: anti-forensics indicators and installed-versus-portable program analysis (leads for the analyst, not proof)
* a per-run HTML report (`C0F Windows <HOST>-yyyymmdd hh-mm-ss.html`) inside the archive for browsing the collected files like a file explorer, including browser history, downloads, saved passwords and cookies (readable for accounts that are logged on during the run; what cannot be opened is marked `NOT decrypted` with the reason)
* result: one AES-256 encrypted 7-Zip archive with encrypted file names, named and protected exactly like the Linux kit:
  `<HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digits>_UTC<offset>.7z`, password = the real short host name,
  with `.report.txt`, `.custody.txt` and `.sha256` beside it
* the kit verifies its own signed file list at start (same official key as the Linux kit)

Not done yet: parsing of LNK and Jump Lists, SRUM and WebCache (they are copied raw), a per-process memory dump.

**Tested on:** Windows Server 2022, Windows Server 2012 R2, Windows 11 and Windows 10 (32-bit). `c0f.exe` is a 32-bit program and runs on both 32-bit and 64-bit Windows.

## Download and verify

1. Download from **Releases**: `C0F-WIN-<version>.zip`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig`.
2. **Verify on your own workstation** before use: see [docs/VERIFY.md](docs/VERIFY.md).

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       sha256sum -c --ignore-missing RELEASE-SHA256SUMS.txt

3. Unzip and double-click `C0F.cmd`, or run `c0f.exe` (`bin\c0f-ntfs-x86_64.exe` / `-i686` is the raw reader alone) from an elevated prompt on the target; write the output to external media.

## Official release key

    RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p   (minisign, key id 3DB6F4F714FD95C5)

Same key as the Linux kit. Anyone may build and sign their own copy (open license); only this key identifies an official C0F release.

**Authorized use only.** The result contains password hashes, readable browser passwords and cookies, and personal data. The
archive password is only the host name: store the archive on an encrypted or access-controlled disk.

## Repository layout

| Path | Content |
|---|---|
| `src/` | `c0f_ntfs.c` (commands), `ntfs.c` (on-disk structures), `mft.c` ($MFT parse, CSV, bodyfile), `copy.c`, `hash.c` |
| `tests/` | `regress.sh` (31 checks), `validate_images.py`, `guard_fuzz.c`, `guard_runs.c`, `ntfs_dump.c` |
| `build.sh` | builds both programs (reproducible: same source, same bytes) |
| `release-win.sh` | assembles and signs a release (needs the official secret key, held by the maintainer) |
| `vendor/minisign/` | official minisign 0.12 programs (author-signed, unchanged, under their own ISC license) |
| `docs/GUIDE.md` | c0f.exe step by step with real output, the browsing report, limits |
| `docs/REFERENCE.md` | every c0f.exe option, item and output file; `GUIDE-NTFS.md` / `REFERENCE-NTFS.md` cover `c0f-ntfs` |
| `docs/VERIFY.md` | how to check that a release is genuine |
| `docs/DEMO-C0F.md`, `docs/demo-c0f.svg` | recorded normal run of `c0f.exe`, built with `demo/rec.py` and `demo/mkterm.py` |
| `docs/DEMO.md`, `docs/demo.svg`, `demo/mkdemo.py` | recorded run of `c0f-ntfs` |

## Build from source

Needs Debian/Ubuntu with `gcc-mingw-w64-x86-64-win32` and `gcc-mingw-w64-i686-win32`.

    sh build.sh                 # -> build/win/c0f-ntfs-{x86_64,i686}.exe + SHA256SUMS
    sh tests/regress.sh WORKDIR # 31 regression checks on generated NTFS images; needs mkntfs, ntfs-3g, ntfscat, python3, zig or another C compiler

## License

MIT OR GPL-2.0-or-later, your choice: see [LICENSE](LICENSE). Bundled minisign: ISC (`vendor/minisign/LICENSE`).
