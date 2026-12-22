# C0F for Windows - step by step

**One command collects everything.** You do not choose files, folders or systems: the collection list is built in.
On the target, open the `C0F-KIT` folder and **double-click `C0F.cmd`** (or run `c0f.exe` from an Administrator prompt).

Answer three questions (or press **Enter** at each one for the default), type `YES`, wait, and take the encrypted archive.
Full detail with real output: [GUIDE.md](GUIDE.md); every option: [REFERENCE.md](REFERENCE.md).

> `c0f-ntfs` is a different, advanced tool (copy one specific file or the `$MFT`). You do **not** need it for a normal collection.

---

## Before you start (2 minutes)

* You need **Administrator** rights on the Windows system you want to examine, and approval from the system owner or incident lead.
* Tested on Windows Server 2022, Windows 11 and Windows Server 2012 R2. Other Windows versions are not tested yet.
* Plan **disk space**: the working folder and the finished archive exist at the same time (about twice the collected size), plus the
  **RAM image (as large as the installed memory)**. Use an **external disk or a network share** for the output, not the disk you examine.
  The start screen shows the estimate and the free space. Low space is only a warning: C0F carries on, writes what fits, and lists the items it could not write.
* **Antivirus / EDR:** the RAM tool loads a kernel driver and the raw NTFS reader opens the volume directly, so security products can
  react (Microsoft Defender flagged one earlier test build with a generic machine-learning detection). Ask the security team to allow the
  kit folder first, and run from external media. Do not switch protection off system-wide. If a kit file is removed, `c0f.exe` reports a failed kit
  check, still collects, and the report says so.

## Step 1 - download and verify (on your own workstation, not on the target)

Download from the release page: `C0F-WIN-<version>.zip`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig`, `c0f-minisign.pub`, and the
`minisign` folder (the official minisign program for Windows).

    minisign\x86_64\minisign.exe -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
    certutil -hashfile C0F-WIN-<version>.zip SHA256       (compare with the line in RELEASE-SHA256SUMS.txt)

The signature must verify and the hashes must be the same. Compare the key with the one published in the project README. More: [VERIFY.md](VERIFY.md).

## Step 2 - unpack and copy the kit to external media

Unzip `C0F-WIN-<version>.zip` and copy the **whole `C0F-KIT` folder** to a USB disk with enough free space. Do not copy only `c0f.exe`:
it uses `bin\` (raw NTFS reader, 7-Zip, RAM tool), `minisign\` and `report-viewer.html` from the same folder.

Note for Windows 7, 8.1 and Server 2012 R2: the official `minisign.exe` needs the Universal C Runtime update (KB2999226). Without it `minisign.exe` cannot start, and C0F says "signature NOT checked" and continues (the file hashes are still checked). Install the update, or check the signature on your workstation.

## Step 3 - start it on the target

Open the `C0F-KIT` folder on the target system and **double-click `C0F.cmd`**. It asks for Administrator rights by itself (answer *Yes*).
Or open an Administrator command prompt or PowerShell, go to the folder and run:

    .\c0f.exe

There are no options to learn: you start C0F and answer questions. First it checks its own files (signature and SHA-256 of every kit file). `KIT INTEGRITY: VERIFIED` is what you want. A test build shows
"VERIFIED but NOT the official C0F release key". If the check fails, C0F shows a warning: the integrity of the tools may be compromised, changed or tampered with, which can affect the integrity of the collected data. Download the kit again from the official repository. C0F then continues anyway (status COMPROMISED).

To check the kit and nothing else: `.\c0f.exe --verify` (or `--self-test`). It writes `kit_verify_report.log` (host, IP, date, time, result) in the kit folder and stops.

## Step 4 - answer the questions (Enter after each answer; Enter alone = the default)

| # | Question | What to type | If you press Enter |
|---|---|---|---|
| 1 | Memory dump | **Enter = take the dump**, `N` = skip. C0F first shows the installed RAM and says the dump needs about the same amount of EXTRA free storage | the memory dump is taken |
| 2 | Incident ID | letters, digits, `.` `_` `-` (max 64), e.g. `2026Dec17` | date-time stamp, e.g. `20261217-101530` |
| 3 | Incident name | free text (max 120), e.g. `Case on XYZ123. Ltd` | `C0F for Windows on 2026-12-17 10:15:30` |
| 4 | Collector name | your name or alias (max 64) | `anonymous` |
| 5 | Output folder | the default (`<kit folder>\<hostname>`) is shown: `Y` or Enter keeps it; `N` lets you type another path, then confirm with `Y` (`N` asks for the path again) | the default folder |
| 6 | Containers (only asked when Docker is found) | `Y` also collects container images, filesystems and volume data (big and slow). All container configuration is always collected | `N`; no answer in 2 minutes = `N` |
| 7 | Database forensic data (only asked when a database is found) | `Y` also collects transaction logs, tempdb, audit files, main data files, backups and, with a login you type per database, live sessions and users. No table contents; the login stays in memory | `N`; no answer in 2 minutes = `N` |

Then read the **warning screen** (output folder, space needed and free, archive name, password) and type `YES`. Anything else aborts and nothing is collected.
The question order and wording are the same on Linux and Windows (a question about something this system does not have is not asked).

## Step 5 - wait

Nothing more to type. The order follows how fast evidence disappears: **RAM image first** (a signed driver is loaded for a few minutes),
then live state (processes, network, services, accounts, registry values), then raw copies of locked files (registry hives, all event
logs as the original `.evtx` files AND parsed to CSV, `$MFT`, USN journal, Prefetch, browser data ...), then parsers and analysis, then the report and the archive. In the lab a full run took about 5 to 15 minutes; a busy system with a large RAM takes longer. Every item has a fixed safety time limit and the report shows how long each item took. Ctrl+C stops C0F and keeps what was collected so far. Items with nothing to collect are still listed (EMPTY / NOT_FOUND) and the HTML report shows "no data found". Do not shut the machine down while it runs.

## Step 6 - the result

At the end you get one line per step and `COLLECTION FINISHED - status: COMPLETE`, then the end notice with **Output folder** (where the result is) and **HTML report** (inside the archive, after extracting). In the output folder:

    <HOST>_<IP>_<date>_<time>-<5 digits>_UTC<offset>.7z         the evidence (AES-256, file names encrypted)
    ... .sha256     ... .report.txt     ... .custody.txt         hash, readable report, chain-of-custody summary

**The password is the real short host name**, exactly as Windows reports it (the host name in the file names may have unsafe characters replaced by `-`; the password is the real name). The report and the custody
file show the Incident ID, Incident name and Collector name you entered.

## Step 7 - take the result and check it

Copy the whole output folder to your workstation. Check the hash, then extract (7-Zip, the one in the kit works too):

    certutil -hashfile <archive>.7z SHA256                     (compare with the .sha256 file)
    C0F-KIT\bin\x64\7za.exe x <archive>.7z -p<short host name>

Record the hash and the transfer in your chain-of-custody form. The archive holds password hashes and personal data: store it in a
restricted place, and delete the copy on the examined system only after the transfer is verified.

## Step 8 - look at the evidence

Open the `C0F Windows <HOST>-....html` report from the extracted folder in a browser and point it at the folder: it lists the collected
files like a file explorer, shows browser history and downloads, and re-checks every file against its recorded hash (a changed file gets a
red warning but still opens). Start with `report.txt`; every parsed artefact is a CSV beside the raw copy.

---

## Unattended run (no questions at all)

Copy `c0f.conf.template` to `c0f.conf` (same folder as `c0f.exe`), write the answers (`memdump=Y`, `incident_id=...`, `incident_name=...`, `collector=...`, `output_folder=E:\case`, `containers_images=N`, `db_forensic=N`), then:

    .\c0f.exe --unattended
    .\c0f.exe --unattended E:\answers.conf

A key that is missing takes its default. `dry_run=Y` in the file shows the warning screen and the space estimate and collects nothing - a good first test.
Never put a database password in the file.

## If something goes wrong

| Exit code / message | Meaning | What to do |
|---|---|---|
| `WARNING: C0F is NOT running with administrator rights` | not run as Administrator | collection continues but raw disk, RAM and some system data are missing: use `C0F.cmd` (it elevates) or an Administrator prompt |
| `WARNING: the kit check did NOT pass` (collection continues) | a kit file is missing or changed, often removed by antivirus | allow the folder in the security product, copy a fresh kit, verify it again |
| `WARNING: probably not enough free space` | the output disk may be too small | collection continues; large items are skipped or stopped when the free space reaches the floor (listed as `NO_SPACE`); choose a bigger external disk at the output folder question, or answer `N` to the memory dump |
| `signature NOT checked` (Windows 7, 8.1, Server 2012 R2) | the kit's `minisign.exe` needs update KB2999226 and cannot start; the file hashes are still checked | collection continues; install the update or check the signature on your workstation |
| exit 2 | an unknown option, a missing answers file, or you did not type `YES` | read the message; run again |
| exit 1 | finished, but some items failed (listed in `failures.csv` and the report) | normal on locked or missing items; read the report |
| exit 6 | the archive could not be created; the working folder is kept (NOT encrypted) | free space and run again; protect the folder |

The order of a run and every item: [REFERENCE.md](REFERENCE.md).
