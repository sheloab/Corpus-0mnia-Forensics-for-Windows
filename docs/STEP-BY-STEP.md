# C0F for Windows - step by step

**One command collects everything.** You do not choose files, folders or systems: the collection list is built in.
Follow the steps in order. Every step says **what to do** and **what you should see**. If you see something else, go to [If something goes wrong](#if-something-goes-wrong).

Short version: double-click `C0F.cmd` -> answer the questions (Enter = default) -> type `YES` -> wait -> take the `.7z` archive.
Full detail: [GUIDE.md](GUIDE.md); every item: [REFERENCE.md](REFERENCE.md). (`c0f-ntfs` is a separate, advanced tool. You do not need it here.)

---

## Before you start

| Step | Do this | You should see |
|---|---|---|
| 0.1 | Get approval from the system owner or the incident lead | a written OK |
| 0.2 | Have an **Administrator** account for the target | - |
| 0.3 | Prepare an **external disk** or a network share for the result: about 2 x the collected data, plus the size of the RAM when you take the memory dump | C0F shows the exact estimate before it starts |
| 0.4 | Ask the security team to **allow the kit folder** in the antivirus / EDR. The RAM tool loads a signed driver and the disk reader opens the raw volume; both can be flagged | no kit file is removed. Never switch protection off for the whole system |

`c0f.exe` runs on 64-bit and 32-bit Windows. Tested on Windows Server 2022, Windows Server 2012 R2, Windows 11 and Windows 10 (32-bit). Other versions are not tested yet.

## Step 1 - download and verify (on your own workstation, not on the target)

| Step | Do this | You should see |
|---|---|---|
| 1.1 | Download `C0F-WIN-<version>.zip`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` and `c0f-minisign.pub` from the release page, into one folder | 4 files |
| 1.2 | Unzip `C0F-WIN-<version>.zip` there. Open a command prompt in the folder | the folder `C0F-KIT` |
| 1.3 | Run the first command below (signature) | `Signature and comment signature verified` |
| 1.4 | Run the second command below (hash) | the same value as in `RELEASE-SHA256SUMS.txt` |

    C0F-KIT\minisign\x86_64\minisign.exe -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
    certutil -hashfile C0F-WIN-<version>.zip SHA256

This uses the `minisign.exe` that came with the kit. Better: use your own copy, because a replaced kit could also carry a replaced `minisign.exe`.
Compare the key with the one in the project README too. More: [VERIFY.md](VERIFY.md).

## Step 2 - copy the kit to the external disk

| Step | Do this | You should see |
|---|---|---|
| 2.1 | Copy the **whole `C0F-KIT` folder** to the external disk. Not only `c0f.exe`: it needs the other folders | `E:\C0F-KIT` with `c0f.exe`, `C0F.cmd`, `bin`, `docs`, `minisign` |
| 2.2 | Remove the disk safely and connect it to the target | the disk letter on the target, e.g. `E:` |

Windows 7, 8.1 and Server 2012 R2: `minisign.exe` needs update KB2999226. Without it C0F says `signature NOT checked` and goes on (the hashes are still checked).

## Step 3 - start C0F on the target

| Step | Do this | You should see |
|---|---|---|
| 3.1 | Open `C0F-KIT` and **double-click `C0F.cmd`** | the Windows question for Administrator rights |
| 3.2 | Click **Yes** | a console window with the C0F banner |
| 3.3 | Look at the kit check | `KIT INTEGRITY: VERIFIED` |
| - | Instead of 3.1: open an Administrator prompt, go to the folder and run `.\c0f.exe` | the same |

If the kit check fails, C0F warns and **collects anyway** (evidence first); the report says the kit was not trusted. Get a fresh kit when you can.
Only check the kit, collect nothing: `.\c0f.exe --verify` (writes `kit_verify_report.log` in the kit folder).

## Step 4 - answer the questions

Press Enter after each answer. **Enter alone always takes the default.** The order and the wording are the same on Linux and Windows.
**Ctrl+C** at any question leaves C0F; nothing is collected.

| Step | Do this | You should see |
|---|---|---|
| 4.1 | **Memory dump?** Press **Enter** to take it, or type `N` and Enter to skip it (choose `N` when the output disk is smaller than the RAM) | the installed RAM and the extra space it needs, then question 2 |
| 4.2 | **Incident ID:** type your ticket number, e.g. `2026Dec17`, and Enter. Letters, digits, `.` `_` `-` only. Enter alone = date and time | question 3 (a wrong character is refused and asked again) |
| 4.3 | **Incident name:** type a short name, e.g. `Case on XYZ123. Ltd`, and Enter. Enter alone = `C0F for Windows on <date time>` | question 4 |
| 4.4 | **Collector name:** type your name and Enter. Enter alone = `anonymous` | question 5 with the default folder |
| 4.5 | **Output folder:** press **Enter** to keep the default (kit folder + host name). To choose another one: type `N`, type the path, e.g. `E:\case1`, then `Y` | the next question, or the warning screen |
| 4.6 | **Containers?** (asked only when Docker or Podman is found) Enter or `N` = configuration, details and logs; `Y` = also the container filesystems and volumes (big, slow). Images are not saved | no answer in 2 minutes counts as `N` |
| 4.7 | **Database forensic data?** (asked only when a database is found) Enter or `N` = configuration and logs only; `Y` = also transaction logs, data files, and live sessions with a login you type. No table contents are read; the login is never written to disk | no answer in 2 minutes counts as `N` |

## Step 5 - confirm the start

| Step | Do this | You should see |
|---|---|---|
| 5.1 | Read the **warning screen**: output folder, space needed, free space, password | `OK` behind the free space. A space warning does not stop C0F, but choose a bigger disk if you can |
| 5.2 | Type `YES` and Enter (capital or small letters) | `Collection started ...` |
| - | To leave instead: type `NO` or `X`, or press Ctrl+C | `nothing collected` |
| - | Any other answer, or Enter alone | `Please type YES or NO.` and the question again |

The question looks like this (YES in green, NO in red when the screen can show colours):

    Type YES to start or NO to exit/quit (Ctrl+C or X also exits):

## Step 6 - wait, and watch the progress

| Step | Do this | You should see |
|---|---|---|
| 6.1 | **Do not press anything.** The last two lines refresh by themselves | the stage, how much of it is done, the time of this step, the total time, and the file C0F works on now |
| 6.2 | Leave the machine on. Do not reboot, log off or close the window | `finished in ... \| total ...` after every stage |
| 6.3 | To stop early: press **Ctrl+C**, then type `YES`. Type `NO` to go on | `Stopping safely`; the report and the archive of what was collected are still made |

What the two lines mean:

```
[####------] 3/7 Raw files | 1200/3290 files 36% | step 1m10s | total 4m22s
now: C:\Windows\System32\winevt\Logs\Security.evtx (132.1 of 256.0 MB)
```

A run has 7 stages: memory dump, live state, raw files, analysis, report, hashing, archive + test. The clock starts when you type `YES` and stops at the end notice.

**`WARNING: no new data for 2m`** means that the file on the `now:` line has not moved for two minutes. C0F does not stop it: a very large file, a slow disk or a
network folder that is gone can need long. When it moves again, C0F prints that too. If it never moves, press Ctrl+C and `YES`, and note the file name: it is the place to look at.

Order: **RAM first**, then live state (processes, network, SMB, services, accounts, registry), then locked files (registry hives, event logs, `$MFT`, USN journal,
browser data), then the parsers, the report and the archive. "Reading the file table first" can take some minutes on a disk with millions of files. A mouse click in the window does not pause C0F.

The whole screen of a real run, and what every line collects: [Full example](#full-example-the-screen-of-a-real-run-and-what-c0f-collects).

## Step 7 - take the result

| Step | Do this | You should see |
|---|---|---|
| 7.1 | Wait for the end notice | `COLLECTION FINISHED - status: COMPLETE` (or `WITH FAILURES`: some items could not be collected, see step 9) |
| 7.2 | Note the **Output folder** and the **SHA-256** on the screen | five files: `.7z`, `.sha256`, `.report.txt`, `.custody.txt` and `C0F_<run ID>.support.log` |
| 7.3 | Copy the **whole output folder** to your workstation | the same five files |
| 7.4 | Check the hash: `certutil -hashfile <archive>.7z SHA256` | the same value as in the `.sha256` file |
| 7.5 | Write the hash, the date and the names into your chain-of-custody form | - |
| 7.6 | Delete the copy on the target only after 7.4 is correct | - |
| 7.7 | Keep the archive on an encrypted or access-controlled disk. It holds password hashes and **readable browser passwords and cookies**, and its password is only the host name | - |

The end notice also shows **TIME USED**: the time of every stage and the total. The same table is in the `.report.txt` file and in the logs.

**Two logs, always written:**

| Log | Where | What is in it | Give it to |
|---|---|---|---|
| Evidence log | inside the archive (`c0f-run.log`) | every step with real names, paths and addresses | the investigator |
| Support log | beside the archive (`C0F_<run ID>.support.log`) | the same steps and errors, but the host name, addresses, user names, case and collector are replaced by words such as `<host>`, `<ip>`, `<user1>` | whoever helps you with a C0F problem |

No password is written to either log. File names that you or a program chose can still say something about your organisation: read the support log before you send it outside.

## Step 8 - open the archive

| Step | Do this | You should see |
|---|---|---|
| 8.1 | Make a **short folder** on your workstation, e.g. `C:\x` | browsers on Windows cannot open files with a path of 260 or more characters |
| 8.2 | Extract with **7-Zip**, not with the Windows Explorer: right-click -> 7-Zip -> Extract to `C:\x`. Or run the command below | the password question |
| 8.3 | Type the password: the **short host name** of the target, exactly as Windows shows it (`hostname`) | `Everything is Ok`, and one folder with a short name: `C:\x\C0F_<run ID>` |

    C0F-KIT\bin\x64\7za.exe x <archive>.7z -oC:\x -p<short host name>

## Step 9 - read the evidence

| Step | Do this | You should see |
|---|---|---|
| 9.1 | Open `C0F Windows <HOST>-....html` in the extracted folder with a browser | the report start page |
| 9.2 | Click the button and choose the **extracted folder** | the overview and the integrity check |
| 9.3 | Wait for the integrity check | a green **✔** `Integrity check passed`. A red **X** = a file differs; the report names the likely cause |
| 9.4 | Open `report.txt`, then `errors.csv` | `errors.csv` lists every error with its **likely cause** and **how to fix it** |
| 9.5 | Open the artifacts on the left. The **↑** button goes one folder up | events, accounts, connections (IPv4 and IPv6), browser data ... |
| 9.6 | Search: type a part of a name or path in the search field | a list with **open** and **show in folder** for every hit. It searches names and original paths, not the text inside the files |
| 9.7 | **Artifacts**: sort `By subject`, `A-Z` or `Z-A`, or type in its filter. In folder tables click a column title to sort | the list in the chosen order |

More questions and the file that answers them:

| Question | File |
|---|---|
| Which accounts exist: enabled, disabled or locked, when was the password changed or reset and by whom, when was the account created? | `parsed\accounts.csv`, the events behind it in `parsed\account-events.csv`. Text such as `none in the logs` or `estimate` is written where the system does not keep that fact |
| Which security products (antivirus, EDR) are installed, which version? | `live\security-products.csv`. `no known security product found` does not prove that there is none |
| Who has an account in the database, who is connected now? | open the report, **Artifacts**: `Database accounts`, `Database sessions`. Filled only when you gave a database login; files in `live\db\` |
| Where did C0F keep a file with a very long path? | `raw\files\<drive>\_long\long-paths.csv`. The report shows the original path everywhere |
| Which programs were running, since when, by whom, with which command line? | `live\processes.csv` |
| Which running programs, services, drivers or libraries are not signed, or were changed after signing? | `parsed\signatures.csv` |
| What is in Desktop, Downloads, Documents and Temp, and from which address was it downloaded? | `parsed\user-files.csv` |
| What was deleted through the Recycle Bin, when and by whom? | `parsed\recycle-bin.csv` |
| Is foreign code running inside a normal program? | `live\injected-code.csv`, `live\code-patches.csv` |
| Which program has a file, registry key or other process open? | `live\handles.csv`, `live\named-pipes.csv` |
| Which drivers are loaded, and can unsigned drivers load? | `live\kernel-modules.csv`, `live\kernel-state.csv` |
| Which scheduled tasks exist, what do they run, is one hidden? | `live\scheduled-tasks.csv` (column `note`) |
| Does WMI start a program when an event happens? | `live\wmi-subscriptions.csv` |
| Which updates are installed? Is BitLocker on? | `live\hotfixes.csv`, `live\bitlocker.csv` (also the lock state and the kinds of key protectors) |
| What did Defender detect, is it switched on? | `live\defender-status.csv`, `live\defender-detections.csv`, `live\defender-threats.csv` |
| Which passwords and cookies did the browsers of every account store? | open the report, **Artifacts**: `Saved logins (browser)` and `Browser cookies` (entries that cannot be opened say `NOT decrypted` with the reason). Chrome, Edge, Brave, Vivaldi and Opera data opens only for accounts that are **logged on** during the run, so do not log users off before you start |
| Which drives are attached, and which were connected before (by whom, when)? | `live\drives.csv`, `live\physical-disks.csv`, `parsed\drive-history.csv`, `parsed\drive-events.csv` |
| Are there restore points or shadow copies from before the incident? | `live\restore-points.csv`, `live\shadow-copies.csv` |
| Is a program packed, what does it import? | `parsed\program-files.csv` |
| Were chat, cloud storage or network scan programs used? | `RAW-CHAT`, `RAW-CLOUD`, `RAW-SCAN` in `items.csv`, files under `raw\files\` |
| Was a remote access or file transfer tool used? | `RAW-REMOTE` and `RAW-TRANSFER` in `items.csv`, files under `raw\files\` |
| What did the antivirus find before? | `RAW-DEFENDER` and `RAW-AV` in `items.csv`, files under `raw\files\` |

The signature check is done offline: a revoked certificate is not noticed, and "root certificate not trusted here" can also mean that Windows has not downloaded that root yet.

SMB questions are answered by these files:

| Question | File |
|---|---|
| Is SMB on, which versions, is signing required? | `live\smb-summary.txt` |
| Who is connected now, with which SMB version? | `live\smb-sessions.csv`, `live\smb-versions.txt` (Dialect) |
| Which files are open now, by whom? | `live\smb-open-files.csv` |
| Which shares exist and who may use them? | `live\shares-detail.csv`, `live\share-acl.csv` |
| Who used a share in the past? | `parsed\events-highlights.csv`: 5140, 5145, and 4624 type 3. `live\audit-policy.csv` tells whether Windows records them at all. The newest events (last hour) are also in `live\events-last-hour\` |

---

## Full example: the screen of a real run, and what C0F collects

This is a real run of C0F 0.4.1 on a Windows 11 Enterprise Evaluation test machine. The host name, IP address, folders and case are replaced by examples, and the integrity line is shown as the official kit prints it.

### Part 1 - start, questions, live state

```
x:\C0F-WIN-0.4.1\C0F-KIT>C0F

  Corpus-0mnia Forensics
  Windows live-response evidence collector
  C0F 0.4.1  |  kit: x:\C0F-WIN-0.4.1\C0F-KIT  |  arch: x86_64

[C0F] Verifying kit integrity (signature + SHA-256 of every file) ...
[C0F] KIT INTEGRITY: VERIFIED: official C0F release key, 21 files match
[C0F] Host TESTING-LIVE_Forensic-C0F (127.0.0.1), Windows 11 Enterprise Evaluation, version 10.0.26300, x86_64
[C0F] Looking for databases on every fixed drive (services, registry, configuration files, folders) ...
[C0F] Database folders found: SQL Server 0, MySQL/MariaDB 1, PostgreSQL 0, MongoDB 0, Oracle 0

[C0F] QUESTIONS - press Enter after each answer. Enter alone takes the default shown.

 1. MEMORY DUMP
    Installed memory (RAM): 5.96 GB. A memory dump needs about the SAME amount (5.96 GB) of EXTRA free storage on the output drive,
    and it is the slowest part (can take more than 30 minutes on a large server).
    Press Enter = TAKE the memory dump.  Type N = skip it (everything else is still collected).
    Take the memory dump? [Y/N] (Enter = Y): N

 2. INCIDENT ID
    Incident ID (letters, digits . _ -  max 64), Enter = 20261228-125821: CASE-001
 3. INCIDENT NAME
    Incident name (free text), Enter = C0F for Windows on 2026-12-28 12:58:21:
 4. COLLECTOR NAME
    Collector name, Enter = anonymous:

 5. OUTPUT FOLDER
    By default C0F writes to the folder where it runs, named after this server: x:\C0F-WIN-0.4.1\C0F-KIT\TESTING-LIVE_Forensic-C0F
    Continue with this output folder? [Y/N] (Enter = Y): N
    Type the new output folder path: x:\case-001
    Use 'x:\case-001' as the output folder? [Y/N] (Enter = Y): Y

 7. DATABASE FORENSIC DATA
    C0F always collects what needs no database login (configuration, error and audit logs, client files).
    It can also collect forensic data: redo/undo logs, tempdb, transaction logs (.ldf) and audit files, main data files, backups, live sessions,
    users and privileges. The live information needs a database login. C0F does NOT collect sensitive database values (table contents);
    the login is used for read-only queries on sessions, accounts and settings, is typed here, is kept only in memory and is never written to a file or the log.
    Collect database forensic data? [Y/N] (Enter = N, no answer in 2 minutes = N): N

[C0F] Case ID: CASE-001 | Incident: C0F for Windows on 2026-12-28 12:58:27 | Collector: anonymous
[C0F] RAW-DBFOR    SKIPPED    database forensic files: SQL Server data, tempdb, transaction logs (.ldf), audit files and backups; MySQL/MariaDB redo, undo and data files; PostgreSQL data folder; Oracle redo and archive logs, control and parameter files; MongoDB data (any drive and folder)
[C0F] RAW-CTRVOL   SKIPPED    container volume data (Docker volumes folder, Podman volumes of a user) and the writable layer of every Windows container (sandbox.vhdx)

==============================================================================
  READ THIS BEFORE YOU CONTINUE
==============================================================================
  This program collects evidence from THIS running Windows system: registry hives, event logs,
  $MFT, USN journal, Prefetch, tasks, processes, services and network state.
  Unless you answered N to the memory dump question it also takes a RAM image: a signed kernel driver is loaded for a few minutes.
  It writes to the output folder and the system keeps changing while it runs.
  The result contains password hashes and personal data: authorized use only.

  Output folder : x:\case-001
  Space needed  : about 2.68 GB of collected data + the same again for the archive = 5.36 GB
  Free space    : 33.12 GB   (hard floor kept free: 3.94 GB)  -> OK
  Archive       : TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_12-58-16-67337_UTC-0800.7z (7-Zip AES-256, file names encrypted)
  Password      : the short host name
==============================================================================

Type YES to start or NO to exit/quit (Ctrl+C or X also exits): YES
[C0F] Collection started 2026-12-28T20:58:42Z
[C0F] Security products found: Microsoft Defender version 4.18.26110.10, Windows Endpoint Security Platform version 0.1.0.0
[C0F] MEM-RAM      SKIPPED    RAM image (WinPmem)
[C0F] LIVE-SYS     OK         system facts (OS, host, time, time zone, last boot, hardware, PowerShell)
[C0F] LIVE-SEC     OK         security products with version (antivirus, EDR)
[C0F] LIVE-PROC    OK         process list
[C0F] LIVE-NET     OK         network connections with owning process (IPv4 and IPv6)
[C0F] LIVE-AUDIT   OK         audit policy (which events Windows records)
[C0F] LIVE-SMB     OK         SMB: version, shares, permissions, sessions, open files
[C0F] LIVE-EVT     OK         newest events (last hour), exported live
[C0F] LIVE-MOD     OK         loaded modules of every process
[C0F] LIVE-INJ     OK         injected code, hidden program images and changed system libraries in memory
[C0F] LIVE-HND     OK         open handles of every process, named pipes
[C0F] LIVE-KRN     OK         loaded kernel modules and kernel trust state
[C0F] LIVE-NET2    OK         adapters, ARP, routes, DNS cache, shares, sessions, logons
[C0F] LIVE-SVC     OK         services (all, with start type)
[C0F] LIVE-DRV     OK         drives, volumes and disks attached now
[C0F] LIVE-ACC     OK         local accounts, groups and group members
[C0F] LIVE-REG     OK         autostart and security-relevant registry values
[C0F] LIVE-PROG    OK         installed programs (Uninstall keys)
[C0F] LIVE-TASK    OK         scheduled tasks as a table, with a check against the registry
[C0F] LIVE-WMI     OK         WMI event subscriptions (filters, consumers, bindings)
[C0F] LIVE-FIX     OK         installed Windows updates (hotfixes)
[C0F] LIVE-BDE     OK         BitLocker status of every volume
[C0F] LIVE-DEF     OK         Microsoft Defender status, detections, threats; registered antivirus products
[C0F] LIVE-RP      EMPTY      system restore points and shadow copies
[C0F] LIVE-ENV     OK         environment variables of the collector
[C0F] LIVE-TIME    OK         time evidence (w32tm, time zone, time-change events, time-sync products)
[C0F] LIVE-CTR     NOT_FOUND  Docker and Podman state (version, containers, images, networks, volumes)
[C0F] LIVE-DB      SKIPPED    database live queries (sessions, accounts, privileges)
[C0F] Live state finished in 1m32s | total 1m33s
```

### Part 2 - file copy, analysis, report

While a stage runs, the last lines of the screen look like this and change every second:

```
[####------] 3/7 Raw files | 533/1320 files 40% | step 2m53s | total 4m27s
  now: C:\Windows\Prefetch\SVCHOST.EXE-26F10090.pf
```

The lines that stay on the screen:

```
[C0F] Copying 1320 raw files (one pass per volume) ...
[C0F] Raw copy: 1320 of 1320 files handled, 2.10 GB, 0 failed
[C0F] RAW-HIVES    OK         registry hives with transaction logs and transaction files (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, COMPONENTS, DRIVERS, BBI, ELAM, Amcache, service accounts)
[C0F] RAW-REGBACK  NOT_FOUND  registry backup (RegBack) and old copies
[C0F] RAW-USERHIVES OK         user and service-account registry hives (NTUSER.DAT, UsrClass.dat) with logs and transaction files (.blf, .regtrans-ms)
[C0F] RAW-EVTX     OK         event logs: everything under winevt (all *.evtx in Logs and every sub-folder, traces) and *.evt on Windows 2003
[C0F] RAW-NTFSMETA OK         NTFS metadata files ($LogFile, $MFTMirr, $Boot, $Bitmap, $Secure:$SDS, $UsnJrnl:$Max, $Tops:$T)
[C0F] RAW-PREFETCH OK         Prefetch files (*.pf)
[C0F] RAW-SRUM     OK         SRUM database with every transaction log
[C0F] RAW-EXEC     OK         Amcache helpers, RecentFileCache, PCA program compatibility records, Timeline
[C0F] RAW-LNK      OK         recent files: LNK, Jump Lists (Automatic/Custom Destinations), Office recent; shortcuts on the Desktop and in the Start Menu
[C0F] RAW-THUMB    OK         thumbnail caches (thumbcache_*.db)
[C0F] RAW-SEARCH   OK         Windows Search database (computer and each user)
[C0F] RAW-TASKS    OK         scheduled tasks (task XML files, old .job files, old task log, PowerShell scheduled jobs)
[C0F] RAW-WMI      OK         WMI repository (permanent event subscriptions live here)
[C0F] RAW-STARTUP  OK         Startup folders (all users and each user)
[C0F] RAW-GPO      NOT_FOUND  Group Policy files and history
[C0F] RAW-PSHIST   NOT_FOUND  PowerShell history (PSReadLine), profiles and ISE autosave files
[C0F] RAW-ETC      OK         drivers\etc (hosts, services, networks, protocol, lmhosts)
[C0F] RAW-WLAN     NOT_FOUND  Wi-Fi profiles
[C0F] RAW-USB      OK         device installation logs (setupapi), also the older rotated ones
[C0F] RAW-RDP      NOT_FOUND  RDP client cache and saved connections
[C0F] RAW-BROWSER  OK         browser data: Chrome, Edge (also Beta, Dev and Canary), Brave, Vivaldi, Opera, Chromium, Yandex, Arc, 360, QQ, UC, CocCoc, Wave, Supermium, Prisma Access, Puffin, Firefox, old Edge, Internet Explorer: history, open tabs, downloads, cookies, saved logins, extensions storage
[C0F] RAW-CRED     OK         DPAPI master keys, Credential Manager and Vault files
[C0F] RAW-DEFENDER OK         Microsoft Defender: support logs, detection history, quarantine (stored encrypted by Defender)
[C0F] RAW-AV       NOT_FOUND  logs, reports and quarantine of third-party antivirus and EDR products
[C0F] RAW-REMOTE   NOT_FOUND  remote access tools: AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, LogMeIn, MeshAgent, UltraViewer, Supremo, Radmin, VNC, Atera, Kaseya and others
[C0F] RAW-TRANSFER NOT_FOUND  file transfer tools: rclone, WinSCP, FileZilla, Robo-FTP (settings can hold stored logins); WinSCP.ini and rclone.conf are looked for on every fixed drive
[C0F] RAW-PSTRANS  NOT_FOUND  PowerShell transcripts (every fixed drive, Documents of every user and the folder set by policy)
[C0F] RAW-RECYCLE  NOT_FOUND  Recycle Bin records ($I files, INFO2) of every fixed drive; the deleted content itself is not copied
[C0F] RAW-BITS     OK         BITS transfer database (background downloads)
[C0F] RAW-WER      OK         Windows Error Reporting and program crash dumps
[C0F] RAW-CHAT     NOT_FOUND  chat programs: Teams, Slack, Discord, Telegram, WhatsApp, Signal, Skype, Viber, Zoom, Session, mIRC, HexChat (databases, logs and settings; session data can give access to the account)
[C0F] RAW-CLOUD    OK         cloud storage programs: OneDrive, Dropbox, Google Drive, Box, MEGA, pCloud, SugarSync, Syncthing, Nextcloud, IDrive, FreeFileSync: every record, database, setting and log; not the programs and not the cached copies of the user files
[C0F] RAW-SCAN     NOT_FOUND  network scanners: Advanced IP Scanner, SoftPerfect Network Scanner, Angry IP Scanner, Nmap/Zenmap, Advanced Port Scanner (settings, results, recent targets)
[C0F] RAW-ETL      OK         Windows trace logs: WDI (boot and shutdown performance), LogFiles\WMI, SleepStudy, power efficiency, Delivery Optimization
[C0F] RAW-APPS     NOT_FOUND  other programs that keep user activity: Steam, VLC, Aspera Connect, Synology Drive
[C0F] RAW-TEMP     OK         files in the Temp folders, programs and scripts first, then the newest (up to 500 MB per file and temp_total_mb in total, 2048 MB when not set; the rest is listed); switch off with temp_files=N
[C0F] RAW-IIS      NOT_FOUND  IIS: configuration, configuration history, site logs, HTTP.sys error logs
[C0F] RAW-SQL      NOT_FOUND  Microsoft SQL Server error logs
[C0F] RAW-WEBAPP   NOT_FOUND  web applications: WordPress/PHP/IIS config files and Apache, nginx, XAMPP logs
[C0F] RAW-DBLOG    OK         database logs and configuration: MySQL, MariaDB, PostgreSQL, MongoDB, Oracle (any drive and folder)
[C0F] RAW-DOCKER   NOT_FOUND  Docker and Podman: engine settings, container configuration and logs, Docker Desktop and Podman Desktop settings, client config
[C0F] RAW-TIME     NOT_FOUND  time synchronisation: Windows Time service logs and the configuration and logs of third-party NTP/PTP products
[C0F] RAW-DOCKERFILES NOT_FOUND  Dockerfiles, compose files and Docker Desktop files found in the user profiles
[C0F] RAW-K8S      NOT_FOUND  Kubernetes: kubeconfig files and Windows node (kubelet, kube-proxy) configuration and logs
[C0F] RAW-SRVLOGS  NOT_FOUND  DHCP, DNS and User Access Logging (UAL) files
[C0F] RAW-MEMFILES OK         crash dumps, pagefile, swapfile, hibernation file (files above the size limit are listed as skipped)
[C0F] RAW-BOOT     OK         boot files and setup logs (BCD, boot.ini, bootstat, Panther, CBS)
[C0F] RAW-MFT      OK         $MFT copy, mft.csv, bodyfile
[C0F] RAW-USN      OK         USN change journal
[C0F] Raw files finished in 10m28s | total 12m02s
[C0F] PARSE-EVTX   OK         event logs parsed to CSV (every event, plus highlights)
[C0F] PARSE-PF     OK         Prefetch files parsed to CSV (run counts, last 8 run times, volumes, files loaded)
[C0F] PARSE-REG    OK         registry hives parsed to CSV (key subtrees, UserAssist, BAM, ShimCache, Amcache)
[C0F] PARSE-DRV    OK         drives connected in the past (computer and every user)
[C0F] PARSE-BKEYS  OK         browser password keys (Chromium, Windows DPAPI)
[C0F] PARSE-ACC    OK         accounts: enabled, locked, password set and reset, created
[C0F] PARSE-RECYCLE EMPTY      Recycle Bin: original path, size and deletion time
[C0F] PARSE-SIGN   OK         digital signatures of running programs, services, drivers and loaded libraries
[C0F] PARSE-UFILES OK         user files (Desktop, Downloads, Documents, Temp, Public): hashes, signature, download source
[C0F] PARSE-PE     OK         program files: sections, entropy, imports, exports, compile time
[C0F] PARSE-PROGS  OK         executed-program analysis: installed versus portable, where they run from
[C0F] PARSE-ANTIFOR OK         anti-forensics indicators (log clearing, timestamp tampering, wipers, Defender, shadow copies)
[C0F] Collection finished. Collected 63, empty 2, not found 22, skipped 4, failed 0, partial 0
[C0F] Analysis finished in 1m52s | total 13m54s
[C0F] REPORT-HTML  OK         HTML report (browse the collection)
[C0F] Report finished in 0m00s | total 13m55s
[C0F] Hashing finished in 2m01s | total 15m57s
[C0F] Creating encrypted archive (7-Zip AES-256, file names encrypted) ...
[C0F] Archive + test finished in 16m04s | total 32m01s

 TIME USED
 Memory dump      skipped
 Live state       1m32s
 Raw files        10m28s
 Analysis         1m52s
 Report           0m00s
 Hashing          2m01s
 Archive + test   16m04s
 TOTAL            32m01s   (from YES 2026-12-28T20:58:42Z to 2026-12-28T21:30:44Z)

==============================================================================
 [C0F] COLLECTION FINISHED - status: COMPLETE
 Output folder    : x:\case-001
 HTML report      : inside the archive, after extracting: C0F_CWCF3KEH\C0F Windows TESTING-LIVE_Forensic-C0F-20261228 13-12-37.html
 Evidence archive : x:\case-001\TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_12-58-16-67337_UTC-0800.7z   size: 837.0 MB
 SHA-256          : 01552a4d2b5a64bb50fd0a90070506a986f3fd154addd9ae13b89e54c6be4a50
 Report (readable): x:\case-001\TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_12-58-16-67337_UTC-0800.report.txt
 Custody summary  : x:\case-001\TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_12-58-16-67337_UTC-0800.custody.txt
 Archive password : the short hostname of this system: TESTING-LIVE_Forensic-C0F
 Collected: 64   Empty: 2   Not found / not applicable: 22   Failed/timeout: 0   Partial: 0
 Support log      : x:\case-001\C0F_CWCF3KEH.support.log   (send this one when something went wrong: no host name, address, user, case or collector in it)
==============================================================================
```

### What the words mean

| Word | Meaning |
|---|---|
| `OK` | collected |
| `EMPTY` | the place exists, but there is nothing in it |
| `NOT_FOUND` | this computer does not have it (for example no Docker, no IIS). This is normal, not an error |
| `SKIPPED` | left out because you answered `N`, or because of a size limit |
| `PARTIAL` | a part is missing; the reason is in `errors.csv`. For `PARSE-BKEYS` the usual reason is a browser user who was not logged on |
| `FAILED`, `TIMEOUT` | could not be collected; `errors.csv` has the likely cause and the fix |

### What C0F collects, by subject

| Subject | What you get | Lines on the screen |
|---|---|---|
| Memory | full RAM image (unless you answer `N`); crash dumps, page file and hibernation file up to the size limit | `MEM-RAM`, `RAW-MEMFILES` |
| Running programs | every process with command line, user and hash; loaded libraries, open handles, named pipes, kernel modules; signs of injected code | `LIVE-PROC`, `LIVE-MOD`, `LIVE-HND`, `LIVE-KRN`, `LIVE-INJ` |
| Network | connections with their program (IPv4 and IPv6), adapters, ARP, routes, DNS cache, shares, SMB sessions and open files, Wi-Fi profiles, `hosts` file | `LIVE-NET`, `LIVE-NET2`, `LIVE-SMB`, `RAW-WLAN`, `RAW-ETC` |
| Accounts and logins | local accounts, groups, members; registry hives with the password hashes; Windows credential files | `LIVE-ACC`, `RAW-HIVES`, `RAW-USERHIVES`, `RAW-CRED` |
| What starts by itself | services, scheduled tasks, WMI subscriptions, autostart registry values, Startup folders, Group Policy files and history, BITS transfers | `LIVE-SVC`, `LIVE-TASK`, `LIVE-WMI`, `LIVE-REG`, `RAW-TASKS`, `RAW-WMI`, `RAW-STARTUP`, `RAW-GPO`, `RAW-BITS` |
| Event logs | all Windows event logs, the last hour exported live, the audit policy; every event as a table | `RAW-EVTX`, `LIVE-EVT`, `LIVE-AUDIT`, `PARSE-EVTX` |
| Which programs were run | Prefetch, Amcache, ShimCache, BAM, UserAssist, SRUM, Timeline, installed programs, error reports | `RAW-PREFETCH`, `RAW-EXEC`, `RAW-SRUM`, `RAW-WER`, `LIVE-PROG`, `PARSE-PF`, `PARSE-REG`, `PARSE-PROGS` |
| Files on the disk | the list of all files on the system drive (`$MFT`), the change journal, Recycle Bin records, recent files, thumbnails, search database | `RAW-MFT`, `RAW-USN`, `RAW-NTFSMETA`, `RAW-RECYCLE`, `PARSE-RECYCLE`, `RAW-LNK`, `RAW-THUMB`, `RAW-SEARCH` |
| User files | Desktop, Downloads, Documents, Temp and Public: name, owner, hash, signature, download address, also when the folder was moved or is in OneDrive. Files in the Temp folders are also copied (up to 500 MB each, 2 GB together) | `PARSE-UFILES`, `RAW-TEMP` |
| Browsers | history, downloads, cookies and saved logins of Chrome, Edge, Brave, Vivaldi, Opera and Firefox. **Passwords and cookies are readable in the report** when they can be decrypted; the others are marked "NOT decrypted" | `RAW-BROWSER`, `PARSE-BKEYS` |
| Chat, cloud and remote access | data and logs of chat programs, cloud storage programs, remote access tools, file transfer tools and network scanners | `RAW-CHAT`, `RAW-CLOUD`, `RAW-REMOTE`, `RAW-TRANSFER`, `RAW-SCAN`, `RAW-RDP`, `RAW-APPS` |
| PowerShell | command history, profiles, transcripts | `RAW-PSHIST`, `RAW-PSTRANS` |
| Drives and USB | drives attached now, and drives connected in the past with first and last time | `LIVE-DRV`, `PARSE-DRV`, `RAW-USB` |
| Protection | Microsoft Defender status, detections and quarantine; logs of other antivirus and EDR products; BitLocker status; installed updates; restore points and shadow copies | `LIVE-DEF`, `RAW-DEFENDER`, `RAW-AV`, `LIVE-BDE`, `LIVE-FIX`, `LIVE-RP` |
| Servers | IIS, web applications, DHCP, DNS, database logs and settings, Docker, Podman, Kubernetes. Database files and container data only when you answer `Y` | `RAW-IIS`, `RAW-WEBAPP`, `RAW-SRVLOGS`, `RAW-SQL`, `RAW-DBLOG`, `RAW-DBFOR`, `LIVE-DB`, `RAW-DOCKER`, `RAW-DOCKERFILES`, `RAW-CTRVOL`, `LIVE-CTR`, `RAW-K8S` |
| System and time | Windows version, environment, boot files and setup logs, trace logs, clock and time zone evidence | `LIVE-SYS`, `LIVE-ENV`, `RAW-BOOT`, `RAW-ETL`, `LIVE-TIME`, `RAW-TIME`, `RAW-REGBACK` |
| Checks made by C0F | digital signatures, program file details, signs that traces were hidden, the HTML report | `PARSE-SIGN`, `PARSE-PE`, `PARSE-ANTIFOR`, `REPORT-HTML` |

**Not copied:** the content of files in Desktop, Downloads and Documents (they are listed and hashed), container images, files that exist only in the cloud, the content of deleted files in the Recycle Bin, and BitLocker recovery keys.
C0F runs no query that reads database tables, but if you answer `Y` to question 7 it copies database files, and those hold the table data.

Good to know from this run:

- The **login user** in question 7 is a database account, not the computer name. The live queries also need the client program of the database (`sqlcmd`, `mysql` or `psql`) on this computer; without it the line says `NOT_FOUND` and everything else is still collected.

Every item with its output file is in [REFERENCE.md](REFERENCE.md).

## Unattended run (no questions at all)

Copy `c0f.conf.template` to `c0f.conf` (same folder as `c0f.exe`), write the answers (`memdump=Y`, `incident_id=...`, `incident_name=...`, `collector=...`, `output_folder=E:\case`, `containers_data=N`, `db_forensic=N`), then:

    .\c0f.exe --unattended
    .\c0f.exe --unattended E:\answers.conf

    .\c0f.exe --debug                       (more detail in the log, plus a readable copy next to the archive)

A key that is missing takes its default. `dry_run=Y` in the file shows the warning screen and the space estimate and collects nothing - a good first test.
Never put a database password in the file.

## Collect from a disk image or a disk of another computer (`--image`)

C0F can also read a Windows that is not running: a disk image, or the disk of a switched-off computer.

1. On your analysis computer (Windows), mount the image **read-only** with a program that gives the Windows partition a drive letter and shows it as a real disk. A disk of another computer: connect it through a write blocker. Unlock a BitLocker partition first.
2. Start C0F as administrator from another drive, with that letter:

       .\c0f.exe --image E:

* Collected: files, `$MFT`, USN journal, registry, event logs, Prefetch, browsers, and everything that is parsed from them. Live data (`LIVE-*`, memory) is listed as `SKIPPED`: it would be the data of your computer.
* `live\image-facts.csv` has the computer name, Windows version, time zone, last shutdown, addresses and user profiles of the examined system, read from its registry.
* The archive name, the output folder and the archive password use the computer name found in the image. Without one it is `image-E`.
* The output folder must be on another drive. Works together with `--unattended`.
* Browser keys cannot be opened: Windows gives them only to the signed-in user on the running computer. Saved passwords and cookies of Chrome-family browsers stay `NOT decrypted`.
* Some image programs show only the files and no readable disk. C0F then copies the files normally; `$MFT` and the USN journal report `FAILED`.

## If something goes wrong

| Exit code / message | Meaning | What to do |
|---|---|---|
| `WARNING: C0F is NOT running with administrator rights` | not run as Administrator | collection continues but raw disk, RAM and some system data are missing: use `C0F.cmd` (it elevates) or an Administrator prompt |
| `WARNING: the kit check did NOT pass` (collection continues) | a kit file is missing or changed, often removed by antivirus | allow the folder in the security product, copy a fresh kit, verify it again |
| `WARNING: probably not enough free space` | the output disk may be too small | collection continues; large items are skipped or stopped when the free space reaches the floor (listed as `NO_SPACE`); choose a bigger external disk at the output folder question, or answer `N` to the memory dump |
| `signature NOT checked` (Windows 7, 8.1, Server 2012 R2) | the kit's `minisign.exe` needs update KB2999226 and cannot start; the file hashes are still checked | collection continues; install the update or check the signature on your workstation |
| exit 2 | an unknown option or a missing answers file | read the message; run again |
| exit 1 | you left at a question, or C0F finished but some items failed or you stopped it | read `errors.csv`: cause and fix of every error |
| the progress line stands still for many minutes | one very large step, or a slow disk | wait; the time in the line keeps counting. both logs get a progress line every 30 seconds with the file C0F works on |
| **path too long** in the report (orange) | Windows browsers cannot open files whose full path has 260 or more characters. The files are not checked; this is not a sign of a change | the report shows the folder it is in, how many characters are too many, and a `move` command that puts the folder at the top of the same drive (for example `C:\C0F_1`). Run it and open the report there. A folder inside a folder of the same name is a common cause |
| `WARNING: no new data for 2m` | the file on the `now:` line has not moved for two minutes | wait, see step 6; C0F says when it moves again |
| `ERROR C0F-Exxx` in a log | the block below it says the part, the input, the output, the likely cause and the fix | look up the code in the table below |
| red **X** in the report, or `MISSING` | the file differs from the recorded hash, is empty, or was not extracted | read the likely cause in the report; extract again with 7-Zip into `C:\x` and compare |
| you need help with an error | - | send `C0F_<run ID>.support.log` (beside the archive). It holds no host name, address, user name or password |
| exit 6 | the archive could not be created; the working folder is kept (NOT encrypted) | free space and run again; protect the folder |

## Error codes

The code is the same on the screen, in both logs and in `errors.csv`. A number keeps its meaning in every later version and is the same in C0F for Linux and Windows.

| Code | Likely cause | What to do |
|---|---|---|
| `C0F-E000` | not in the list of known causes | read the error text and the lines before it in the log; run again with `--debug` and send the support log |
| `C0F-E001` | the output drive reached the free space floor | choose an output folder on a larger external drive and run C0F again |
| `C0F-E002` | the output drive is full or was removed | check the output drive; use one with more free space |
| `C0F-E003` | Ctrl+C was pressed and confirmed | run C0F again to collect the rest |
| `C0F-E004` | the output folder plus the original path is longer than Windows allows | choose a short output folder such as D:\C0F |
| `C0F-E005` | the original path is extremely long | copy this one file by hand; a short output folder does not help here |
| `C0F-E006` | the file is encrypted with Windows EFS and cannot be read from the raw disk | collect it while its owner is logged in, or get the owner's EFS certificate |
| `C0F-E007` | Windows wrote this file in the last moments before the copy and had not saved its new place on the disk yet; C0F waited and read again | normal on a running system; copy this file again a minute later if it matters |
| `C0F-E008` | bad disk sector, failing disk, BitLocker-locked volume, or the file changed while it was read | check the disk health and the System log (events 7, 51, 153); then run C0F again |
| `C0F-E009` | the file was deleted or replaced while it was copied | normal on a running system; compare with a volume shadow copy |
| `C0F-E010` | the helper program was blocked or removed, usually by antivirus / EDR / AppLocker | check the security product log, allow the C0F folder, verify the kit with --verify, run again |
| `C0F-E011` | a Windows system library could not be loaded | check the system files (sfc /scannow) on a copy, not on the evidence system |
| `C0F-E012` | the output folder is not writable, or a security product blocked the write | choose another output folder; check controlled folder access in Windows Security |
| `C0F-E013` | access denied: no administrator rights, or a security product blocked it | start C0F with 'Run as administrator'; check the antivirus / EDR log |
| `C0F-E014` | another program holds the file open | normal for live files; the raw disk copy does not have this limit |
| `C0F-E015` | the Windows service behind this query is not running | check that the 'Server' (LanmanServer) and 'RPC' services run |
| `C0F-E016` | the 'Server' service (SMB server) is not running | nothing to fix: this system shares nothing |
| `C0F-E017` | the memory driver did not load or stopped early (Secure Boot / HVCI, antivirus / EDR, or not enough space) | read raw\memory\winpmem-console.txt; allow the driver in the security product, or take the memory from the hypervisor |
| `C0F-E018` | Windows wrote these files in the last moments before the copy; their content was still only in memory | normal on a running system; copy C:\Windows\Prefetch again a minute later if this program matters |
| `C0F-E019` | the source file has damaged parts (unclean shutdown, or tampering) | look at the raw file with a second tool; compare with a shadow copy |
| `C0F-E020` | the owner of this browser profile was not logged on during the collection, so Windows does not open the key | run C0F while that user is logged on; the encrypted passwords and cookies are collected and marked NOT decrypted |
| `C0F-E021` | Windows opens these keys only for the account that owns them | expected for other accounts; not a C0F error |
| `C0F-E022` | the step took longer than its safety limit | run again when the system is less busy; look at the PROGRESS and NOW lines in c0f-run.log |
| `C0F-E023` | the raw volume could not be opened | start C0F as administrator; check BitLocker and the security product log |
| `C0F-E024` | the NTFS file table could not be read completely | check the disk (chkdsk without /f), then run again |
| `C0F-E025` | wrong database user or password, or the login is not allowed | check the login with the DBA and run again |
| `C0F-E030` | a program deleted this file before its turn came; C0F does not store the content of another file under its name | normal on a running system; compare with a volume shadow copy if this file matters |

The order of a run and every item: [REFERENCE.md](REFERENCE.md).
