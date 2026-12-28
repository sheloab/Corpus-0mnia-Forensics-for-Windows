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
| 4.6 | **Containers?** (asked only when Docker is found) Enter or `N` = configuration only; `Y` = also images, filesystems and volumes (big, slow) | no answer in 2 minutes counts as `N` |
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
| 6.1 | **Do not press anything.** The last line refreshes by itself | `... Raw file copy: 1200/3290 files, 2.10 GB, 4m10s` |
| 6.2 | Leave the machine on. Do not reboot, log off or close the window | new lines for every finished item |
| 6.3 | To stop early: press **Ctrl+C**, then type `YES`. Type `NO` to go on | `Stopping safely`; the report and the archive of what was collected are still made |

Order: **RAM first**, then live state (processes, network, SMB, services, accounts, registry), then locked files (registry hives, event logs, `$MFT`, USN journal,
browser data), then the parsers, the report and the archive. "Reading the file table first" can take some minutes on a disk with millions of files. A mouse click in the window does not pause C0F.

## Step 7 - take the result

| Step | Do this | You should see |
|---|---|---|
| 7.1 | Wait for the end notice | `COLLECTION FINISHED - status: COMPLETE` (or `WITH FAILURES`: some items could not be collected, see step 9) |
| 7.2 | Note the **Output folder** and the **SHA-256** on the screen | four files: `.7z`, `.sha256`, `.report.txt`, `.custody.txt` |
| 7.3 | Copy the **whole output folder** to your workstation | the same four files |
| 7.4 | Check the hash: `certutil -hashfile <archive>.7z SHA256` | the same value as in the `.sha256` file |
| 7.5 | Write the hash, the date and the names into your chain-of-custody form | - |
| 7.6 | Delete the copy on the target only after 7.4 is correct | - |
| 7.7 | Keep the archive on an encrypted or access-controlled disk. It holds password hashes and **readable browser passwords and cookies**, and its password is only the host name | - |

## Step 8 - open the archive

| Step | Do this | You should see |
|---|---|---|
| 8.1 | Make a **short folder** on your workstation, e.g. `C:\x` | browsers on Windows cannot open files with a path of 260 or more characters |
| 8.2 | Extract with **7-Zip**, not with the Windows Explorer: right-click -> 7-Zip -> Extract to `C:\x`. Or run the command below | the password question |
| 8.3 | Type the password: the **short host name** of the target, exactly as Windows shows it (`hostname`) | `Everything is Ok` |

    C0F-KIT\bin\x64\7za.exe x <archive>.7z -oC:\x -p<short host name>

## Step 9 - read the evidence

| Step | Do this | You should see |
|---|---|---|
| 9.1 | Open `C0F Windows <HOST>-....html` in the extracted folder with a browser | the report start page |
| 9.2 | Click the button and choose the **extracted folder** | the overview and the integrity check |
| 9.3 | Wait for the integrity check | a green **✔** `Integrity check passed`. A red **X** = a file differs; the report names the likely cause |
| 9.4 | Open `report.txt`, then `errors.csv` | `errors.csv` lists every error with its **likely cause** and **how to fix it** |
| 9.5 | Open the artifacts on the left. The **↑** button goes one folder up | events, accounts, connections (IPv4 and IPv6), browser data ... |

More questions and the file that answers them:

| Question | File |
|---|---|
| Which programs were running, since when, by whom, with which command line? | `live\processes.csv` |
| Which running programs, services, drivers or libraries are not signed, or were changed after signing? | `parsed\signatures.csv` |
| What is in Desktop, Downloads, Documents and Temp, and from which address was it downloaded? | `parsed\user-files.csv` |
| What was deleted through the Recycle Bin, when and by whom? | `parsed\recycle-bin.csv` |
| Is foreign code running inside a normal program? | `live\injected-code.csv`, `live\code-patches.csv` |
| Which program has a file, registry key or other process open? | `live\handles.csv`, `live\named-pipes.csv` |
| Which drivers are loaded, and can unsigned drivers load? | `live\kernel-modules.csv`, `live\kernel-state.csv` |
| Which scheduled tasks exist, what do they run, is one hidden? | `live\scheduled-tasks.csv` (column `note`) |
| Does WMI start a program when an event happens? | `live\wmi-subscriptions.csv` |
| Which updates are installed? Is BitLocker on? | `live\hotfixes.csv`, `live\bitlocker.csv` |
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

## Unattended run (no questions at all)

Copy `c0f.conf.template` to `c0f.conf` (same folder as `c0f.exe`), write the answers (`memdump=Y`, `incident_id=...`, `incident_name=...`, `collector=...`, `output_folder=E:\case`, `containers_images=N`, `db_forensic=N`), then:

    .\c0f.exe --unattended
    .\c0f.exe --unattended E:\answers.conf

    .\c0f.exe --debug                       (more detail in the log, plus a readable copy next to the archive)

A key that is missing takes its default. `dry_run=Y` in the file shows the warning screen and the space estimate and collects nothing - a good first test.
Never put a database password in the file.

## If something goes wrong

| Exit code / message | Meaning | What to do |
|---|---|---|
| `WARNING: C0F is NOT running with administrator rights` | not run as Administrator | collection continues but raw disk, RAM and some system data are missing: use `C0F.cmd` (it elevates) or an Administrator prompt |
| `WARNING: the kit check did NOT pass` (collection continues) | a kit file is missing or changed, often removed by antivirus | allow the folder in the security product, copy a fresh kit, verify it again |
| `WARNING: probably not enough free space` | the output disk may be too small | collection continues; large items are skipped or stopped when the free space reaches the floor (listed as `NO_SPACE`); choose a bigger external disk at the output folder question, or answer `N` to the memory dump |
| `signature NOT checked` (Windows 7, 8.1, Server 2012 R2) | the kit's `minisign.exe` needs update KB2999226 and cannot start; the file hashes are still checked | collection continues; install the update or check the signature on your workstation |
| exit 2 | an unknown option or a missing answers file | read the message; run again |
| exit 1 | you left at a question, or C0F finished but some items failed or you stopped it | read `errors.csv`: cause and fix of every error |
| the progress line stands still for many minutes | one very large step, or a slow disk | wait; the time in the line keeps counting. `c0f-run.log` gets a `still working` line every 30 seconds |
| **path too long** in the report (orange) | Windows browsers cannot open files whose full path has 260 or more characters. The files are not checked; this is not a sign of a change | move or rename the extracted folder to `C:\x` and open the report again |
| red **X** in the report, or `MISSING` | the file differs from the recorded hash, is empty, or was not extracted | read the likely cause in the report; extract again with 7-Zip into `C:\x` and compare |
| you need help with an error | - | send `c0f-run.log` and `errors.csv` (they hold user names and paths, no passwords) |
| exit 6 | the archive could not be created; the working folder is kept (NOT encrypted) | free space and run again; protect the folder |

The order of a run and every item: [REFERENCE.md](REFERENCE.md).
