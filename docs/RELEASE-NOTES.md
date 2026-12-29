# C0F for Windows 0.4.1 - release notes

The live-response collector `c0f.exe` 0.4.1 with `C0F.cmd`, the report viewer and the raw NTFS copier `c0f-ntfs` 0.2.6, in one
signed kit. Runs on 32-bit and 64-bit Windows. Update to 0.4.0.

## Quick start

1. Download `C0F-WIN-0.4.1.zip`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` into one folder on your workstation.
2. Verify with the official key:

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       certutil -hashfile C0F-WIN-0.4.1.zip SHA256

   The second command must show the same value as `RELEASE-SHA256SUMS.txt`.

3. Unzip, copy the whole `C0F-KIT` folder to an external disk and connect it to the target. Do not log users off: their browser
   data opens only while they are logged on.
4. On the target: double-click `C0F.cmd`, accept the Administrator question, answer the questions (Enter = default) and type `YES`.
5. Copy the output folder to your workstation, check the hash, extract the `.7z` with 7-Zip into a short folder such as `C:\x`
   (password: the short host name) and open the `C0F Windows ....html` report in a browser.

Every step with the expected screen: `docs/STEP-BY-STEP.md`.

## Files

| File | Content |
|---|---|
| `C0F-WIN-0.4.1.zip` | the kit: `c0f.exe`, `C0F.cmd`, `report-viewer.html`, `bin/`, guides, its own `SHA256SUMS` + `.minisig` |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 of the release files, signed with the official release key |
| `c0f-minisign.pub`, `VERIFY.md` | official public key and the verification steps |

## New

**Collection**
- Accounts in one table: enabled, disabled or locked, password last set, last reset and by whom, created when and by whom, last logon, and accounts that were created and deleted again. What Windows does not keep is marked.
- Security products (antivirus, EDR) with name, maker and version.
- Inside the archive is one folder with a short name, `C0F_<run ID>`.
- `recycle-bin.csv` and the report show the original drive and folder of a deleted file.

**Logs and progress**
- Two logs, always written. The evidence log is in the archive. The support log `C0F_<run ID>.support.log` is beside it: host name, addresses, user names, case, incident and collector are replaced, so it can be sent to whoever helps you.
- Every error has a fixed code (`C0F-Exxx`), the part, the input, the output, the likely cause and the fix. The code table is in `docs/STEP-BY-STEP.md`.
- A clock runs from `YES` to the end notice. Every stage says how long it took; the table TIME USED is on the screen, in both logs and in the report.
- The progress lines show the stage, the items or bytes done, and the file C0F works on. `WARNING: no new data for 2m` names a file that stands still.

**Report**
- Search shows a list of files with **open** and **show in folder**, and accepts the original path. Before, it only hid a part of the tree.
- Folder tables show the original path first and sort by every column. Artifacts sort by subject, A-Z or Z-A.
- New groups: Accounts, and Databases (accounts, sessions, logs, files).
- "Path too long for this browser" explains the reason, shows by how many characters, and gives the `move` command that solves it.

## Fixed

- **Wrong content under a file name (all earlier versions).** C0F reads the file table at the start and copies each file later. When a program deleted or replaced a file in between, Windows could give its place in the table to another file, and C0F stored the content of that other file under the old name with status OK. In our test this happened to 40 of 40 replaced files. C0F now checks before and after each copy that it is still the same file: a replaced file is copied in its present form with a note, a deleted file is reported (`C0F-E030`). In results of earlier versions, check a file that matters by its content (type, header), above all files that change often such as logs, temporary and database files.
- Windows 11 was shown as "Windows 10".
- **Newest events missing in the accounts table and the event highlights.** Windows keeps the newest log events in memory for a while, so the copied log file can lack them: a password reset or a disabled account of the last minutes could be shown as "none in the logs". C0F already exported the last hour of the main logs live; these newer events now also go into `parsed\events-highlights.csv` (marked "live export") and the accounts table.
- Server 2012 R2: the last event of the live export had the date 1601.
- A Prefetch file that Windows was still writing during the copy could be called "damaged". C0F now compares the write time and names the real reason.

## Tested

- Final programs, complete test set (101 checks) without a failure: Windows Server 2022, Windows Server 2012 R2, Windows 11 and Windows 10 (32-bit).
- Files replaced during the run, on the same four systems with the final raw copier: every replaced file was copied in its present form, every deleted file was reported, none had the content of another file.
- With test builds of this version: memory image (8 GB) and too small output disk on Server 2022; database and container option on Server 2022 (2,335 of 2,335 files); typed answers, Ctrl+C and progress bar in a real console on Server 2022 and Windows 11.
- Not tested: a database login typed at the start with this version, Windows 7 and 8, 64-bit Windows 10, Server 2016, 2019 and 2025, ARM, network shares, Docker Desktop.

## Known limits

- Chrome-family browser data of accounts that are not logged on, and the newer Chrome format "v20", is not decrypted. Firefox data opens only without a primary password.
- Interrupt and system call tables are visible only in the RAM image; C0F loads no driver for them.
- Some antivirus products may flag a kit file as a false positive. See the README before you start.

## Handle the result with care

The archive holds password hashes, readable browser passwords and cookies, keys and personal data, and its password is only the
host name. Keep it on an encrypted or access-controlled disk. Authorized use only.
