# C0F for Windows 0.4.0 - release notes

The live-response collector `c0f.exe` 0.4.0 with `C0F.cmd`, the report viewer and the raw NTFS copier `c0f-ntfs` 0.2.5, in one
signed kit. Runs on 32-bit and 64-bit Windows. Update to 0.3.2.

## Quick start

1. Download `C0F-WIN-0.4.0.zip`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` into one folder on your workstation.
2. Verify with the official key:

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       certutil -hashfile C0F-WIN-0.4.0.zip SHA256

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
| `C0F-WIN-0.4.0.zip` | the kit: `c0f.exe`, `C0F.cmd`, `report-viewer.html`, `bin/`, guides, its own `SHA256SUMS` + `.minisig` |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 of the release files, signed with the official release key |
| `c0f-minisign.pub`, `VERIFY.md` | official public key and the verification steps |

## New

**Live state**
- SMB: versions, signing, sessions, open files, share and folder permissions, audit policy.
- Processes with start time, account, command line and hash; loaded libraries; open handles; named pipes.
- Injected code and changed code of system libraries; kernel modules and driver signature settings.
- Scheduled tasks (hidden ones too), WMI subscriptions, updates, BitLocker state, Defender state and detections, restore points and shadow copies.
- Drives attached now and connected before, with first and last connection.
- IPv6 connections, neighbours and routes. The events of the last hour are exported live.

**Files**
- Chat, cloud storage, remote access, file transfer and network scanner programs; antivirus logs; Recycle Bin records; PowerShell transcripts; BITS; crash reports; trace logs; temp files.
- Digital signature and program structure of programs, services, drivers and libraries; files in Desktop, Downloads, Documents and Temp with hashes and download address.
- Files with a very long path are stored under a short path. The original path, size and hash are in `long-paths.csv` and in the report.

**Report**
- Saved browser passwords and cookies in one table each, as plain text, for every account that is logged on during the run. What cannot be opened says `NOT decrypted` with the reason.
- The same password or user name on more than one login is flagged.
- Files the browser cannot open because the path is too long are listed separately, not as changed.

**Use**
- Live progress; a mouse click in the window no longer pauses the run; Ctrl+C asks, then stops safely and keeps what was collected.
- `errors.csv` lists the likely cause and the fix of every error. `--debug` writes more detail.

## Fixed

- **Raw copy could store wrong content as OK.** A file that Windows wrote seconds before the copy could be saved with the volume's boot sector instead of its own data. C0F now reads the record again for up to 20 seconds and otherwise reports `FAIL`. Earlier versions are affected: a collected file that starts with the bytes `EB 52 90 4E 54 46 53` (`NTFS`), and is not `$Boot`, was hit by this.
- Raw copy on volumes with many files could stand still for hours; it is now fast.
- ShimCache was empty when its data was larger than 16 KB, was not read on Server 2012 R2, and the Windows 7 layout was wrong. Collect again, or parse the copied SYSTEM hive, if an earlier result shows no ShimCache.
- Chrome and Edge cookies were never decrypted.
- Prefetch files that Windows is still writing are reported as such, not as damaged.

## Tested

- Final programs: Windows 10 (32-bit), full test set, 85 checks, 0 failures.
- Slightly older test builds of 0.4.0: Windows Server 2022, Windows Server 2012 R2, Windows 11. The regular set passed on each.
- The boot-sector fix is proven on a prepared disk image. In about 22,700 live copies the situation did not occur.
- The Windows 7 ShimCache layout was checked with generated data only.
- Not repeated with the final build: memory dump, container and database options (tested with 0.3.2).
- Not tested: Windows 7, 64-bit Windows 10, Server 2016/2019/2025, ARM, Oracle ASM, network shares, Docker Desktop.

## Known limits

- Chrome-family browser data of accounts that are not logged on, and the newer Chrome format "v20", is not decrypted. Firefox data opens only without a primary password.
- Interrupt and system call tables are visible only in the RAM image; C0F loads no driver for them.
- Some antivirus products may flag a kit file as a false positive. See the README before you start.

## Handle the result with care

The archive holds password hashes, readable browser passwords and cookies, keys and personal data, and its password is only the
host name. Keep it on an encrypted or access-controlled disk. Authorized use only.
