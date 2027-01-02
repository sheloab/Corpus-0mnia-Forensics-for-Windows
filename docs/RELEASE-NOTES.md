# C0F for Windows 0.4.3 - release notes

The live-response collector `c0f.exe` 0.4.3 with `C0F.cmd`, the report viewer and the raw NTFS copier `c0f-ntfs` 0.2.6, in one
signed kit. Runs on 32-bit and 64-bit Windows. Update to 0.4.2.

## Quick start

1. Download `C0F-WIN-0.4.3.zip`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` into one folder on your workstation.
2. Verify with the official key:

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       certutil -hashfile C0F-WIN-0.4.3.zip SHA256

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
| `C0F-WIN-0.4.3.zip` | the kit: `c0f.exe`, `C0F.cmd`, `report-viewer.html`, `bin/`, guides, its own `SHA256SUMS` + `.minisig` |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 of the release files, signed with the official release key |
| `c0f-minisign.pub`, `VERIFY.md` | official public key and the verification steps |

## New

**Live data**

- TCP and UDP connections show the process name and the path of the program.
- Network adapters show every IPv4 and IPv6 address, all gateways, DNS servers, state and link speed. ARP entries show their state and the name of the interface.
- Members of every local group show their SID and kind (user, group, deleted account).
- Sessions show the logon time, the last input and the idle time. New table `logon-sessions.csv`: every logon that Windows still knows, with time and type.
- System facts show the time zone with its cities, the last boot time, the PowerShell versions, the computer maker and model, and the BIOS. New items `LIVE-HW` (hardware, serial numbers) and `LIVE-VOL` (health of volumes and disks).
- BitLocker shows the lock state, the encrypted percentage and the kinds of key protectors. Recovery keys are still not collected.

**Files**

- The previous Windows (`Windows.old`): registry, event logs, Prefetch, Amcache, user profiles and more. Its parsed results are in files of their own, so they never mix with the current Windows.
- Windows data: Windows Firewall logs (also in a folder set by policy), Store app registry files, user registry transaction files, `$UsnJrnl:$Max`, `$Tops:$T`, all SRUM and Timeline files, Windows Search data of each user, old task files and PowerShell scheduled jobs, Group Policy history, shortcuts on the Desktop and in the Start Menu, crash dumps in `C:\Windows`.
- PowerShell: history of the 32-bit system profile, ISE autosave files, and transcripts in any folder of a fixed drive.
- Browsers: open tabs and sessions, IndexedDB, Local Storage, Firefox bookmark backups, Internet Explorer history and cookies. New: Beta, Dev and Canary builds, Chromium, Yandex, Arc, the old Edge and others.
- More remote access, chat, cloud storage and file transfer programs, more network scanners, and key logs of the Remcos remote access trojan.
- Antivirus and EDR: log folders of Kaspersky, Palo Alto Cortex XDR, McAfee ePO and others. `security-products.csv` says for every product it finds whether log files of that product were found.
- Temp folders: also `C:\Temp` and `Windows\SystemTemp`. New limit for all Temp files together (`temp_total_mb`, default 2048): programs and scripts first, then the newest files. What did not fit is listed.
- User files table: owner and SHA-1. Folders that were moved, and OneDrive folders of a company, are included.

**Containers**

- Podman, with the same data as Docker. New for both: details and build history of every image, details of networks and volumes, changed files of every container.
- **Container images are no longer saved.** The container question now covers the container filesystems and the volume data only. The answer in `c0f.conf` is now `containers_data`; the old name `containers_images` still works.

**Disk images**

- `c0f.exe --image E:` collects from a mounted disk image or a disk of another computer. See `docs/STEP-BY-STEP.md`.

## Fixed

- **DNS cache was empty or incomplete** on Windows 11 and Server 2022. It is now read through WMI, with the answers and their time to live. Older Windows versions use the earlier way.
- An external disk that holds the C0F kit or output is no longer searched for databases and other files: they do not belong to the examined system.
- The support log showed a wrong size for items that were not found.
- The progress line showed nothing while the finished archive was hashed.
- A disk without a USN change journal was reported as an error. It is now `NOT_FOUND`, with the remark that the journal was never created or was deleted.

## Tested

- Built with every compiler warning treated as an error. The structures used for network and session data are compared with the Windows SDK.
- SHA-1 compared with a second program.
- Run on Windows 11 and Windows Server 2022: self-test of 121 checks, full collection, file names and case fields made to break the report, very long paths, and Docker and Podman data. `--image` with the disk of another Windows on Windows 11.
- 321 marker files, one for every new path, were planted on each system. All were collected.
- Not run with this version: Windows 10, Windows Server 2012 R2 and 32-bit Windows. The RAM image was made, but not opened again in an analysis program; that code is unchanged since 0.4.2.

## Known limits

- The log folders of Kaspersky, Cortex XDR and other products come from the documentation of the makers or from public lists, not from a test with the product.
- Podman on Windows runs in a small Linux system of one user. C0F starts nothing: when it is not running, or belongs to another user, only the settings and the list of its disk files are collected.
- `docker.exe` or `podman.exe` outside `Program Files` is started only from a copy, and only when its signature is valid.
- With `--image`, times of drive setup logs are converted with the time zone of the computer that runs C0F.
- Chrome-family browser data of accounts that are not logged on, and the newer Chrome format "v20", is not decrypted. Firefox data opens only without a primary password.
- Interrupt and system call tables are visible only in the RAM image; C0F loads no driver for them.
- Some antivirus products may flag a kit file as a false positive. See the README before you start.

## Handle the result with care

The archive holds password hashes, readable browser passwords and cookies, keys and personal data, and its password is only the
host name. Keep it on an encrypted or access-controlled disk. Authorized use only.
