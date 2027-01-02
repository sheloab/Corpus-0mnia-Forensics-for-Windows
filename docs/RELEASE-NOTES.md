# Corpus-0mnia Forensics (C0F) for Windows

**Zero trust in the host—full integrity for the evidence.**

**C0F 0.4.3** is a feature and stability update to the portable Windows live-response collector (updating v0.4.2), bundling `c0f.exe` 0.4.3, `C0F.cmd`, the report viewer, and the raw NTFS copier `c0f-ntfs` 0.2.6 into one signed kit for 32-bit and 64-bit Windows. It introduces offline disk image collection (`--image`), `Windows.old` forensic separation, Podman support, expanded live system data, and WMI DNS cache recovery on modern Windows.

*Looking for the Linux collector? See [C0F-Linux](https://github.com/sheloab/Corpus-0mnia-Forensics).*

## Quick Start

1. **Download** `C0F-WIN-0.4.3.zip`, `RELEASE-SHA256SUMS.txt`, and `RELEASE-SHA256SUMS.txt.minisig` into a single directory on your forensic workstation.
2. **Verify** the release signature and archive hash using the official public key:

   ```
   minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
   certutil -hashfile C0F-WIN-0.4.3.zip SHA256
   ```

   Confirm that the output of `certutil` matches the hash listed in `RELEASE-SHA256SUMS.txt`.
3. **Stage the kit:** Unzip the archive, copy the entire `C0F-KIT` folder to an external drive, and connect it to the target host. **Do not log users off**—browser passwords and cookies can only be decrypted while their users remain logged on.
4. **Acquire evidence:** On the target machine, double-click `C0F.cmd`, approve the UAC Administrator prompt, follow the interactive questions (`Enter` accepts defaults), and confirm with `YES`.
5. **Review the report:** Copy the output folder back to your workstation, verify its SHA-256 hash, extract the `.7z` archive with 7-Zip into a short path such as `C:\x` (password: **the target's short hostname**), and open `C0F Windows ....html` in your browser.

> [!NOTE]
> For the expected console output at every stage, see `docs/STEP-BY-STEP.md`.

## Release Files

| File | Description |
|---|---|
| `C0F-WIN-0.4.3.zip` | Complete portable kit: `c0f.exe`, `C0F.cmd`, `report-viewer.html`, `bin/`, guides, and internal `SHA256SUMS` + `.minisig` |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 checksum manifest signed with the official release key |
| `c0f-minisign.pub`, `VERIFY.md` | Official C0F release public key and step-by-step verification instructions |

## What's New

### Offline Disk Image Collection

- **Mounted Image & External Drive Support (`--image`):** Run `c0f.exe --image E:` to collect forensic artifacts directly from a mounted disk image or an attached drive from another Windows host (see `docs/STEP-BY-STEP.md`).

### Live System, Network & Session Data

- **Process-Mapped Network Connections:** TCP and UDP connection tables now resolve the owning process name and full executable path.
- **Detailed Network Interfaces & ARP:** Network adapter output now lists all IPv4/IPv6 addresses, gateways, DNS servers, link states, and link speeds; ARP tables include neighbor state and interface name.
- **Local Group Membership & SIDs:** Enumerates members of every local group alongside their SID and account type (user, group, or deleted account).
- **Logon & Idle Sessions (`logon-sessions.csv`):** Active sessions report logon timestamp, last input time, and idle duration; a new `logon-sessions.csv` table records every logon session still tracked by Windows with timestamp and logon type.
- **Hardware, Storage & System Facts:** System metadata now includes time zone with associated cities, last boot time, installed PowerShell versions, manufacturer/model, and BIOS details. Adds two new collectors: `LIVE-HW` (hardware inventory and serial numbers) and `LIVE-VOL` (volume and physical disk health).
- **BitLocker Status:** Reports lock state, encryption percentage, and key protector types (recovery keys are intentionally not collected).

### Files, Browsers & Endpoint Security

- **Previous Windows Installation (`Windows.old`):** Collects and parses registry hives, event logs, Prefetch, Amcache, user profiles, and more from `Windows.old` into isolated output files so legacy artifacts never mix with the active OS.
- **Expanded Windows Core Artifacts:** Captures Windows Firewall logs (including custom GPO-defined log paths), Store app registry hives, user registry transaction logs, `$UsnJrnl:$Max`, `$Tops:$T`, all SRUM and Windows Timeline databases, per-user Windows Search indexes, legacy task files, PowerShell scheduled jobs, Group Policy history, Desktop/Start Menu shortcuts, and crash dumps in `C:\Windows`.
- **PowerShell History & Transcripts:** Adds 32-bit system profile history, PowerShell ISE autosave files, and PowerShell transcripts located anywhere on fixed drives.
- **Expanded Browser & Profile Support:** Collects open tabs/sessions, IndexedDB, Local Storage, Firefox bookmark backups, and Internet Explorer history/cookies—now extended to Beta, Dev, and Canary channels, Chromium, Yandex, Arc, legacy Edge, and additional browsers.
- **Remote Access, Chat, Cloud & Malware Artifacts:** Expands collection across remote access utilities, messengers, cloud sync clients, file transfer tools, network scanners, and Remcos RAT keystroke logs.
- **AV / EDR Logs (`security-products.csv`):** Collects log directories for Kaspersky, Palo Alto Cortex XDR, McAfee ePO, and other security agents; `security-products.csv` tracks each detected product and indicates whether its log files were located.
- **Temp Directory Caps (`temp_total_mb`):** Adds `C:\Temp` and `Windows\SystemTemp` and enforces a combined size limit across all temporary folders (default **2048 MB**), prioritizing executables and scripts first, followed by the newest files, while logging any omitted entries.
- **Enhanced User File Inventory:** Records file owner and **SHA-1** hashes in the user files table, covering redirected user folders and corporate OneDrive directories.

### Containers

- **Podman & Richer Container Metadata:** Adds full Podman collection matching Docker capabilities, and expands both Docker and Podman output to include image details and build histories, network and volume configurations, and per-container filesystem diffs (changed files).
- **Changed Container Export (`containers_data`):** Full container base images are **no longer saved**. Container export now covers the filesystems of all containers (running and stopped) and volume data only. The `c0f.conf` setting has been renamed to `containers_data` (the legacy `containers_images` name remains supported for backward compatibility).

## Bug Fixes & Improvements

- **Fixed Empty/Incomplete DNS Cache on Modern Windows:** Resolved an issue on Windows 11 and Windows Server 2022 where the DNS client cache was empty or incomplete; C0F now queries DNS records and TTLs via WMI on modern builds while preserving legacy fallback behavior for older Windows versions.
- **Excluded Kit & Output External Drives:** External drives hosting the C0F kit or output directory are now excluded from database and file searches so staging media artifacts do not pollute target evidence.
- **Fixed Missing-Item Size Reporting:** Corrected support log entries that displayed inaccurate file sizes for items marked not found.
- **Added Final Archive Hashing Progress:** The console progress indicator now updates visibly while computing the SHA-256 hash of the finished archive.
- **Accurate USN Journal Status:** Volumes lacking a USN change journal now report `NOT_FOUND` (noting the journal was never created or was deleted) instead of throwing a collection error.

## Validation & Test Coverage

- **Strict Build & SDK Verification:** Compiled with all compiler warnings treated as errors; network and session binary structures verified against official Windows SDK headers, and SHA-1 outputs cross-checked against an independent tool.
- **Tested Platforms:** Validated on **Windows 11** and **Windows Server 2022** across 121 automated self-checks, full live collections, adversarial file names and report fields, deep/long paths, Docker and Podman data, and `--image` offline collection from a secondary Windows disk on Windows 11.
- **Path Verification:** Planted 321 canary marker files covering every newly added artifact path on each test system; 100% were successfully collected.
- **Untested in v0.4.3:** This version was not run on Windows 10, Windows Server 2012 R2, or 32-bit Windows. RAM acquisition was executed and verified to complete, though the resulting memory image was not re-opened in an external analysis suite (RAM capture code is unchanged from v0.4.2).

## Known Limitations

- **Vendor AV/EDR Paths:** Log directory paths for Kaspersky, Cortex XDR, and other third-party security agents are derived from vendor documentation and public references rather than live agent installations.
- **Rootless/WSL Podman Behavior:** Because Podman on Windows runs inside a user-scoped Linux VM and C0F never starts background services on the host, only configuration files and disk file inventories are collected if Podman is stopped or owned by another user.
- **Signature-Gated Container Binaries:** Any `docker.exe` or `podman.exe` located outside `Program Files` is executed only from an isolated copy and only after passing cryptographic signature verification.
- **Offline `--image` Timestamps:** Device setup log timestamps collected in `--image` mode are converted using the local time zone of the forensic workstation running C0F.
- **Encrypted Browser Secrets:** Chromium-family credentials for logged-off accounts and Chrome App-Bound Encryption (`v20`) secrets are not decrypted; Firefox credentials open only if no Primary Password is configured.
- **Kernel Tables:** Interrupt and system call tables are visible only inside the RAM image; C0F loads no driver to read them. The only driver it loads is the signed WinPmem driver for the RAM image, which is removed afterwards.
- **Antivirus False Positives:** Some endpoint security products may flag kit binaries as false positives—review the `README` before deployment.

## Evidence Handling Warning

> [!WARNING]
> **Sensitive Data Notice:** The resulting `.7z` archive contains password hashes, readable browser credentials and cookies, cryptographic keys, and personal user data, encrypted solely with the target's **short hostname**. Keep all output on an encrypted or strictly access-controlled forensic drive. **For authorized incident response and forensic use only.**
