# C0F for Windows 0.4.2 - release notes

The live-response collector `c0f.exe` 0.4.2 with `C0F.cmd`, the report viewer and the raw NTFS copier `c0f-ntfs` 0.2.6, in one
signed kit. Runs on 32-bit and 64-bit Windows. Update to 0.4.1.

## Quick start

1. Download `C0F-WIN-0.4.2.zip`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` into one folder on your workstation.
2. Verify with the official key:

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       certutil -hashfile C0F-WIN-0.4.2.zip SHA256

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
| `C0F-WIN-0.4.2.zip` | the kit: `c0f.exe`, `C0F.cmd`, `report-viewer.html`, `bin/`, guides, its own `SHA256SUMS` + `.minisig` |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 of the release files, signed with the official release key |
| `c0f-minisign.pub`, `VERIFY.md` | official public key and the verification steps |

## New

- **Where the data comes from.** The line **Source** under a table showed only a short path such as `live/arp.csv`. It now shows the origin on the examined system:
  - a copied file: its original path;
  - a table made from copied files: the original files, for example `C:\Windows\System32\winevt\Logs\Security.evtx`, or their folder with the number of files;
  - live data has no original file: the report names what was read and the Windows function, for example `Windows memory (ARP table)`, `GetIpNetTable`.
- **In collection** shows the full path of the file in the extracted folder. All paths have a **copy** button. The details of a file show the same.
- A browser does not tell a page where the chosen folder is on the disk. Open the report from inside the extracted folder to see the full path; from any other place the path starts at the folder you choose.
- New button **Overview** in the top bar: back to the first page (summary, time used, items without data) from anywhere in the report.
- The width of every table column can be changed: drag the right edge of its title. A double-click on the edge fits the column to its content.

## Fixed

- **Databases on a second drive could be missed.** The search for databases had one limit (2 minutes or 300,000 folders) for all drives together, so a large drive `C:` could use up the time and the drives after it were not searched. Every drive now has its own limit, and the warning names the drives that were not finished. On a computer with several large drives the search can take up to 2 minutes for each one. Databases that run as a Windows service were not affected in most cases: they are found without this search.

## Tested

- Report: Chromium on Linux with a small made-up collection, and the path logic for drive letters and network shares.
- Database search: the new limits in a simulation, not on a real Windows computer.
- **This version was not run on Windows before the release.** The raw copier `c0f-ntfs` is the same file as in 0.4.1, which was tested on four Windows systems (see the notes of 0.4.1).

## Known limits

- Chrome-family browser data of accounts that are not logged on, and the newer Chrome format "v20", is not decrypted. Firefox data opens only without a primary password.
- Interrupt and system call tables are visible only in the RAM image; C0F loads no driver for them.
- Some antivirus products may flag a kit file as a false positive. See the README before you start.

## Handle the result with care

The archive holds password hashes, readable browser passwords and cookies, keys and personal data, and its password is only the
host name. Keep it on an encrypted or access-controlled disk. Authorized use only.
