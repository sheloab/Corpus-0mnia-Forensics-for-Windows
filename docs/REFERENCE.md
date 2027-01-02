# c0f.exe reference

Every option, every item, every output file. The step-by-step run is in [GUIDE.md](GUIDE.md); the raw NTFS reader that does the file copying is documented in [REFERENCE-NTFS.md](REFERENCE-NTFS.md).

## Command line

    c0f.exe [options]

| Option | Meaning |
|---|---|
| (none) | start: kit check first, then the questions |
| `--unattended [FILE]` | ask no question; answers from FILE (default `c0f.conf` in the kit folder), one `key=value` line each |
| `--verify` (or `--self-test`) | check the kit only and write `kit_verify_report.log` (host, IP, date, time, result) in the kit folder, then exit |
| `--version`, `--help` | |
| `--image E:` | collect from the Windows on drive `E:` (a mounted disk image, or a disk of another computer) instead of this computer: files, `$MFT`, USN journal, registry, event logs; no live data |
| `--parse-evtx LOG CSV` | convert one copied `.evtx` file to CSV and exit |
| `--parse-pf FILE CSV` | convert one copied Prefetch file to CSV and exit |

Answers file (`c0f.conf.template` ships in the kit): `memdump`, `incident_id`, `incident_name`, `collector`, `output_folder`, `containers_data`, `db_forensic`, and the expert keys `db_folders` (extra database folders), `archive` (N = collect only, the working folder stays NOT encrypted), `max_file_mb` (skip single files above N MB, default 2048), `temp_files` (N = do not copy the files in the Temp folders), `temp_total_mb` (limit for all Temp files together, default 2048), `keep_work`, `dry_run`.
The questions are the same as in the Linux kit; the archive password is the real short host name.

Exit codes: `0` finished, `1` finished with failed items or with large items skipped for lack of space, `2` usage error, `3` cannot write or open the volume, `6` archive not created (failed, or the free space floor was reached; the working folder is kept, not encrypted).

Free space floor: 5 % of the output volume, at least 1 GB. Below it large items (memory image, file copies, parsed event logs, `$MFT`, USN journal, container filesystems, the archive) are not started, and a running copy is stopped. They are listed with `NO_SPACE`. Live state, logs and reports are still written.

## Order of a run

1. Kit check: `SHA256SUMS` signature and the hash of every kit file. A kit that fails is reported (warning, log, report) and the run continues; verify such a kit on your workstation.
2. The questions are asked (memory dump, incident ID, incident name, collector name, output folder, containers if Docker or Podman is found, database forensic data if a database is found; Enter = default; none with `--unattended`), then the warning screen with the space estimate; `YES` to continue (or `--unattended`). The values are written to the report, the chain-of-custody file and the HTML report.
3. RAM image (`MEM-RAM`), first, because memory changes fastest.
4. Live state (`LIVE-*`): processes, network, audit policy (`LIVE-AUDIT`), SMB versions, settings, sessions, open files, share and folder permissions (`LIVE-SMB`), the events of the last hour (`LIVE-EVT`; Windows writes new events to the disk with a delay), modules, injected code, open handles, kernel modules, services, drives, accounts, registry values, installed programs, scheduled tasks, WMI subscriptions, updates, BitLocker, Defender, restore points, environment.
5. Catalog files (`RAW-*`): one raw NTFS pass that copies the files below, locked files included.
6. Parsers: event logs, Prefetch, offline registry hives, browser password keys, `$MFT` listing, USN journal.
7. After the `$MFT` copy: Recycle Bin records, digital signatures, user files (reading files can change their access time, the copy keeps the earlier one).
8. Analysis: anti-forensics indicators, executed-program analysis.
9. HTML report, `hashes.csv`, `report.txt`, `custody.txt`, the 7-Zip AES-256 archive (file names encrypted) and its test.

## Items (items.csv)

| Item | What it does | Result files |
|---|---|---|
| `MEM-RAM` | RAM image with WinPmem (signed driver loaded for the dump, then removed) | `raw\memory\physmem.raw` |
| `LIVE-*` | live state | `live\*.csv`, `live\shadow-copies.txt` |
| `LIVE-SYS` | Windows version, host and domain name, account that runs C0F, time, time zone with its cities, last boot, PowerShell versions, computer maker and model, BIOS | `live\system.csv` |
| `LIVE-HW` | maker, model, serial numbers, BIOS, mainboard, processor, memory modules (WMI) | `live\hardware.csv` |
| `LIVE-VOL` | health of every volume and disk as Windows reports it; before Windows 8 only the disks | `live\volume-health.csv` |
| `LIVE-NET` | TCP and UDP connections, IPv4 and IPv6, with the process name and program path | `live\tcp.csv`, `live\udp.csv` |
| `LIVE-NET2` | adapters with all addresses, gateways, DNS servers, state and speed; ARP with the state of each entry; routes; DNS cache with the answers; shares; sessions with logon and idle time; every logon that Windows still knows, with time and type | `live\adapters.csv`, `arp.csv`, `routes.csv`, `dns-cache.csv`, `shares.csv`, `sessions.csv`, `logon-sessions.csv` |
| `LIVE-ACC` | local users, groups and every group member with its SID and kind | `live\accounts.csv`, `live\group-members.csv` |
| `IMG-FACTS` | only with `--image`: computer name, Windows version, time zone, last shutdown, addresses, user profiles of the examined system, from its registry | `live\image-facts.csv` |
| `LIVE-SEC` | security products (antivirus, EDR) found on the system: product, maker, version, state, how it was found, and whether log files of the product itself were found for the copy | `live\security-products.csv` |
| `LIVE-TIME` | time evidence: Windows Time service, time zone, time-change events, time-sync products | `live\` |
| `LIVE-CTR` | Docker and Podman: version, settings, containers with details, log and changed files, images with details and history, networks, volumes. Container filesystems only when the container question is answered Y. Images are not saved. Nothing is started: an engine that does not run, or a Podman of another user, gives no answer and is reported | `live\docker\`, `live\podman\`, `raw\containers\*.tar` |
| `LIVE-DB` | read-only queries of SQL Server (every instance), MySQL or MariaDB, PostgreSQL with the login you give; needs the client program of the database on the system | `live\db\*.txt` |
| `PARSE-EVTX` | every event of every collected `.evtx`, plus highlights of security-relevant events | `parsed\evtx\*.csv`, `parsed\events-highlights.csv` |
| `PARSE-*` | files of a previous Windows (`Windows.old`) are parsed too; their results are in files of their own | `parsed\evtx\Windows.old_*.csv`, `parsed\*-windows-old.csv` |
| `PARSE-PF` | Prefetch: executable, run count, last 8 run times, volumes, files loaded | `parsed\prefetch.csv` |
| `PARSE-REG` | offline hives with transaction-log replay: all keys, UserAssist, BAM, ShimCache, Amcache | `parsed\registry-offline.csv`, `userassist.csv`, `bam.csv`, `shimcache.csv`, `amcache.csv` |
| `PARSE-BKEYS` | keys of the browsers of the Chrome family (Chrome, Edge, Brave, Vivaldi, Opera), opened for every account that is **logged on** during the collection; the report uses them to show saved passwords and cookies as plain text. Accounts that are not logged on, and the newer Chrome format "v20", stay "NOT decrypted". Firefox needs no key from this step | `parsed\browser-keys.json` (sensitive) |
| `LIVE-PROC` | every process: start time, account, session, command line, image path and SHA-256 | `live\processes.csv` |
| `LIVE-MOD` | loaded libraries of every process, 32-bit and 64-bit | `live\modules.csv` |
| `LIVE-INJ` | executable private memory, program images in private memory or missing from the module list, threads that start outside a program file; code of ntdll, kernel32, kernelbase, user32, ws2_32, wininet, winhttp and amsi compared with the file on disk (a `note` starting with "normal" marks the changes that Windows itself makes: exports of the 32-bit user32.dll and jumps in the `fothk` section of Windows 11 libraries). At most 1000 rows per process and 30 minutes | `live\injected-code.csv`, `live\code-patches.csv` |
| `LIVE-HND` | open handles of every process that have a name or a target (files, registry keys, mutexes, events, sections, other processes); named pipes. A handle that does not answer in half a second is marked | `live\handles.csv`, `live\named-pipes.csv` |
| `LIVE-KRN` | loaded kernel modules with address; driver signature enforcement, test signing, memory integrity, kernel debugger | `live\kernel-modules.csv`, `live\kernel-state.csv` |
| `LIVE-TASK` | every scheduled task, hidden ones included: action, trigger, account, last and next run, last result; compared with the task list in the registry | `live\scheduled-tasks.csv` |
| `LIVE-WMI` | WMI event filters, consumers and bindings in `root\subscription`, `root\default` and `root\cimv2` | `live\wmi-subscriptions.csv` |
| `LIVE-FIX` | installed Windows updates | `live\hotfixes.csv` |
| `LIVE-BDE` | BitLocker of every volume: protection, lock state, percent encrypted, encryption method, kinds of key protectors. Recovery keys are not collected | `live\bitlocker.csv` |
| `LIVE-DEF` | Microsoft Defender status, detections and threats; registered antivirus products (workstations only) | `live\defender-status.csv`, `defender-detections.csv`, `defender-threats.csv`, `antivirus-products.csv` |
| `LIVE-DRV` | every drive letter, volume (also without a letter) and disk attached now: type, label, volume serial, bus, vendor, product, device serial, network path | `live\drives.csv`, `live\volumes.csv`, `live\physical-disks.csv` |
| `PARSE-DRV` | drives connected in the past, from the copied registry of the computer and of every user: USB storage, disks, SD cards, phones, drive letters, labels, network drives, with first connect, last connect and last removal time; plus connect and disconnect events from the event logs and the setup logs | `parsed\drive-history.csv`, `parsed\drive-events.csv` |
| `LIVE-RP` | restore points and shadow copies, listed only | `live\restore-points.csv`, `live\shadow-copies.csv` |
| `PARSE-PE` | every program file seen by `PARSE-SIGN` and `PARSE-UFILES`: sections with entropy, imports, exports, compile time, data after the last section. Names are left out for files with a valid Microsoft signature | `parsed\program-files.csv` |
| `PARSE-SIGN` | digital signature (embedded or catalog), signer and hashes of every running program, service, driver and loaded library; checked offline, at most 45 minutes (with `PARSE-PE`) | `parsed\signatures.csv` |
| `PARSE-UFILES` | Desktop, Downloads, Documents, Temp of every user (also in OneDrive, in the OneDrive of a company, and in the folder they were moved to), `Users\Public`, `Windows\Temp`, `Windows\SystemTemp`, `\Temp`: hashes (SHA-256, MD5, SHA-1), owner, signature of programs, download address (Mark of the Web). Moved folders on the network are not read. Listed, not copied; files that exist only in the cloud are not opened; at most 200000 files or 45 minutes | `parsed\user-files.csv` |
| `PARSE-ACC` | every local account: enabled, disabled or locked, password last set, last reset and by whom, created when and by whom, last logon, group rights; also accounts that the logs show as deleted | `parsed\accounts.csv`, `parsed\account-events.csv` |
| `PARSE-RECYCLE` | Recycle Bin records: original path, size, time of deletion, account | `parsed\recycle-bin.csv` |
| `PARSE-ANTIFOR` | indicators that traces were hidden: cleared logs (Security 1102, System 104), time changes, tiny log size, Prefetch/last-access switched off, Defender policy and exclusions, shadow copies, timestamp tampering, wiper tools | `parsed\antiforensics.csv`, `parsed\timestomp-candidates.csv` |
| `PARSE-PROGS` | every executed program path (Amcache, ShimCache, BAM): where it lives and whether an installer registered it | `parsed\programs-analysis.csv` |
| `REPORT-HTML` | the per-run HTML report | `C0F Windows <HOST>-yyyymmdd hh-mm-ss.html` |
| `RAW-MFT`, `RAW-USN` | `$MFT` copy, `mft.csv`, bodyfile; USN journal | `raw\mft\*`, `raw\usn\*` |
| `RAW-*` | catalog files, below | `raw\files\<drive>\<original path>` |

Indicators are leads for the analyst, not proof: normal software can trigger some of them.

How to read `LIVE-INJ`: browsers, Java, .NET and other programs that translate code while running have executable private memory. Security software changes the code of system libraries on purpose. "Program image in private memory" together with "thread starts outside a program file" in the same process is the strongest sign.

Not possible without a driver: the interrupt table (IDT), the system call table (SSDT) and driver dispatch tables are in kernel memory. C0F does not load a driver for this. Check them in the RAM image, for example with Volatility 3 (`windows.ssdt`, `windows.driverirp`, `windows.callbacks`).

## Catalog categories (RAW-*)

Domain codes follow the Linux kit where a counterpart exists. The last column is the number of paths or folders in the category.

| Item | Domain | What | Rows |
|---|---|---|---|
| `RAW-APPS` | W10 | other programs that keep user activity: Steam, VLC, Aspera Connect, Synology Drive | 6 |
| `RAW-AV` | W14 | logs, reports and quarantine of third-party antivirus and EDR products | 87 |
| `RAW-BITS` | W04 | BITS transfer database (background downloads) | 1 |
| `RAW-BOOT` | W22 | boot files and setup logs (BCD, boot.ini, bootstat, Panther, CBS) | 9 |
| `RAW-BROWSER` | W11 | browser data: Chrome, Edge (also Beta, Dev and Canary), Brave, Vivaldi, Opera, Chromium, Yandex, Arc, 360, QQ, UC, CocCoc, Wave, Supermium, Prisma Access, Puffin, Firefox, old Edge, Internet Explorer: history, open tabs, downloads, cookies, saved logins, extensions storage | 38 |
| `RAW-CHAT` | W11 | chat programs: Teams, Slack, Discord, Telegram, WhatsApp, Signal, Skype, Viber, Zoom, Session, mIRC, HexChat: databases, logs and settings (session data can give access to the account) | 54 |
| `RAW-CLOUD` | W09 | cloud storage programs: OneDrive, Dropbox, Google Drive, Box, MEGA, pCloud, SugarSync, Syncthing, Nextcloud, IDrive, FreeFileSync: every record, database, setting and log; not the programs and not the cached copies of the user files | 18 |
| `RAW-CRED` | W12 | DPAPI master keys, Credential Manager and Vault files | 5 |
| `RAW-CTRVOL` | W18 | container volume data (Docker volumes folder, Podman volumes of a user) and the writable layer of every Windows container (`sandbox.vhdx`); only when the container question is answered Y | 4 |
| `RAW-DBFOR` | W17 | database files: SQL Server data and transaction logs, tempdb, audit files and backups; MySQL and MariaDB data folder; PostgreSQL data folder; MongoDB data folder; Oracle redo and archive logs, control and parameter files; any drive and folder; only when the database question is answered Y | 24 |
| `RAW-DBLOG` | W17 | database logs and configuration: MySQL, MariaDB, PostgreSQL, MongoDB, Oracle (alert, listener and audit logs); any drive and folder; always collected | 9 |
| `RAW-DEFENDER` | W14 | Microsoft Defender: support logs, detection history, quarantine (stored encrypted by Defender) | 6 |
| `RAW-DOCKER` | W18 | Docker and Podman: engine settings, container configuration and logs, Docker Desktop and Podman Desktop settings, client config | 15 |
| `RAW-DOCKERFILES` | W18 | Dockerfiles, compose files and Docker Desktop files in the user profiles | 6 |
| `RAW-ETC` | W04 | drivers\\etc (hosts, services, networks, protocol, lmhosts) | 1 |
| `RAW-ETL` | W10 | Windows trace logs: WDI, LogFiles\WMI, SleepStudy, power efficiency, Delivery Optimization, .NET usage logs | 9 |
| `RAW-EVTX` | W08 | event logs (*.evtx, and *.evt on Windows 2003) | 3 |
| `RAW-EXEC` | W10 | Amcache helpers, RecentFileCache, PCA program compatibility records, Timeline, Syscache | 6 |
| `RAW-FIREWALL` | W04 | Windows Firewall log (pfirewall.log and older copy), also in the folder set by policy | 2 |
| `RAW-GPO` | W06 | Group Policy files and history | 4 |
| `RAW-HIVES` | W07 | registry hives with transaction logs and transaction files (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, COMPONENTS, DRIVERS, BBI, ELAM, Amcache, service accounts) | 16 |
| `RAW-IIS` | W17 | IIS: configuration, configuration history, site logs, HTTP.sys error logs | 5 |
| `RAW-K8S` | W19 | Kubernetes: kubeconfig files and Windows node (kubelet, kube-proxy) configuration and logs | 7 |
| `RAW-LNK` | W10 | recent files: LNK, Jump Lists (Automatic/Custom Destinations), Office recent; shortcuts on the Desktop and in the Start Menu | 6 |
| `RAW-MEMFILES` | W02 | crash dumps, pagefile, swapfile, hibernation file (files above the size limit are listed as skipped) | 7 |
| `RAW-MSIX` | W07 | registry files of Store apps (MSIX): settings.dat, User.dat, UserClasses.dat, Registry.dat | 4 |
| `RAW-NTFSMETA` | W09 | NTFS metadata files ($LogFile, $MFTMirr, $Boot, $Bitmap, $Secure:$SDS, $UsnJrnl:$Max, $Tops:$T) | 7 |
| `RAW-OLDWIN` | W09 | previous Windows (Windows.old): registry hives, event logs, SRUM, tasks, Amcache, Group Policy, Prefetch, WMI repository, firewall log, device installation log, crash dumps; the profiles in Windows.old are part of every item that reads user folders | 22 |
| `RAW-PREFETCH` | W10 | Prefetch files (*.pf) | 1 |
| `RAW-PSHIST` | W13 | PowerShell history (PSReadLine), profiles and ISE autosave files | 8 |
| `RAW-PSTRANS` | W13 | PowerShell transcripts (every fixed drive, Documents of every user and the folder set by policy) | 5 |
| `RAW-RDP` | W16 | RDP client cache and saved connections | 2 |
| `RAW-RECYCLE` | W09 | Recycle Bin records (`$I` files, `INFO2`) of every fixed drive; the deleted content itself is not copied | 1 |
| `RAW-REGBACK` | W07 | registry backup (RegBack) and old copies | 1 |
| `RAW-REMCOS` | W04 | files of the Remcos remote access trojan (keyboard log, screenshots, microphone) in its usual folders | 10 |
| `RAW-REMOTE` | W04 | remote access tools: AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, LogMeIn, MeshAgent, UltraViewer, Supremo, Radmin, VNC, Atera, Kaseya and others | 73 |
| `RAW-SCAN` | W04 | network scanners: Advanced IP Scanner, Advanced Port Scanner, SoftPerfect Network Scanner, Angry IP Scanner, Nmap/Zenmap: settings, results, recent targets | 11 |
| `RAW-SEARCH` | W10 | Windows Search database (computer and each user) | 2 |
| `RAW-SQL` | W17 | Microsoft SQL Server error logs | 1 |
| `RAW-SRUM` | W10 | SRUM database with every transaction log | 2 |
| `RAW-SRVLOGS` | W17 | DHCP, DNS and User Access Logging (UAL) files | 3 |
| `RAW-STARTUP` | W06 | Startup folders (all users and each user) | 2 |
| `RAW-TASKS` | W06 | scheduled tasks (task XML files, old .job files, old task log, PowerShell scheduled jobs) | 6 |
| `RAW-TEMP` | W09 | files in the Temp folder of every user, `\Windows\Temp`, `\Windows\SystemTemp` and `\Temp`: at most 500 MB per file and `temp_total_mb` (default 2048) together; what does not fit is listed in `raw\lists\RAW-TEMP-not-copied.csv`; `temp_files=N` switches it off | 5 |
| `RAW-THUMB` | W10 | thumbnail caches (thumbcache_*.db) | 1 |
| `RAW-TIME` | W08 | time synchronisation: Windows Time logs, configuration and logs of third-party NTP products | 17 |
| `RAW-TRANSFER` | W04 | file transfer tools: rclone, WinSCP, FileZilla, Robo-FTP (settings can hold stored logins); WinSCP.ini and rclone.conf are looked for on every fixed drive | 22 |
| `RAW-USB` | W15 | device installation logs (setupapi), also the older rotated ones | 2 |
| `RAW-USERHIVES` | W07 | user and service-account registry hives (NTUSER.DAT, UsrClass.dat) with logs and transaction files (.blf, .regtrans-ms) | 4 |
| `RAW-WEBAPP` | W17 | web applications: WordPress/PHP/IIS config files and Apache, nginx, XAMPP logs | 13 |
| `RAW-WER` | W10 | Windows Error Reporting and program crash dumps | 3 |
| `RAW-WLAN` | W04 | Wi-Fi profiles | 1 |
| `RAW-WMI` | W06 | WMI repository (permanent event subscriptions live here) | 1 |

Files above `max_file_mb` (answers file, default 2048) are listed as skipped. Databases are searched on every fixed drive and in any folder: installed services, registry, configuration files, and files that only a database has (`ibdata1`, `PG_VERSION`, `WiredTiger`, `*.mdf`, `spfile*.ora`, `alert_*.log`, control files). `live\db-locations.csv` lists what was found and how. The search in the folders has a limit for each drive (2 minutes or 300,000 folders); a warning names every drive that was not finished. If a database is still missed, name its folder in the answers file: `db_folders=D:\folder;E:\other` (read only with `--unattended`). Not covered: network shares and Oracle ASM disks. Oracle data files (`.dbf`) are listed with their size, not copied. Some categories only apply to systems that have the software (IIS, SQL Server, Docker, Kubernetes, databases, web applications); on other systems they report `NOT_FOUND`, which is normal.

## Result folder

| Path | Content |
|---|---|
| `live\` | live state as CSV |
| `parsed\` | parser and analysis output (see the items above) |
| `raw\files\<drive>\...` | collected files at their original paths |
| `raw\files\<drive>\_long\` | files whose path would be too long for Windows programs, under a short name; `long-paths.csv` there has the original path |
| `raw\mft\` | `$MFT`, `mft.csv`, bodyfile; `raw\usn\` USN journal; `raw\memory\` RAM image |
| `hashes.csv` | SHA-256, MD5, size, last write of every file in the folder |
| `items.csv`, `failures.csv`, `tools-used.csv`, `catalog.tsv`, `os-profile.tsv`, `c0f-run.log` | what was done, what failed, tools and their hashes, what the catalog contains, OS role and features, the log |
| `report.txt`, `custody.txt` | collection report and chain-of-custody summary (also written next to the archive) |
| `C0F Windows <HOST>-yyyymmdd hh-mm-ss.html` | the browsing report (see GUIDE.md, section 4) |

Archive name: `<HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digits>_UTC<+hhmm>.7z`, next to it `.sha256`, `.report.txt`, `.custody.txt` and `C0F_<run ID>.support.log`. The archive holds one folder, `C0F_<run ID>`. Password: the short host name unless set.
