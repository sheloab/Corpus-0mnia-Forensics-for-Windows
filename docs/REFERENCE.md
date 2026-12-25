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
| `--parse-evtx LOG CSV` | convert one copied `.evtx` file to CSV and exit |
| `--parse-pf FILE CSV` | convert one copied Prefetch file to CSV and exit |

Answers file (`c0f.conf.template` ships in the kit): `memdump`, `incident_id`, `incident_name`, `collector`, `output_folder`, `containers_images`, `db_forensic`, and the expert keys `db_folders` (extra database folders), `archive` (N = collect only, the working folder stays NOT encrypted), `max_file_mb` (skip single files above N MB, default 2048), `keep_work`, `dry_run`.
The questions are the same as in the Linux kit; the archive password is the real short host name.

Exit codes: `0` finished, `1` finished with failed items or with large items skipped for lack of space, `2` usage error, `3` cannot write or open the volume, `6` archive not created (failed, or the free space floor was reached; the working folder is kept, not encrypted).

Free space floor: 5 % of the output volume, at least 1 GB. Below it large items (memory image, file copies, parsed event logs, `$MFT`, USN journal, container images, the archive) are not started, and a running copy is stopped. They are listed with `NO_SPACE`. Live state, logs and reports are still written.

## Order of a run

1. Kit check: `SHA256SUMS` signature and the hash of every kit file. A kit that fails is reported (warning, log, report) and the run continues; verify such a kit on your workstation.
2. The questions are asked (memory dump, incident ID, incident name, collector name, output folder, containers if Docker is found, database forensic data if a database is found; Enter = default; none with `--unattended`), then the warning screen with the space estimate; `YES` to continue (or `--unattended`). The values are written to the report, the chain-of-custody file and the HTML report.
3. RAM image (`MEM-RAM`), first, because memory changes fastest.
4. Live state (`LIVE-*`): processes, network, audit policy (`LIVE-AUDIT`), SMB versions, settings, sessions, open files, share and folder permissions (`LIVE-SMB`), the events of the last hour (`LIVE-EVT`; Windows writes new events to the disk with a delay), modules, services, drives, accounts, registry values, installed programs, environment.
5. Catalog files (`RAW-*`): one raw NTFS pass that copies the files below, locked files included.
6. Parsers: event logs, Prefetch, offline registry hives, browser password keys, `$MFT` listing, USN journal.
7. Analysis: anti-forensics indicators, executed-program analysis.
8. HTML report, `hashes.csv`, `report.txt`, `custody.txt`, the 7-Zip AES-256 archive (file names encrypted) and its test.

## Items (items.csv)

| Item | What it does | Result files |
|---|---|---|
| `MEM-RAM` | RAM image with WinPmem (signed driver loaded for the dump, then removed) | `raw\memory\physmem.raw` |
| `LIVE-*` | live state | `live\*.csv`, `live\shadow-copies.txt` |
| `LIVE-TIME` | time evidence: Windows Time service, time zone, time-change events, time-sync products | `live\` |
| `LIVE-CTR` | Docker state; images and container filesystems only when the container question is answered Y | `live\` |
| `LIVE-DB` | read-only queries of SQL Server (every instance), MySQL or MariaDB, PostgreSQL with the login you give; needs the client program of the database on the system | `live\db\*.txt` |
| `PARSE-EVTX` | every event of every collected `.evtx`, plus highlights of security-relevant events | `parsed\evtx\*.csv`, `parsed\events-highlights.csv` |
| `PARSE-PF` | Prefetch: executable, run count, last 8 run times, volumes, files loaded | `parsed\prefetch.csv` |
| `PARSE-REG` | offline hives with transaction-log replay: all keys, UserAssist, BAM, ShimCache, Amcache | `parsed\registry-offline.csv`, `userassist.csv`, `bam.csv`, `shimcache.csv`, `amcache.csv` |
| `PARSE-BKEYS` | Chromium saved-password keys unwrapped with DPAPI (only keys of the account that runs C0F) | `parsed\browser-keys.json` (sensitive) |
| `PARSE-ANTIFOR` | indicators that traces were hidden: cleared logs (Security 1102, System 104), time changes, tiny log size, Prefetch/last-access switched off, Defender policy and exclusions, shadow copies, timestamp tampering, wiper tools | `parsed\antiforensics.csv`, `parsed\timestomp-candidates.csv` |
| `PARSE-PROGS` | every executed program path (Amcache, ShimCache, BAM): where it lives and whether an installer registered it | `parsed\programs-analysis.csv` |
| `REPORT-HTML` | the per-run HTML report | `C0F Windows <HOST>-yyyymmdd hh-mm-ss.html` |
| `RAW-MFT`, `RAW-USN` | `$MFT` copy, `mft.csv`, bodyfile; USN journal | `raw\mft\*`, `raw\usn\*` |
| `RAW-*` | catalog files, below | `raw\files\<drive>\<original path>` |

Indicators are leads for the analyst, not proof: normal software can trigger some of them.

## Catalog categories (RAW-*)

Domain codes follow the Linux kit where a counterpart exists. The last column is the number of paths or folders in the category.

| Item | Domain | What | Rows |
|---|---|---|---|
| `RAW-BOOT` | W22 | boot files and setup logs (BCD, boot.ini, bootstat, Panther, CBS) | 6 |
| `RAW-BROWSER` | W11 | browser data: Chrome, Edge, Brave, Vivaldi, Opera, Firefox, Internet Explorer WebCache | 12 |
| `RAW-CRED` | W12 | DPAPI master keys, Credential Manager and Vault files | 5 |
| `RAW-CTRVOL` | W18 | container volume data (Docker volumes folder) and the writable layer of every Windows container (`sandbox.vhdx`); only when the container question is answered Y | 3 |
| `RAW-DBFOR` | W17 | database files: SQL Server data and transaction logs, tempdb, audit files and backups; MySQL and MariaDB data folder; PostgreSQL data folder; MongoDB data folder; Oracle redo and archive logs, control and parameter files; any drive and folder; only when the database question is answered Y | 24 |
| `RAW-DBLOG` | W17 | database logs and configuration: MySQL, MariaDB, PostgreSQL, MongoDB, Oracle (alert, listener and audit logs); any drive and folder; always collected | 9 |
| `RAW-DEFENDER` | W14 | Microsoft Defender support logs | 1 |
| `RAW-DOCKER` | W18 | Docker: daemon settings, container configuration and logs, Docker Desktop settings, client config | 8 |
| `RAW-DOCKERFILES` | W18 | Dockerfiles, compose files and Docker Desktop files in the user profiles | 6 |
| `RAW-ETC` | W04 | drivers\\etc (hosts, services, networks, protocol, lmhosts) | 1 |
| `RAW-EVTX` | W08 | event logs (*.evtx, and *.evt on Windows 2003) | 3 |
| `RAW-EXEC` | W10 | Amcache helpers, RecentFileCache, PCA program compatibility records, Timeline | 3 |
| `RAW-GPO` | W06 | Group Policy files | 1 |
| `RAW-HIVES` | W07 | registry hives with transaction logs (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, COMPONENTS, DRIVERS, BBI, ELAM, Amcache, service accounts) | 10 |
| `RAW-IIS` | W17 | IIS: configuration, configuration history, site logs, HTTP.sys error logs | 5 |
| `RAW-K8S` | W19 | Kubernetes: kubeconfig files and Windows node (kubelet, kube-proxy) configuration and logs | 7 |
| `RAW-LNK` | W10 | recent files: LNK, Jump Lists (Automatic/Custom Destinations), Office recent | 2 |
| `RAW-MEMFILES` | W02 | crash dumps, pagefile, swapfile, hibernation file (files above the size limit are listed as skipped) | 5 |
| `RAW-NTFSMETA` | W09 | NTFS metadata files ($LogFile, $MFTMirr, $Boot, $Bitmap, $Secure:$SDS) | 5 |
| `RAW-PREFETCH` | W10 | Prefetch files (*.pf) | 1 |
| `RAW-PSHIST` | W13 | PowerShell history (PSReadLine) and profiles | 7 |
| `RAW-RDP` | W16 | RDP client cache and saved connections | 2 |
| `RAW-REGBACK` | W07 | registry backup (RegBack) and old copies | 1 |
| `RAW-SEARCH` | W10 | Windows Search database | 1 |
| `RAW-SQL` | W17 | Microsoft SQL Server error logs | 1 |
| `RAW-SRUM` | W10 | SRUM database | 2 |
| `RAW-SRVLOGS` | W17 | DHCP, DNS and User Access Logging (UAL) files | 3 |
| `RAW-STARTUP` | W06 | Startup folders (all users and each user) | 2 |
| `RAW-TASKS` | W06 | scheduled tasks (task XML files) | 2 |
| `RAW-THUMB` | W10 | thumbnail caches (thumbcache_*.db) | 1 |
| `RAW-TIME` | W08 | time synchronisation: Windows Time logs, configuration and logs of third-party NTP products | 17 |
| `RAW-USB` | W15 | device installation logs (setupapi) | 4 |
| `RAW-USERHIVES` | W07 | user and service-account registry hives (NTUSER.DAT, UsrClass.dat) with logs | 2 |
| `RAW-WEBAPP` | W17 | web applications: WordPress/PHP/IIS config files and Apache, nginx, XAMPP logs | 13 |
| `RAW-WLAN` | W04 | Wi-Fi profiles | 1 |
| `RAW-WMI` | W06 | WMI repository (permanent event subscriptions live here) | 1 |

Files above `max_file_mb` (answers file, default 2048) are listed as skipped. Databases are searched on every fixed drive and in any folder: installed services, registry, configuration files, and files that only a database has (`ibdata1`, `PG_VERSION`, `WiredTiger`, `*.mdf`, `spfile*.ora`, `alert_*.log`, control files). `live\db-locations.csv` lists what was found and how. If one is still missed, name its folder in the answers file: `db_folders=D:\folder;E:\other`. Not covered: network shares and Oracle ASM disks. Oracle data files (`.dbf`) are listed with their size, not copied. Some categories only apply to systems that have the software (IIS, SQL Server, Docker, Kubernetes, databases, web applications); on other systems they report `NOT_FOUND`, which is normal.

## Result folder

| Path | Content |
|---|---|
| `live\` | live state as CSV |
| `parsed\` | parser and analysis output (see the items above) |
| `raw\files\<drive>\...` | collected files at their original paths |
| `raw\mft\` | `$MFT`, `mft.csv`, bodyfile; `raw\usn\` USN journal; `raw\memory\` RAM image |
| `hashes.csv` | SHA-256, MD5, size, last write of every file in the folder |
| `items.csv`, `failures.csv`, `tools-used.csv`, `catalog.tsv`, `os-profile.tsv`, `c0f-run.log` | what was done, what failed, tools and their hashes, what the catalog contains, OS role and features, the log |
| `report.txt`, `custody.txt` | collection report and chain-of-custody summary (also written next to the archive) |
| `C0F Windows <HOST>-yyyymmdd hh-mm-ss.html` | the browsing report (see GUIDE.md, section 4) |

Archive name: `<HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digits>_UTC<+hhmm>.7z`, next to it `.sha256`, `.report.txt`, `.custody.txt`. Password: the short host name unless set.
