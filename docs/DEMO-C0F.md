# C0F for Windows: a normal run

Real recording of a terminal: C0F 0.4.3 on Windows 11 (test PC with 6 GB of memory). `C0F.cmd`, Enter or an answer at each question, then `YES`.
38 min 33 s from `YES` to the end. Nothing was added or changed; only the timing is adjusted in the animation (waiting is shortened, long texts stop for a moment).

![C0F for Windows 0.4.3: C0F.cmd](demo-c0f.svg)

```
administrator@WIN11-LAB C:\C0F-KIT>C0F.cmd

  Corpus-0mnia Forensics
  Windows live-response evidence collector
  C0F 0.4.3  |  kit: C:\C0F-KIT  |  arch: x86_64

[C0F] Verifying kit integrity (signature + SHA-256 of every file) ...
[C0F] KIT INTEGRITY: VERIFIED: official C0F release key, 21 files match
[C0F] Host WIN11-LAB (10.0.2.15), Windows 11 Enterprise Evaluation, version 10.0.26300, x86_64
[C0F] Looking for databases on every fixed drive (services, registry, configuration files, folders) ...
[C0F] Database folders found: SQL Server 0, MySQL/MariaDB 1, PostgreSQL 0, MongoDB 0, Oracle 0

[C0F] QUESTIONS - press Enter after each answer. Enter alone takes the default shown.

 1. MEMORY DUMP
    Installed memory (RAM): 5.96 GB. A memory dump needs about the SAME amount (5.96 GB) of EXTRA free storage
 on the output drive,
    and it is the slowest part (can take more than 30 minutes on a large server).
    Press Enter = TAKE the memory dump.  Type N = skip it (everything else is still collected).
    Take the memory dump? [Y/N] (Enter = Y):

 2. INCIDENT ID
    Incident ID (letters, digits . _ -  max 64), Enter = 20270102-002402: IR-2027-0001
 3. INCIDENT NAME
    Incident name (free text), Enter = C0F for Windows on 2027-01-02 00:24:02: web shell alert
 4. COLLECTOR NAME
    Collector name, Enter = anonymous: J. Analyst

 5. OUTPUT FOLDER
    By default C0F writes to the folder where it runs, named after this server: C:\C0F-KIT\WIN11-LAB
    Continue with this output folder? [Y/N] (Enter = Y):

 7. DATABASE FORENSIC DATA
    C0F always collects what needs no database login (configuration, error and audit logs, client files).
    It can also collect forensic data: redo/undo logs, tempdb, transaction logs (.ldf) and audit files, main d
ata files, backups, live sessions,
    users and privileges. The live information needs a database login. C0F does NOT collect sensitive database
 values (table contents);
    the login is used for read-only queries on sessions, accounts and settings, is typed here, is kept only in
 memory and is never written to a file or the log.
    Collect database forensic data? [Y/N] (Enter = N, no answer in 2 minutes = N):

[C0F] Case ID: IR-2027-0001 | Incident: web shell alert | Collector: J. Analyst
[C0F] RAW-DBFOR    SKIPPED    database forensic files: SQL Server data, tempdb, transaction logs (.ldf), audit
 files and backups; MySQL/MariaDB redo, undo and data files; PostgreSQL data folder; Oracle redo and archive l
ogs, control and parameter files; MongoDB data (any drive and folder)
[C0F] RAW-CTRVOL   SKIPPED    container volume data (Docker volumes folder, Podman volumes of a user) and the
writable layer of every Windows container (sandbox.vhdx)

==============================================================================
  READ THIS BEFORE YOU CONTINUE
==============================================================================
  This program collects evidence from THIS running Windows system: registry hives, event logs,
  $MFT, USN journal, Prefetch, tasks, processes, services and network state.
  Unless you answered N to the memory dump question it also takes a RAM image: a signed kernel driver is loade
d for a few minutes.
  It writes to the output folder and the system keeps changing while it runs.
  The result contains password hashes and personal data: authorized use only.

  Output folder : C:\C0F-KIT\WIN11-LAB
  Space needed  : about 8.76 GB of collected data + the same again for the archive = 17.52 GB
  Free space    : 33.43 GB   (hard floor kept free: 3.94 GB)  -> OK
  Archive       : WIN11-LAB_10.0.2.15_02-Jan-2027_00-23-55-32840_UTC-0800.7z (7-Zip AES-256, file names encryp
ted)
  Password      : the short host name
==============================================================================

Type YES to start or NO to exit/quit (Ctrl+C or X also exits): YES
[C0F] Collection started 2027-01-02T08:24:46Z
[C0F] Security products found: Microsoft Defender version 4.18.26110.10, Windows Endpoint Security Platform ve
rsion 0.1.0.0
[C0F] RAM image (first, memory changes the fastest) ...
[C0F] MEM-RAM      OK         RAM image (WinPmem)
[C0F] Memory dump finished in 1m56s | total 1m57s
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
[C0F] LIVE-HW      OK         computer maker, model, serial number, BIOS, processor, memory modules
[C0F] LIVE-VOL     OK         health of volumes and disks
[C0F] LIVE-DEF     OK         Microsoft Defender status, detections, threats; registered antivirus products
[C0F] LIVE-RP      EMPTY      system restore points and shadow copies
[C0F] LIVE-ENV     OK         environment variables of the collector
[C0F] LIVE-TIME    OK         time evidence (w32tm, time zone, time-change events, time-sync products)
[C0F] LIVE-CTR     NOT_FOUND  Docker and Podman state (version, containers, images, networks, volumes)
[C0F] LIVE-DB      SKIPPED    database live queries (sessions, accounts, privileges)
[C0F] Live state finished in 1m17s | total 3m14s
[C0F] Copying 1833 raw files (one pass per volume) ...
[C0F] Raw copy: 1833 of 1833 files handled, 2.20 GB, 0 failed
[C0F] RAW-HIVES    OK         registry hives with transaction logs and transaction files (SYSTEM, SOFTWARE, SA
M, SECURITY, DEFAULT, COMPONENTS, DRIVERS, BBI, ELAM, Amcache, service accounts)
[C0F] RAW-REGBACK  NOT_FOUND  registry backup (RegBack) and old copies
[C0F] RAW-USERHIVES OK         user and service-account registry hives (NTUSER.DAT, UsrClass.dat) with logs an
d transaction files (.blf, .regtrans-ms)
[C0F] RAW-MSIX     OK         registry files of Store apps (MSIX): settings.dat, User.dat, UserClasses.dat, Re
gistry.dat
[C0F] RAW-EVTX     OK         event logs: everything under winevt (all *.evtx in Logs and every sub-folder, tr
aces) and *.evt on Windows 2003
[C0F] RAW-NTFSMETA OK         NTFS metadata files ($LogFile, $MFTMirr, $Boot, $Bitmap, $Secure:$SDS, $UsnJrnl:
$Max, $Tops:$T)
[C0F] RAW-PREFETCH OK         Prefetch files (*.pf)
[C0F] RAW-SRUM     OK         SRUM database with every transaction log
[C0F] RAW-EXEC     OK         Amcache helpers, RecentFileCache, PCA program compatibility records, Timeline
[C0F] RAW-LNK      OK         recent files: LNK, Jump Lists (Automatic/Custom Destinations), Office recent; sh
ortcuts on the Desktop and in the Start Menu
[C0F] RAW-THUMB    OK         thumbnail caches (thumbcache_*.db)
[C0F] RAW-SEARCH   OK         Windows Search database (computer and each user)
[C0F] RAW-TASKS    OK         scheduled tasks (task XML files, old .job files, old task log, PowerShell schedu
led jobs)
[C0F] RAW-WMI      OK         WMI repository (permanent event subscriptions live here)
[C0F] RAW-STARTUP  OK         Startup folders (all users and each user)
[C0F] RAW-GPO      NOT_FOUND  Group Policy files and history
[C0F] RAW-PSHIST   NOT_FOUND  PowerShell history (PSReadLine), profiles and ISE autosave files
[C0F] RAW-ETC      OK         drivers\etc (hosts, services, networks, protocol, lmhosts)
[C0F] RAW-FIREWALL NOT_FOUND  Windows Firewall log (pfirewall.log and older copy), also in the folder set by p
olicy
[C0F] RAW-WLAN     NOT_FOUND  Wi-Fi profiles
[C0F] RAW-USB      OK         device installation logs (setupapi), also the older rotated ones
[C0F] RAW-RDP      NOT_FOUND  RDP client cache and saved connections
[C0F] RAW-BROWSER  OK         browser data: Chrome, Edge (also Beta, Dev and Canary), Brave, Vivaldi, Opera, C
hromium, Yandex, Arc, 360, QQ, UC, CocCoc, Wave, Supermium, Prisma Access, Puffin, Firefox, old Edge, Internet
 Explorer: history, open tabs, downloads, cookies, saved logins, extensions storage
[C0F] RAW-CRED     OK         DPAPI master keys, Credential Manager and Vault files
[C0F] RAW-DEFENDER OK         Microsoft Defender: support logs, detection history, quarantine (stored encrypte
d by Defender)
[C0F] RAW-AV       NOT_FOUND  logs, reports and quarantine of third-party antivirus and EDR products
[C0F] RAW-REMOTE   NOT_FOUND  remote access tools: AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, Lo
gMeIn, MeshAgent, UltraViewer, Supremo, Radmin, VNC, Atera, Kaseya and others
[C0F] RAW-TRANSFER OK         file transfer tools: rclone, WinSCP, FileZilla, Robo-FTP (settings can hold stor
ed logins); WinSCP.ini and rclone.conf are looked for on every fixed drive
[C0F] RAW-PSTRANS  NOT_FOUND  PowerShell transcripts (every fixed drive, Documents of every user and the folde
r set by policy)
[C0F] RAW-RECYCLE  NOT_FOUND  Recycle Bin records ($I files, INFO2) of every fixed drive; the deleted content
itself is not copied
[C0F] RAW-BITS     OK         BITS transfer database (background downloads)
[C0F] RAW-WER      OK         Windows Error Reporting and program crash dumps
[C0F] RAW-OLDWIN   NOT_FOUND  previous Windows (Windows.old): registry hives, event logs, SRUM, tasks, Amcache
, Group Policy, Prefetch, WMI repository, firewall log, device installation log, crash dumps; the profiles in
Windows.old are part of every item that reads user folders
[C0F] RAW-CHAT     NOT_FOUND  chat programs: Teams, Slack, Discord, Telegram, WhatsApp, Signal, Skype, Viber,
Zoom, Session, mIRC, HexChat (databases, logs and settings; session data can give access to the account)
[C0F] RAW-CLOUD    OK         cloud storage programs: OneDrive, Dropbox, Google Drive, Box, MEGA, pCloud, Suga
rSync, Syncthing, Nextcloud, IDrive, FreeFileSync: every record, database, setting and log; not the programs a
nd not the cached copies of the user files
[C0F] RAW-SCAN     NOT_FOUND  network scanners: Advanced IP Scanner, SoftPerfect Network Scanner, Angry IP Sca
nner, Nmap/Zenmap, Advanced Port Scanner (settings, results, recent targets)
[C0F] RAW-ETL      OK         Windows trace logs: WDI (boot and shutdown performance), LogFiles\WMI, SleepStud
y, power efficiency, Delivery Optimization
[C0F] RAW-APPS     NOT_FOUND  other programs that keep user activity: Steam, VLC, Aspera Connect, Synology Dri
ve
[C0F] RAW-TEMP     OK         files in the Temp folders, programs and scripts first, then the newest (up to 50
0 MB per file and temp_total_mb in total, 2048 MB when not set; the rest is listed); switch off with temp_file
s=N
[C0F] RAW-IIS      NOT_FOUND  IIS: configuration, configuration history, site logs, HTTP.sys error logs
[C0F] RAW-SQL      NOT_FOUND  Microsoft SQL Server error logs
[C0F] RAW-WEBAPP   NOT_FOUND  web applications: WordPress/PHP/IIS config files and Apache, nginx, XAMPP logs
[C0F] RAW-DBLOG    OK         database logs and configuration: MySQL, MariaDB, PostgreSQL, MongoDB, Oracle (an
y drive and folder)
[C0F] RAW-DOCKER   NOT_FOUND  Docker and Podman: engine settings, container configuration and logs, Docker Des
ktop and Podman Desktop settings, client config
[C0F] RAW-TIME     NOT_FOUND  time synchronisation: Windows Time service logs and the configuration and logs o
f third-party NTP/PTP products
[C0F] RAW-REMCOS   NOT_FOUND  files of the Remcos remote access trojan (keyboard log, screenshots, microphone)
 in its usual folders
[C0F] RAW-DOCKERFILES NOT_FOUND  Dockerfiles, compose files and Docker Desktop files found in the user profile
s
[C0F] RAW-K8S      NOT_FOUND  Kubernetes: kubeconfig files and Windows node (kubelet, kube-proxy) configuratio
n and logs
[C0F] RAW-SRVLOGS  NOT_FOUND  DHCP, DNS and User Access Logging (UAL) files
[C0F] RAW-MEMFILES OK         crash dumps, pagefile, swapfile, hibernation file (files above the size limit ar
e listed as skipped)
[C0F] RAW-BOOT     OK         boot files and setup logs (BCD, boot.ini, bootstat, Panther, CBS)
[C0F] RAW-MFT      OK         $MFT copy, mft.csv, bodyfile
[C0F] RAW-USN      OK         USN change journal
[C0F] Raw files finished in 6m44s | total 9m59s
[C0F] PARSE-EVTX   OK         event logs parsed to CSV (every event, plus highlights)
[C0F] PARSE-PF     OK         Prefetch files parsed to CSV (run counts, last 8 run times, volumes, files loade
d)
[C0F] PARSE-REG    OK         registry hives parsed to CSV (key subtrees, UserAssist, BAM, ShimCache, Amcache)
[C0F] PARSE-DRV    OK         drives connected in the past (computer and every user)
[C0F] PARSE-BKEYS  OK         browser password keys (Chromium, Windows DPAPI)
[C0F] PARSE-ACC    OK         accounts: enabled, locked, password set and reset, created
[C0F] PARSE-RECYCLE EMPTY      Recycle Bin: original path, size and deletion time
[C0F] PARSE-SIGN   OK         digital signatures of running programs, services, drivers and loaded libraries
[C0F] PARSE-UFILES OK         user files (Desktop, Downloads, Documents, Temp, Public): hashes, signature, dow
nload source
[C0F] PARSE-PE     OK         program files: sections, entropy, imports, exports, compile time
[C0F] PARSE-PROGS  OK         executed-program analysis: installed versus portable, where they run from
[C0F] PARSE-ANTIFOR OK         anti-forensics indicators (log clearing, timestamp tampering, wipers, Defender,
 shadow copies)
[C0F] Collection finished. Collected 68, empty 2, not found 24, skipped 3, failed 0, partial 0
[C0F] Analysis finished in 2m40s | total 12m40s
[C0F] REPORT-HTML  OK         HTML report (browse the collection)
[C0F] Report finished in 0m00s | total 12m40s
[C0F] Hashing finished in 4m03s | total 16m44s
[C0F] Creating encrypted archive (7-Zip AES-256, file names encrypted) ...
[C0F] Archive + test finished in 21m49s | total 38m33s

 TIME USED
 Memory dump      1m56s
 Live state       1m17s
 Raw files        6m44s
 Analysis         2m40s
 Report           0m00s
 Hashing          4m03s
 Archive + test   21m49s
 TOTAL            38m33s   (from YES 2027-01-02T08:24:46Z to 2027-01-02T09:03:19Z)

==============================================================================
 [C0F] COLLECTION FINISHED - status: COMPLETE
 Output folder    : C:\C0F-KIT\WIN11-LAB
 HTML report      : inside the archive, after extracting: C0F_U2QJ8UWV\C0F Windows WIN11-LAB-20270102 00-37-26
.html
 Evidence archive : C:\C0F-KIT\WIN11-LAB\WIN11-LAB_10.0.2.15_02-Jan-2027_00-23-55-32840_UTC-0800.7z   size: 2.
23 GB
 SHA-256          : d9571cebf00c9609cf5ce5fb2f7f05c7bc4b4cee59b843c698fa1638ed25aa22
 Report (readable): C:\C0F-KIT\WIN11-LAB\WIN11-LAB_10.0.2.15_02-Jan-2027_00-23-55-32840_UTC-0800.report.txt
 Custody summary  : C:\C0F-KIT\WIN11-LAB\WIN11-LAB_10.0.2.15_02-Jan-2027_00-23-55-32840_UTC-0800.custody.txt
 Archive password : the short hostname of this system: WIN11-LAB
 Collected: 69   Empty: 2   Not found / not applicable: 24   Failed/timeout: 0   Partial: 0
 Support log      : C:\C0F-KIT\WIN11-LAB\C0F_U2QJ8UWV.support.log   (send this one when something went wrong:
no host name, address, user, case or collector in it)
==============================================================================

C0F finished (exit code 0). Press any key to close this window.
```

Every step explained: [STEP-BY-STEP.md](STEP-BY-STEP.md). Run of the NTFS reader `c0f-ntfs`: [DEMO.md](DEMO.md).
