/* cat.inc - the collection catalog (data table) and the raw-file collection driven by it.
 * Included by c0f.c. One table says WHAT is collected; new artifacts are new rows, not new code.
 * All raw files are copied by ONE c0f-ntfs "list" call (each call has a start-up cost), then the log
 * is split back per category so every category gets its own result in items.csv. */

/* every live file-system path in this file goes through u2wp: folders deeper than the 260-character MAX_PATH limit are listed too
   (the raw reader itself has no such limit) */
#define u2w u2wp

enum { K_FILE, K_BLIND, K_DIR, K_DIRR, K_HIVE, K_UFILE, K_UDIR, K_UDIRR, K_UHIVE, K_UPROF, K_SQL, K_PGDATA };
typedef struct { const char *id, *what, *domain; int kind; const char *rel; const wchar_t *pat; const char *names; } cat_t;

#define UP "AppData\\Roaming\\Microsoft\\Windows\\"
#define UL "AppData\\Local\\"
/* names for K_UPROF: looked for in the base folder and in each of its sub folders (Default, Profile 1, ...). "name*" = pattern, "folder\\pattern" = in that
   sub folder, "folder\\**" = the whole sub folder. The side files of an open SQLite database (-wal, -shm, -journal) match the patterns too. */
static const char CHROMIUM_NAMES[] = "History*|Cookies*|Network\\Cookies*|Extension Cookies*|Network\\Extension Cookies*|Web Data*|Login Data*|Bookmarks*|Favicons*|Shortcuts*|Top Sites*|Preferences|Secure Preferences|Visited Links|Network Action Predictor*"
  "|Current Session|Current Tabs|Last Session|Last Tabs|Sessions\\*|DownloadMetadata|Media History*|Network Persistent State|Network\\Network Persistent State|Reporting and NEL*|Network\\Reporting and NEL*|Trust Tokens*|Network\\Trust Tokens*"
  "|QuotaManager*|WebStorage\\QuotaManager*|Sync Data\\**|IndexedDB\\**|Local Storage\\leveldb\\**|Session Storage\\**|Collections\\collectionsSQLite*|WebAssistDatabase*|Local State|Snapshots\\**"
  "|360Bookmarks*|360History*|Ya Passman Data*|Ya Autofill Data*|Passman Logs*";
static const char FIREFOX_NAMES[]  = "*.sqlite*|*.json|prefs.js|user.js|key*.db|cert9.db|signon*.*|sessionstore*|bookmarkbackups\\**|sessionstore-backups\\**|weave\\**";

static const cat_t CAT[] = {
  /* W07 registry */
  { "RAW-HIVES", "registry hives with transaction logs and transaction files (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, COMPONENTS, DRIVERS, BBI, ELAM, Amcache, service accounts)", "W07", K_HIVE, "\\Windows\\System32\\config\\SYSTEM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SOFTWARE", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SAM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SECURITY", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\DEFAULT", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\COMPONENTS", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\DRIVERS", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\BBI", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\ELAM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\appcompat\\Programs\\Amcache.hve", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\BCD-Template", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\userdiff", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\VSMIDK", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_DIR, "\\Windows\\System32\\config", L"*.blf|*.regtrans-ms|*.LOG*|*.sav", 0 },
  { "RAW-HIVES", 0, "W07", K_DIR, "\\Windows\\System32\\config\\TxR", L"*", 0 },
  { "RAW-HIVES", 0, "W07", K_DIR, "\\Windows\\appcompat\\Programs", L"Amcache*", 0 },
  { "RAW-REGBACK", "registry backup (RegBack) and old copies", "W07", K_DIR, "\\Windows\\System32\\config\\RegBack", L"*", 0 },
  { "RAW-USERHIVES", "user and service-account registry hives (NTUSER.DAT, UsrClass.dat) with logs and transaction files (.blf, .regtrans-ms)", "W07", K_UHIVE, "NTUSER.DAT", 0, 0 },
  { "RAW-USERHIVES", 0, "W07", K_UHIVE, UL "Microsoft\\Windows\\UsrClass.dat", 0, 0 },
  { "RAW-USERHIVES", 0, "W07", K_UDIR, "", L"NTUSER.DAT*|ntuser.pol", 0 },
  { "RAW-USERHIVES", 0, "W07", K_UDIR, "AppData\\Local\\Microsoft\\Windows", L"UsrClass.dat*", 0 },
  { "RAW-MSIX", "registry files of Store apps (MSIX): settings.dat, User.dat, UserClasses.dat, Registry.dat", "W07", K_UDIR, "AppData\\Local\\Packages\\*\\SystemAppData\\Helium", L"*.dat*", 0 },
  { "RAW-MSIX", 0, "W07", K_UDIR, "AppData\\Local\\Packages\\*\\Settings", L"settings.dat*", 0 },
  { "RAW-MSIX", 0, "W07", K_DIR, "\\Program Files\\WindowsApps\\*", L"Registry.dat*", 0 },
  { "RAW-MSIX", 0, "W07", K_DIR, "\\Windows\\SystemApps\\*", L"Registry.dat*", 0 },
  /* W08 event logs */
  { "RAW-EVTX", "event logs: everything under winevt (all *.evtx in Logs and every sub-folder, traces) and *.evt on Windows 2003", "W08", K_DIRR, "\\Windows\\System32\\winevt", L"*", 0 },
  { "RAW-EVTX", 0, "W08", K_DIR, "\\Windows\\System32\\config", L"*.evt", 0 },
  { "RAW-EVTX", 0, "W08", K_FILE, "\\ProgramData\\Microsoft\\Diagnosis\\EventTranscript\\EventTranscript.db", 0, 0 },
  /* W09 NTFS metadata (the $MFT and the USN journal have their own steps) */
  { "RAW-NTFSMETA", "NTFS metadata files ($LogFile, $MFTMirr, $Boot, $Bitmap, $Secure:$SDS, $UsnJrnl:$Max, $Tops:$T)", "W09", K_BLIND, "\\$LogFile", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$MFTMirr", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Boot", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Bitmap", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Secure|$SDS", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Extend\\$UsnJrnl|$Max", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Extend\\$RmMetadata\\$TxfLog\\$Tops|$T", 0, 0 },
  /* W10 execution evidence */
  { "RAW-PREFETCH", "Prefetch files (*.pf)", "W10", K_DIR, "\\Windows\\Prefetch", L"*.pf", 0 },
  { "RAW-SRUM", "SRUM database with every transaction log", "W10", K_FILE, "\\Windows\\System32\\sru\\SRUDB.dat", 0, 0 },
  { "RAW-SRUM", 0, "W10", K_DIRR, "\\Windows\\System32\\sru", L"*", 0 },
  { "RAW-EXEC", "Amcache helpers, RecentFileCache, PCA program compatibility records, Timeline", "W10", K_DIRR, "\\Windows\\appcompat\\Programs", L"*", 0 },
  { "RAW-EXEC", 0, "W10", K_BLIND, "\\System Volume Information\\Syscache.hve", 0, 0 },
  { "RAW-EXEC", 0, "W10", K_BLIND, "\\System Volume Information\\Syscache.hve.LOG1", 0, 0 },
  { "RAW-EXEC", 0, "W10", K_BLIND, "\\System Volume Information\\Syscache.hve.LOG2", 0, 0 },
  { "RAW-EXEC", 0, "W10", K_DIRR, "\\Windows\\appcompat\\pca", L"*", 0 },
  { "RAW-EXEC", 0, "W10", K_UDIRR, UL "ConnectedDevicesPlatform", L"*.db*", 0 },
  { "RAW-LNK", "recent files: LNK, Jump Lists (Automatic/Custom Destinations), Office recent; shortcuts on the Desktop and in the Start Menu", "W10", K_UDIRR, UP "Recent", L"*", 0 },
  { "RAW-LNK", 0, "W10", K_UDIRR, "AppData\\Roaming\\Microsoft\\Office\\Recent", L"*", 0 },
  { "RAW-LNK", 0, "W10", K_UDIR, "Desktop", L"*.lnk|*.url|*.website", 0 },
  { "RAW-LNK", 0, "W10", K_UDIR, "OneDrive*\\Desktop", L"*.lnk|*.url|*.website", 0 },
  { "RAW-LNK", 0, "W10", K_UDIRR, "AppData\\Roaming\\Microsoft\\Windows\\Start Menu", L"*.lnk|*.url", 0 },
  { "RAW-LNK", 0, "W10", K_DIRR, "\\ProgramData\\Microsoft\\Windows\\Start Menu", L"*.lnk|*.url", 0 },
  { "RAW-THUMB", "thumbnail caches (thumbcache_*.db)", "W10", K_UDIR, UL "Microsoft\\Windows\\Explorer", L"*.db", 0 },
  { "RAW-SEARCH", "Windows Search database (computer and each user)", "W10", K_DIRR, "\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows", L"*", 0 },
  { "RAW-SEARCH", 0, "W10", K_UDIRR, "AppData\\Roaming\\Microsoft\\Search\\Data\\Applications", L"*", 0 },
  /* W06 persistence / W13 PowerShell */
  { "RAW-TASKS", "scheduled tasks (task XML files, old .job files, old task log, PowerShell scheduled jobs)", "W06", K_DIRR, "\\Windows\\System32\\Tasks", L"*", 0 },
  { "RAW-TASKS", 0, "W06", K_FILE, "\\Windows\\Tasks\\SchedLgU.txt", 0, 0 },
  { "RAW-TASKS", 0, "W06", K_DIR, "\\Windows\\Tasks", L"*", 0 },
  { "RAW-TASKS", 0, "W06", K_FILE, "\\Windows\\SchedLgU.txt", 0, 0 },
  { "RAW-TASKS", 0, "W06", K_DIRR, "\\Windows\\SysWOW64\\Tasks", L"*", 0 },
  { "RAW-TASKS", 0, "W06", K_UDIRR, "AppData\\Local\\Microsoft\\Windows\\PowerShell\\ScheduledJobs", L"*", 0 },
  { "RAW-WMI", "WMI repository (permanent event subscriptions live here)", "W06", K_DIRR, "\\Windows\\System32\\wbem\\Repository", L"*", 0 },
  { "RAW-STARTUP", "Startup folders (all users and each user)", "W06", K_DIRR, "\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", L"*", 0 },
  { "RAW-STARTUP", 0, "W06", K_UDIRR, UP "Start Menu\\Programs\\Startup", L"*", 0 },
  { "RAW-GPO", "Group Policy files and history", "W06", K_DIRR, "\\Windows\\System32\\GroupPolicy", L"*", 0 },
  { "RAW-GPO", 0, "W06", K_DIRR, "\\Windows\\System32\\GroupPolicyUsers", L"*", 0 },
  { "RAW-GPO", 0, "W06", K_DIRR, "\\ProgramData\\Microsoft\\Group Policy\\History", L"*", 0 },
  { "RAW-GPO", 0, "W06", K_UDIRR, "AppData\\Local\\Microsoft\\Group Policy\\History", L"*", 0 },
  { "RAW-PSHIST", "PowerShell history (PSReadLine), profiles and ISE autosave files", "W13", K_UDIRR, UP "PowerShell\\PSReadLine", L"*", 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\WindowsPowerShell\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\PowerShell\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UDIRR, "AppData\\Local\\Microsoft_Corporation\\powershell_ise.exe_StrongName*", L"*.ps1|*.config", 0 },
  /* W04 network, W15 USB, W16 remote */
  { "RAW-ETC", "drivers\\etc (hosts, services, networks, protocol, lmhosts)", "W04", K_DIR, "\\Windows\\System32\\drivers\\etc", L"*", 0 },
  { "RAW-FIREWALL", "Windows Firewall log (pfirewall.log and older copy), also in the folder set by policy", "W04", K_DIR, "\\Windows\\System32\\LogFiles\\Firewall", L"*", 0 },
  { "RAW-FIREWALL", 0, "W04", K_DIR, "\\Windows", L"pfirewall*", 0 },
  { "RAW-WLAN", "Wi-Fi profiles", "W04", K_DIRR, "\\ProgramData\\Microsoft\\Wlansvc\\Profiles", L"*", 0 },
  { "RAW-USB", "device installation logs (setupapi), also the older rotated ones", "W15", K_DIR, "\\Windows\\INF", L"setupapi*.log", 0 },
  { "RAW-USB", 0, "W15", K_FILE, "\\Windows\\setupapi.log", 0, 0 },
  { "RAW-RDP", "RDP client cache and saved connections", "W16", K_UDIRR, UL "Microsoft\\Terminal Server Client\\Cache", L"*", 0 },
  { "RAW-RDP", 0, "W16", K_UFILE, "Documents\\Default.rdp", 0, 0 },
  { "RAW-BROWSER", "browser data: Chrome, Edge (also Beta, Dev and Canary), Brave, Vivaldi, Opera, Chromium, Yandex, Arc, 360, QQ, UC, CocCoc, Wave, Supermium, Prisma Access, Puffin, Firefox, old Edge, Internet Explorer: history, open tabs, downloads, cookies, saved logins, extensions storage", "W11", K_UPROF, "AppData\\Local\\Google\\Chrome\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Google\\Chrome Beta\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Google\\Chrome Dev\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Google\\Chrome SxS\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Microsoft\\Edge\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Microsoft\\Edge Beta\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Microsoft\\Edge Dev\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Microsoft\\Edge SxS\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Vivaldi\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Chromium\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Packages\\TheBrowserCompany.Arc_*\\LocalCache\\Local\\Arc\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\CocCoc\\Browser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Tencent\\QQBrowser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\UCBrowser\\User Data*", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\WaveBrowser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Supermium\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Palo Alto Networks\\PrismaAccessBrowser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Yandex\\YandexBrowser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\360se6\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\Opera Software\\Opera Stable", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\Opera Software\\Opera GX Stable", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Opera Software\\Opera Stable", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Opera Software\\Opera GX Stable", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\Mozilla\\Firefox\\Profiles", 0, FIREFOX_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Local\\Packages\\Mozilla.Firefox_*\\LocalCache\\Roaming\\Mozilla\\Firefox\\Profiles", 0, FIREFOX_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UDIR, "AppData\\Roaming\\Mozilla\\Firefox", L"*.ini", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIR, "AppData\\Local\\Packages\\TheBrowserCompany.Arc_*\\LocalCache\\Local\\Arc", L"Storable*.json", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Local\\PuffinSecureBrowser", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\Microsoft.MicrosoftEdge_8wekyb3d8bbwe", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIR, "AppData\\Local\\Microsoft\\Windows\\WebCache", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Local\\Microsoft\\Internet Explorer", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Roaming\\Microsoft\\Internet Explorer", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Local\\Microsoft\\Windows\\History", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Local\\Microsoft\\Windows\\Cookies", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Local\\Microsoft\\Windows\\INetCookies", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Roaming\\Microsoft\\Windows\\Cookies", L"*", 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIRR, "AppData\\Local\\Microsoft\\Windows\\IEDownloadHistory", L"*", 0 },
  /* W11 browsers (every profile of every user) */
  /* W12 credentials (DPAPI material; sensitive: authorized use only) */
  { "RAW-CRED", "DPAPI master keys, Credential Manager and Vault files", "W12", K_UDIRR, "AppData\\Roaming\\Microsoft\\Protect", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_UDIRR, "AppData\\Roaming\\Microsoft\\Credentials", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_UDIRR, UL "Microsoft\\Credentials", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_UDIRR, UL "Microsoft\\Vault", L"*", 0 },
  { "RAW-CRED", 0, "W12", K_DIRR, "\\Windows\\System32\\Microsoft\\Protect", L"*", 0 },
  /* W14 security products */
  { "RAW-DEFENDER", "Microsoft Defender: support logs, detection history, quarantine (stored encrypted by Defender)", "W14", K_DIRR, "\\ProgramData\\Microsoft\\Windows Defender\\Support", L"*", 0 },
  { "RAW-DEFENDER", 0, "W14", K_DIRR, "\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History", L"*", 0 },
  { "RAW-DEFENDER", 0, "W14", K_DIRR, "\\ProgramData\\Microsoft\\Windows Defender\\Quarantine", L"*", 0 },
  { "RAW-DEFENDER", 0, "W14", K_DIRR, "\\ProgramData\\Microsoft\\Microsoft AntiMalware\\Support", L"*", 0 },
  { "RAW-DEFENDER", 0, "W14", K_FILE, "\\Windows\\Temp\\MpCmdRun.log", 0, 0 },
  { "RAW-DEFENDER", 0, "W14", K_FILE, "\\Windows\\Debug\\msert.log", 0, 0 },
  { "RAW-AV", "logs, reports and quarantine of third-party antivirus and EDR products", "W14", K_DIRR, "\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data\\Quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Local\\Symantec\\Symantec Endpoint Protection\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\Endpoint Security\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\Endpoint Security\\Logs_Old", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\DesktopProtection", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\VirusScan", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\Agent\\AgentEvents", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\Agent\\logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Sophos\\*\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Sophos\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Trend Micro", L"*|<*.exe|<*.dll|<*.sys|<*.ptn*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\Program Files*\\Trend Micro\\Security Agent\\Report", L"*.log", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\Program Files*\\Trend Micro\\Security Agent\\ConnLog", L"*.log", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\ESET\\ESET Security\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\ESET\\ESET NOD32 Antivirus\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\ESET\\RemoteAdministrator\\Agent\\EraAgentApplicationData\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Local\\ESET\\ESET Security\\Quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Bitdefender\\Endpoint Security\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Bitdefender\\Desktop\\Profiles\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Malwarebytes\\MBAMService\\logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Malwarebytes\\MBAMService\\ScanResults", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Malwarebytes\\Malwarebytes Anti-Malware\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Roaming\\Malwarebytes\\Malwarebytes Anti-Malware\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Avast Software\\Avast\\Log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Avast Software\\Persistent Data\\Avast\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_FILE, "\\ProgramData\\Avast Software\\Avast\\Chest\\index.xml", 0, 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\AVG\\Antivirus\\log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\AVG\\Antivirus\\report", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\AVG\\Persistent Data\\Antivirus\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Avira\\Antivirus\\LOGFILES", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Avira\\Security\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\F-Secure\\Log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\F-Secure\\Antivirus\\ScheduledScanReports", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Cylance\\Desktop", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Cylance\\Optics\\Log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Sentinel\\logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Windows\\System32\\drivers\\CrowdStrike\\Quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\crs1\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\apv2\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\crb1\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\Program Files\\Elastic\\Endpoint\\state\\log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\HitmanPro\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\HitmanPro.Alert\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\ProgramData\\Emsisoft\\Reports", L"*", 0 },
  { "RAW-AV", 0, "W14", K_FILE, "\\ProgramData\\WRData\\WRLog.log", 0, 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\VIPRE Business Agent\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\TotalAV\\logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Avast Software\\Icarus\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\ProgramData\\AVG\\Antivirus", L"FileInfo2.db|lsdb2.json", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Avira\\VPN", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files*\\Bitdefender*", L"*.db|*.db-wal|*.db-shm", 0 },
  { "RAW-AV", 0, "W14", K_FILE, "\\ComboFix.txt", 0, 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files*\\Cylance\\Desktop\\log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\.equarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\Program Files\\Elastic\\Endpoint\\state\\.equarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Local\\F-Secure\\Log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\ProgramData\\HitmanPro.Alert", L"excalibur.db*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\HitmanPro\\Quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files (x86)\\McAfee\\ePolicy Orchestrator\\Apache2\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files (x86)\\McAfee\\ePolicy Orchestrator\\DB\\Events", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files (x86)\\McAfee\\ePolicy Orchestrator\\Server\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\MSC\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\datareputation\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\McAfee\\Managed\\VirusScan\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files (x86)\\McAfee\\DLP\\WCF Service\\Log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\ProgramData\\RogueKiller\\logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\SecureAge Technology\\SecureAge\\log", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Roaming\\SUPERAntiSpyware\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data\\CmnClnt\\ccSubSDK", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data", L"registrationInfo.xml", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files*\\TotalAV\\logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIR, "\\Program Files*\\Trend Micro\\*\\Quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Roaming\\VIPRE Business", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Roaming\\GFI Software\\AntiMalware\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Roaming\\Sunbelt Software\\AntiMalware\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Kaspersky Lab\\*\\Traces", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Kaspersky Lab\\*\\Report*", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Kaspersky Lab", L"*.log*|*.rpt|*.txt", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\KasperskyLab", L"*.log*|*.rpt|*.txt", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Cyvera\\Logs", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Cyvera\\Quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIR, "AppData\\Roaming\\Cyvera", L"*.log*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\PaloAltoNetworks\\Traps\\quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\PaloAltoNetworks\\Cortex XDR\\quarantine", L"*", 0 },
  { "RAW-AV", 0, "W14", K_UDIRR, "AppData\\Local\\Palo Alto Networks\\GlobalProtect", L"*.log*", 0 },
  { "RAW-AV", 0, "W14", K_DIRR, "\\Program Files*\\Palo Alto Networks\\GlobalProtect", L"*.log*", 0 },
  { "RAW-REMOTE", "remote access tools: AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, LogMeIn, MeshAgent, UltraViewer, Supremo, Radmin, VNC, Atera, Kaseya and others", "W04", K_UDIR, "AppData\\Roaming\\AnyDesk", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Roaming\\AnyDesk\\chat", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\AnyDesk", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\TeamViewer", L"Connections*.txt", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\TeamViewer", L"TeamViewer*_Logfile*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Roaming\\TeamViewer", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\TeamViewer\\MRU", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\ScreenConnect\\App_Data", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\ScreenConnect Client*", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\Splashtop\\Splashtop Remote\\Server\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Splashtop\\Temp\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\LogMeIn\\Logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Local\\Temp\\LogMeInLogs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files\\Mesh Agent", L"*.msh", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files\\Mesh Agent", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\UltraViewer", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\UltraViewer", L"*log*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\SupremoRemoteDesktop", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Local\\RealVNC", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\RealVNC-Service", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\TightVNC\\Server\\Logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Ammyy", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\ATERA Networks\\AteraAgent", L"*.txt", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\ATERA Networks\\AteraAgent", L"*.ini", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Windows\\Action1\\logs", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\DWAgent*", L"*.log*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Kaseya\\Log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Local\\Kaseya\\Log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files\\Level", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\Remote Utilities - Host\\Logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Remote Utilities", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Remote Manipulator System", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\ZohoMeeting", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Local\\ZohoMeeting", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Roaming\\mRemoteNG", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "Videos\\AnyDesk", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\RustDesk", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Windows\\System32\\rserver30", L"*.htm", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Windows\\SysWOW64\\rserver30", L"*.htm", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Windows\\System32\\rserver30\\CHATLOGS", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Windows\\SysWOW64\\rserver30\\CHATLOGS", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "Documents\\ChatLogs", L"*.htm", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Local\\ISL Online Cache\\ISL Light Client\\*", L"*.out", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Local\\ISL Online Cache\\ISL Light Client\\*\\conf", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Local\\ISL Online Cache\\ISL Light\\*", L"*.out", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files (x86)\\ISL Online\\ISL AlwaysOn", L"session.xml|*.out|StaticConfiguration.ini", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files (x86)\\ISL Online\\ISL AlwaysOn\\sessions\\*", L"*.out", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files (x86)\\ISL Online\\ISL AlwaysOn\\status", L"tray", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\ITarian\\Endpoint Manager\\rmmlogs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\Comodo\\Endpoint Manager\\rmmlogs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\Kaseya\\*", L"agentmon.log*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Local\\Temp", L"KASetup.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Windows\\Temp", L"KASetup.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Local\\mRemoteNG", L"user.config|*.log|confCons.xml*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\mRemoteNG", L"user.config", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Net Monitor for Employees Pro", L"*|<*.exe|<*.dll", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\Net Monitor for Employees Pro\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\Net Monitor for Employees Pro\\config", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\Remote Manipulator System - Host\\Logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\JWrapper-Remote Access\\logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\SimpleHelp\\logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Roaming\\JWrapper-SimpleHelp Technician\\logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\Splashtop\\Splashtop Remote\\Splashtop Gateway\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Splashtop\\Splashtop Remote Client for ST*\\*\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files (x86)\\ManageEngine\\UEMS_Agent\\logs", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Local\\VirtualStore\\Program Files (x86)\\ManageEngine\\UEMS_Agent\\logs", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files\\Xeox", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Local\\ZohoMeeting", L"*.conf", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Local\\ZohoMeeting\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\ZohoMeeting\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\ZohoMeeting", L"*.conf", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\ZohoMeeting\\UnAttended\\ZohoMeeting\\logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\ZohoMeeting\\UnAttended\\ZohoMeeting", L"*.conf|*.txt", 0 },
  { "RAW-TRANSFER", "file transfer tools: rclone, WinSCP, FileZilla, Robo-FTP (settings can hold stored logins); WinSCP.ini and rclone.conf are looked for on every fixed drive", "W04", K_UFILE, ".rclone.conf", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_UFILE, ".config\\rclone\\rclone.conf", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_UFILE, "AppData\\Roaming\\rclone\\rclone.conf", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_UFILE, "AppData\\Local\\rclone\\rclone.conf", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_FILE, "\\Windows\\rclone.conf", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_FILE, "\\Windows\\System32\\rclone.conf", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_UFILE, "AppData\\Roaming\\WinSCP.ini", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_UFILE, "AppData\\Roaming\\WinSCP\\WinSCP.ini", 0, 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIR, "\\Program Files*\\WinSCP", L"WinSCP.ini", 0 },
  { "RAW-TRANSFER", 0, "W04", K_UDIRR, "Downloads", L"WinSCP.ini", 0 },
  { "RAW-TRANSFER", 0, "W04", K_UDIRR, "Downloads", L"rclone*.conf", 0 },
  { "RAW-TRANSFER", 0, "W04", K_UDIRR, "Desktop", L"rclone*.conf", 0 },
  { "RAW-TRANSFER", 0, "W04", K_UDIR, "AppData\\Roaming\\FileZilla", L"*.xml*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_UDIR, "AppData\\Roaming\\FileZilla", L"*.sqlite3*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_UDIR, "AppData\\Roaming\\FileZilla Server", L"*.xml*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIR, "\\Program Files*\\FileZilla Server\\Logs", L"*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIRR, "\\ProgramData\\filezilla-server", L"*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIRR, "\\Program Files*\\Robo-FTP*\\UserData", L"*.s|*.log|config.xml", 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIRR, "\\Program Files*\\Robo-FTP*\\UserData\\*\\Logs", L"*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIRR, "\\Program Files*\\Robo-FTP*\\ProgramData\\Logs", L"*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIRR, "\\Program Files*\\Robo-FTP*\\ProgramData\\Debug", L"*", 0 },
  { "RAW-TRANSFER", 0, "W04", K_DIR, "\\Program Files*\\Robo-FTP*\\ProgramData", L"config.xml|SchedulerService.sqlite*", 0 },
  { "RAW-PSTRANS", "PowerShell transcripts (every fixed drive, Documents of every user and the folder set by policy)", "W13", K_UDIRR, "Documents", L"PowerShell_transcript*", 0 },
  { "RAW-PSTRANS", 0, "W13", K_UDIRR, "OneDrive*\\Documents", L"PowerShell_transcript*", 0 },
  { "RAW-PSTRANS", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.config.json", 0, 0 },
  { "RAW-PSTRANS", 0, "W13", K_DIR, "\\Windows\\System32\\*", L"PowerShell_transcript*", 0 },
  { "RAW-PSTRANS", 0, "W13", K_DIR, "\\Windows\\SysWOW64\\*", L"PowerShell_transcript*", 0 },
  { "RAW-RECYCLE", "Recycle Bin records ($I files, INFO2) of every fixed drive; the deleted content itself is not copied", "W09", K_DIRR, "\\RECYCLER", L"INFO2", 0 },
  { "RAW-BITS", "BITS transfer database (background downloads)", "W04", K_DIR, "\\ProgramData\\Microsoft\\Network\\Downloader", L"*", 0 },
  { "RAW-WER", "Windows Error Reporting and program crash dumps", "W10", K_DIRR, "\\ProgramData\\Microsoft\\Windows\\WER", L"*", 0 },
  { "RAW-WER", 0, "W10", K_UDIRR, "AppData\\Local\\Microsoft\\Windows\\WER", L"*", 0 },
  { "RAW-WER", 0, "W10", K_UDIR, "AppData\\Local\\CrashDumps", L"*", 0 },
  { "RAW-OLDWIN", "previous Windows (Windows.old): registry hives, event logs, SRUM, tasks, Amcache, Group Policy, Prefetch, WMI repository, firewall log, device installation log, crash dumps; the profiles in Windows.old are part of every item that reads user folders", "W09", K_DIR, "\\Windows.old\\Windows\\System32\\config", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\System32\\config\\RegBack", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\System32\\winevt", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\System32\\config\\TxR", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\System32\\sru", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\System32\\Tasks", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\Tasks", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_FILE, "\\Windows.old\\Windows\\SchedLgU.txt", 0, 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\SysWOW64\\Tasks", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\appcompat\\Programs", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\appcompat\\pca", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\System32\\GroupPolicy", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\Windows\\System32\\wbem\\Repository", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\Prefetch", L"*.pf", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\System32\\LogFiles\\Firewall", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows", L"pfirewall*|*.dmp|setupapi.log", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\Minidump", L"*.dmp", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\INF", L"setupapi*.log", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIR, "\\Windows.old\\Windows\\System32\\drivers\\etc", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\ProgramData\\Microsoft\\Windows Defender\\Support", L"*", 0 },
  { "RAW-OLDWIN", 0, "W09", K_DIRR, "\\Windows.old\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History", L"*", 0 },
  { "RAW-CHAT", "chat programs: Teams, Slack, Discord, Telegram, WhatsApp, Signal, Skype, Viber, Zoom, Session, mIRC, HexChat (databases, logs and settings; session data can give access to the account)", "W11", K_UDIRR, "AppData\\Roaming\\Microsoft\\Teams\\IndexedDB", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Microsoft\\Teams\\Local Storage\\leveldb", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Microsoft\\Teams\\Cache", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UFILE, "AppData\\Roaming\\Microsoft\\Teams\\desktop-config.json", 0, 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\Microsoft\\Teams", L"*.txt", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\Logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\MicrosoftTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\Logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\EBWebView\\WV2Profile_tfw\\IndexedDB", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\EBWebView\\WV2Profile_tfw\\Local Storage\\leveldb", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Slack\\IndexedDB", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Slack\\Local Storage\\leveldb", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Slack\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Slack\\Cache", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Slack\\storage", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\discord\\Cache", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\discord\\Local Storage\\leveldb", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "Downloads\\Telegram Desktop", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\WhatsApp\\Cache", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\WhatsApp\\Local Storage\\leveldb", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\WhatsApp\\IndexedDB", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\WhatsApp\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Local\\Packages\\*WhatsAppDesktop*\\LocalState", L"*.db*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\*WhatsAppDesktop*\\LocalState\\shared\\transfers", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Signal\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UFILE, "AppData\\Roaming\\Signal\\config.json", 0, 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\Signal\\sql", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Signal\\attachments.noindex", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\Microsoft.SkypeApp_*\\LocalState", L"*.db*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\Skype\\*", L"main.db*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Microsoft\\Skype for Desktop\\IndexedDB", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UFILE, "AppData\\Roaming\\ViberPC\\config.db", 0, 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\ViberPC\\*", L"viber.db*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Zoom\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Zoom\\data", L"*.db*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "Documents\\Zoom", L"*.txt", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Session\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\Session\\sql", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UFILE, "AppData\\Roaming\\Session\\config.json", 0, 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\mIRC\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\HexChat\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Telegram Desktop", L"*|<*.exe|<*.dll|<modules\\", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Skype", L"main.db*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Microsoft\\Skype for Desktop\\Cache", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\*WhatsAppDesktop*\\LocalCache\\Roaming\\WhatsApp\\Cache", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\Packages\\*WhatsAppDesktop*\\LocalCache\\Roaming\\WhatsApp\\Local Storage\\leveldb", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Local\\Packages\\*WhatsAppDesktop*\\LocalState\\profilePictures", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\ViberPC\\*\\Avatars", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\ViberPC\\*\\Backgrounds", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\ViberPC\\*\\Thumbnails", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Local\\Cisco\\Unified Communications\\Jabber\\CSF\\History", L"*.db*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Mattermost\\IndexedDB", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Mattermost\\Local Storage\\leveldb", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Mattermost\\logs", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Local\\IceChat Networks\\IceChat\\Logs", L"*", 0 },
  { "RAW-CLOUD", "cloud storage programs: OneDrive, Dropbox, Google Drive, Box, MEGA, pCloud, SugarSync, Syncthing, Nextcloud, IDrive, FreeFileSync: every record, database, setting and log; not the programs and not the cached copies of the user files", "W09", K_UDIRR, "AppData\\Local\\Microsoft\\OneDrive", L"*|<*.*.*.*\\|<*.exe|<*.dll|<*.msi|<*.pak|<*.node|<*.qml*|<*.png|<*.svg", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Dropbox", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Dropbox\\instance*", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Dropbox\\machine_storage", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Google\\DriveFS", L"*|<content_cache\\|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Google\\Drive", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Box\\Box", L"*|<cache\\|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Box Sync", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Mega Limited\\MEGAsync", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\pCloud", L"*|<Cache\\|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\SugarSync", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Syncthing", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\SyncTrazor", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Roaming\\SyncTrazor", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Roaming\\Nextcloud", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Roaming\\FreeFileSync\\Logs", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_DIRR, "\\ProgramData\\IDrive\\IBCOMMON", L"*|<*.exe|<*.dll|<*.msi|<*.pak|<*.node", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "Dropbox*\\.dropbox.cache", L"*.log", 0 },
  { "RAW-SCAN", "network scanners: Advanced IP Scanner, SoftPerfect Network Scanner, Angry IP Scanner, Nmap/Zenmap, Advanced Port Scanner (settings, results, recent targets)", "W04", K_UDIR, "", L"advanced_ip_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIR, "", L"advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Roaming\\SoftPerfect Network Scanner", L"*", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, ".zenmap", L"*", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, ".nmap", L"*", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, ".masscan", L"*", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Desktop", L"netscan.xml|netscan.lic|ipscan*.xml|*.gnmap|advanced_ip_scanner_*.bin|advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Downloads", L"netscan.xml|netscan.lic|ipscan*.xml|*.gnmap|advanced_ip_scanner_*.bin|advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Documents", L"netscan.xml|netscan.lic|ipscan*.xml|*.gnmap|advanced_ip_scanner_*.bin|advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Local\\Temp", L"netscan.xml|netscan.lic|ipscan*.xml|*.gnmap|advanced_ip_scanner_*.bin|advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\Windows\\Temp", L"netscan.xml|netscan.lic|ipscan*.xml|*.gnmap|advanced_ip_scanner_*.bin|advanced_port_scanner_*.bin", 0 },
  { "RAW-ETL", "Windows trace logs: WDI (boot and shutdown performance), LogFiles\\WMI, SleepStudy, power efficiency, Delivery Optimization", "W10", K_DIR, "\\Windows\\System32\\WDI\\LogFiles", L"*.etl*", 0 },
  { "RAW-ETL", 0, "W10", K_DIRR, "\\Windows\\System32\\WDI\\{*", L"*", 0 },
  { "RAW-ETL", 0, "W10", K_DIRR, "\\Windows\\System32\\LogFiles\\WMI", L"*", 0 },
  { "RAW-ETL", 0, "W10", K_DIRR, "\\Windows\\System32\\SleepStudy", L"*", 0 },
  { "RAW-ETL", 0, "W10", K_DIRR, "\\ProgramData\\Microsoft\\Windows\\Power Efficiency Diagnostics", L"*", 0 },
  { "RAW-ETL", 0, "W10", K_DIR, "\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Logs", L"*.etl*", 0 },
  { "RAW-ETL", 0, "W10", K_UDIRR, "AppData\\Local\\Microsoft\\CLR_v2.0", L"*.log", 0 },
  { "RAW-ETL", 0, "W10", K_UDIRR, "AppData\\Local\\Microsoft\\CLR_v4.0", L"*.log", 0 },
  { "RAW-ETL", 0, "W10", K_UDIRR, "AppData\\Local\\Microsoft\\CLR_v4.0_32", L"*.log", 0 },
  { "RAW-APPS", "other programs that keep user activity: Steam, VLC, Aspera Connect, Synology Drive", "W10", K_DIR, "\\Program Files*\\Steam\\config", L"*.vdf", 0 },
  { "RAW-APPS", 0, "W10", K_DIR, "\\Program Files*\\Steam\\logs", L"*.txt", 0 },
  { "RAW-APPS", 0, "W10", K_UFILE, "AppData\\Roaming\\vlc\\vlc-qt-interface.ini", 0, 0 },
  { "RAW-APPS", 0, "W10", K_UDIRR, "AppData\\Local\\Aspera\\Aspera Connect\\var\\log", L"*.log", 0 },
  { "RAW-APPS", 0, "W10", K_UDIRR, ".aspera\\connect\\var\\log", L"*.log", 0 },
  { "RAW-APPS", 0, "W10", K_UDIRR, "AppData\\Local\\SynologyDrive\\log", L"*", 0 },
  { "RAW-TEMP", "files in the Temp folders, programs and scripts first, then the newest (up to 500 MB per file and temp_total_mb in total, 2048 MB when not set; the rest is listed); switch off with temp_files=N", "W09", K_UDIRR, "AppData\\Local\\Temp", L"*", 0 },
  { "RAW-TEMP", 0, "W09", K_DIRR, "\\Windows\\Temp", L"*", 0 },
  { "RAW-TEMP", 0, "W09", K_UDIRR, "Local Settings\\Temp", L"*", 0 },
  { "RAW-TEMP", 0, "W09", K_DIRR, "\\Windows\\SystemTemp", L"*", 0 },
  { "RAW-TEMP", 0, "W09", K_DIRR, "\\Temp", L"*", 0 },
  /* W17 server logs */
  { "RAW-IIS", "IIS: configuration, configuration history, site logs, HTTP.sys error logs", "W17", K_FILE, "\\Windows\\System32\\inetsrv\\config\\applicationHost.config", 0, 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\inetpub\\history", L"*", 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\inetpub\\logs\\LogFiles", L"*", 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\Windows\\System32\\LogFiles\\HTTPERR", L"*", 0 },
  { "RAW-IIS", 0, "W17", K_DIRR, "\\Windows\\System32\\LogFiles\\W3SVC1", L"*", 0 },
  { "RAW-SQL", "Microsoft SQL Server error logs", "W17", K_SQL, "\\Program Files\\Microsoft SQL Server", 0, 0 },
  { "RAW-WEBAPP", "web applications: WordPress/PHP/IIS config files and Apache, nginx, XAMPP logs", "W17", K_DIRR, "\\inetpub\\wwwroot", L"wp-config.php", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\inetpub\\wwwroot", L"web.config", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\inetpub\\wwwroot", L".htaccess", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\htdocs", L"wp-config.php", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\htdocs", L".htaccess", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\wamp64\\www", L"wp-config.php", 0 },
  { "RAW-WEBAPP", 0, "W17", K_FILE, "\\xampp\\php\\php.ini", 0, 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\apache\\conf", L"*.conf", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\xampp\\apache\\logs", L"*.log", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\Apache24\\conf", L"*.conf", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\Apache24\\logs", L"*.log", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\nginx\\conf", L"*.conf", 0 },
  { "RAW-WEBAPP", 0, "W17", K_DIRR, "\\nginx\\logs", L"*.log", 0 },
  { "RAW-DBLOG", "database logs and configuration: MySQL, MariaDB, PostgreSQL, MongoDB, Oracle (any drive and folder)", "W17", K_DIRR, "\\ProgramData\\MySQL", L"*.err", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\ProgramData\\MySQL", L"my.ini", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MariaDB*", L"*.err", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MariaDB*", L"my.ini", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\PostgreSQL", L"*.log", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\PostgreSQL", L"postgresql.conf", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\PostgreSQL", L"pg_hba.conf", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MongoDB", L"*.log", 0 },
  { "RAW-DBLOG", 0, "W17", K_DIRR, "\\Program Files\\MongoDB", L"mongod.cfg", 0 },
  { "RAW-DOCKER", "Docker and Podman: engine settings, container configuration and logs, Docker Desktop and Podman Desktop settings, client config", "W18", K_FILE, "\\ProgramData\\Docker\\config\\daemon.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"config.v2.json", 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"hostconfig.json", 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"*.log", 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, "AppData\\Roaming\\Docker\\settings.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, "AppData\\Roaming\\Docker\\settings-store.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, ".docker\\config.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, UL "Docker\\log", L"*.log", 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, ".docker\\contexts", L"*.json", 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\containers", L"*.conf|*.json|*.toml", 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, ".config\\containers", L"*.conf|*.json|*.toml|*.ign", 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, "AppData\\Roaming\\containers", L"*.conf|*.json|*.toml|*.ign", 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, ".local\\share\\containers", L"*.conf|*.json|*.toml|*.log", 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, "AppData\\Local\\containers", L"*.conf|*.json|*.toml|*.log", 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, "AppData\\Roaming\\Podman Desktop\\logs", L"*", 0 },
  /* ---- 0.3.2: time evidence (any time-sync product, not only w32time) */
  { "RAW-TIME", "time synchronisation: Windows Time service logs and the configuration and logs of third-party NTP/PTP products", "W08", K_DIR, "\\Windows\\System32\\LogFiles\\W32Time", L"*", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\NTP", L"*.conf", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\NTP", L"*.log", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\NTP", L"*.conf", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\NTP", L"*.log", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\ProgramData\\NTP", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Meinberg", L"*.conf", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Meinberg", L"*.log", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\ProgramData\\Meinberg", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\NetTime", L"*.ini", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\NetTime", L"*.ini", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Greyware", L"*.ini", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Greyware", L"*.log", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\Dimension 4", L"*.ini", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Chrony", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\chrony", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\ProgramData\\chrony", L"*", 0 },
  { "RAW-REMCOS", "files of the Remcos remote access trojan (keyboard log, screenshots, microphone) in its usual folders", "W04", K_UDIR, "AppData\\Roaming\\remcos", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_UDIR, "AppData\\Roaming\\screenshots", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_UDIR, "AppData\\Roaming\\notess", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_UDIR, "AppData\\Roaming\\micrecords", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_UDIR, "AppData\\Roaming\\hpsupport", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_DIR, "\\ProgramData\\remcos", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_DIR, "\\ProgramData\\screenshots", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_DIR, "\\ProgramData\\notess", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_DIR, "\\ProgramData\\micrecords", L"logs*.dat*", 0 },
  { "RAW-REMCOS", 0, "W04", K_DIR, "\\ProgramData\\hpsupport", L"logs*.dat*", 0 },
  /* ---- 0.3.2: databases, forensic files (only when the database question is answered Y): data, redo/undo, tempdb, transaction logs, audit files, backups */
  { "RAW-DBFOR", "database forensic files: SQL Server data, tempdb, transaction logs (.ldf), audit files and backups; MySQL/MariaDB redo, undo and data files; PostgreSQL data folder; Oracle redo and archive logs, control and parameter files; MongoDB data (any drive and folder)", "W17", K_DIRR, "\\Program Files\\Microsoft SQL Server", L"*.ldf", 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\Microsoft SQL Server", L"*.mdf", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\Microsoft SQL Server", L"*.ndf", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\Microsoft SQL Server", L"*.sqlaudit", 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\Microsoft SQL Server", L"*.bak", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\Microsoft SQL Server", L"*.trn", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\Microsoft SQL Server", L"*.xel", 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\ProgramData\\MySQL", L"*", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\MariaDB*\\data", L"*", 0 }, 
  
  { "RAW-DBFOR", 0, "W17", K_PGDATA, "\\Program Files\\PostgreSQL", 0, 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\app", L"alert*.log", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\app", L"redo*.log", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\app", L"*.arc", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\app", L"*.aud", 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\oracle", L"alert*.log", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\oracle", L"redo*.log", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\oracle", L"*.arc", 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\data\\db", L"*", 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Program Files\\MongoDB\\Server\\*\\data", L"*", 0 },
  { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Backup", L"*.bak", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Backup", L"*.sql", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Backups", L"*.bak", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\Backups", L"*.sql", 0 }, { "RAW-DBFOR", 0, "W17", K_DIRR, "\\SQLBackups", L"*", 0 },
  /* ---- 0.3.2: container build files are always collected; volume data only when the container question is answered Y */
  { "RAW-DOCKERFILES", "Dockerfiles, compose files and Docker Desktop files found in the user profiles", "W18", K_UDIRR, "", L"Dockerfile*", 0 },
  { "RAW-DOCKERFILES", 0, "W18", K_UDIRR, "", L"docker-compose*.yml", 0 }, { "RAW-DOCKERFILES", 0, "W18", K_UDIRR, "", L"docker-compose*.yaml", 0 }, { "RAW-DOCKERFILES", 0, "W18", K_UDIRR, "", L"compose*.yaml", 0 },
  { "RAW-DOCKERFILES", 0, "W18", K_DIRR, "\\ProgramData\\DockerDesktop", L"*.json", 0 }, { "RAW-DOCKERFILES", 0, "W18", K_DIRR, "\\ProgramData\\DockerDesktop", L"*.log", 0 },
  { "RAW-CTRVOL", "container volume data (Docker volumes folder, Podman volumes of a user) and the writable layer of every Windows container (sandbox.vhdx)", "W18", K_DIRR, "\\ProgramData\\Docker\\volumes", L"*", 0 },
  { "RAW-CTRVOL", 0, "W18", K_DIR, "\\ProgramData\\Docker\\windowsfilter\\*", L"sandbox.vhdx", 0 }, { "RAW-CTRVOL", 0, "W18", K_DIR, "\\ProgramData\\Docker\\windowsfilter\\*", L"layerchain.json", 0 }, { "RAW-CTRVOL", 0, "W18", K_UDIRR, ".local\\share\\containers\\storage\\volumes", L"*", 0 },
  { "RAW-K8S", "Kubernetes: kubeconfig files and Windows node (kubelet, kube-proxy) configuration and logs", "W19", K_UFILE, ".kube\\config", 0, 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\k", L"*.conf", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\k", L"*.yaml", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\k", L"*.log", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\var\\lib\\kubelet", L"config.yaml", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\var\\log", L"*.log", 0 },
  { "RAW-K8S", 0, "W19", K_DIRR, "\\etc\\kubernetes", L"*", 0 },
  { "RAW-SRVLOGS", "DHCP, DNS and User Access Logging (UAL) files", "W17", K_DIR, "\\Windows\\System32\\dhcp", L"*.log", 0 },
  { "RAW-SRVLOGS", 0, "W17", K_DIRR, "\\Windows\\System32\\dns", L"*", 0 },
  { "RAW-SRVLOGS", 0, "W17", K_DIRR, "\\Windows\\System32\\LogFiles\\Sum", L"*", 0 },
  /* W02 memory-related files, W22 boot */
  { "RAW-MEMFILES", "crash dumps, pagefile, swapfile, hibernation file (files above the size limit are listed as skipped)", "W02", K_DIR, "\\Windows\\Minidump", L"*.dmp", 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\Windows\\MEMORY.DMP", 0, 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\pagefile.sys", 0, 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\swapfile.sys", 0, 0 },
  { "RAW-MEMFILES", 0, "W02", K_FILE, "\\hiberfil.sys", 0, 0 },
  { "RAW-MEMFILES", 0, "W02", K_DIR, "\\Windows", L"*.dmp", 0 },
  { "RAW-MEMFILES", 0, "W02", K_DIRR, "\\Windows\\LiveKernelReports", L"*.dmp", 0 },
  { "RAW-BOOT", "boot files and setup logs (BCD, boot.ini, bootstat, Panther, CBS)", "W22", K_FILE, "\\Boot\\BCD", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\boot.ini", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\bootstat.dat", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\Logs\\CBS\\CBS.log", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_DIR, "\\Windows\\Panther", L"*.log", 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\System32\\LogFiles\\Srt\\SrtTrail.txt", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_DIR, "\\Windows\\Panther", L"*.xml", 0 },
  { "RAW-BOOT", 0, "W22", K_DIR, "\\Windows\\Panther\\Rollback", L"*", 0 },
  { "RAW-BOOT", 0, "W22", K_DIR, "\\ProgramData\\USOPrivate\\UpdateStore", L"*", 0 },
};
#define NCAT ((int)(sizeof CAT / sizeof CAT[0]))

/* ---- per-category state (one entry per distinct id, in table order) */
typedef struct { const char *id, *what, *domain; lst l; char file[PM]; } cstate;
static cstate CS[96]; static int NCS; static FILE *ALLF; static char ALLFILE[PM];
static uint64_t MAXFILE = 2048ULL << 20; static int N_SKIPPED;

/* profile roots: every folder in \Users, the service-account profiles and systemprofile */
#define MAXPROF 256
static char PROF[MAXPROF][PM]; static int NPROF; static int OLD_SYS;   /* OLD_SYS: this system has the profile layout of Windows XP and 2003 */
static void profile_scan(const char *dir) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM]; u2wp(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); w[PM - 1] = 0;
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    if (NPROF < MAXPROF) { w2u(fd.cFileName, nm, sizeof nm); snprintf(PROF[NPROF++], PM, "%s\\%s", dir, nm); }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static int real_dir(const char *p) { wchar_t w[PM]; u2wp(p, w, PM); DWORD a = GetFileAttributesW(w); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_REPARSE_POINT); }
/* the same folder has another name on Windows XP and 2003: one catalog row serves both */
static int prof_old(const char *prof) { return strstr(prof, "\\Documents and Settings\\") || (OLD_SYS && !strstr(prof, "\\Windows.old\\")); }
static const char *old_path(const char *rel, char *o, size_t n) {
  static const char *const m[][2] = { { "AppData\\Roaming\\Microsoft\\Windows\\Recent", "Recent" }, { "AppData\\Roaming\\Microsoft\\Windows\\Start Menu", "Start Menu" }, { "AppData\\Roaming\\Microsoft\\Windows\\Cookies", "Cookies" }, { "AppData\\Local\\Microsoft\\Windows\\History", "Local Settings\\History" },
    { "AppData\\Local\\Temp", "Local Settings\\Temp" }, { "AppData\\Roaming", "Application Data" }, { "AppData\\Local", "Local Settings\\Application Data" }, { "Documents", "My Documents" }, { "Videos", "My Documents\\My Videos" },
    { "\\ProgramData\\Microsoft\\Windows\\Start Menu", "\\Documents and Settings\\All Users\\Start Menu" }, { "\\ProgramData", "\\Documents and Settings\\All Users\\Application Data" } };
  for (size_t i = 0; i < sizeof m / sizeof m[0]; i++) { size_t l = strlen(m[i][0]); if (!_strnicmp(rel, m[i][0], l) && (!rel[l] || rel[l] == '\\')) { snprintf(o, n, "%s%s", m[i][1], rel + l); return o; } }
  return rel; }
static void profiles_find(void) {
  char b[PM]; NPROF = 0;
  snprintf(b, sizeof b, "%s\\Users", DRV); profile_scan(b);
  snprintf(b, sizeof b, "%s\\Users", DRV); int nu = is_dir_u(b);
  snprintf(b, sizeof b, "%s\\Documents and Settings", DRV); if (real_dir(b)) { OLD_SYS = !nu; profile_scan(b); }   /* Windows 2003 / XP; since Vista this is only a link to \Users: do not list every profile twice */
  snprintf(b, sizeof b, "%s\\Windows\\ServiceProfiles", DRV); profile_scan(b);
  snprintf(b, sizeof b, "%s\\Windows\\System32\\config\\systemprofile", DRV); if (exists(b) && NPROF < MAXPROF) snprintf(PROF[NPROF++], PM, "%s", b);
  snprintf(b, sizeof b, "%s\\Windows\\SysWOW64\\config\\systemprofile", DRV); if (exists(b) && NPROF < MAXPROF) snprintf(PROF[NPROF++], PM, "%s", b);   /* the profile of 32-bit programs that run as SYSTEM */
  snprintf(b, sizeof b, "%s\\Windows.old\\Users", DRV); profile_scan(b); snprintf(b, sizeof b, "%s\\Windows.old\\Documents and Settings", DRV); if (real_dir(b)) profile_scan(b);
  char t[200]; for (int i = 0; i < NPROF; i++) { const char *u = strstr(PROF[i], "\\Users\\"); if (u) user_tag(u + 7, t, sizeof t); }   /* every user has a number before the first name can appear in a log line */
}

/* one list per volume for the raw copy; a file is taken once per category and once in the copy */
static FILE *VOLF[26]; static int VOLN[26]; static char **SEEN; static int NSEEN, CSEEN;
static void vol_file(char d, char *o, size_t n) { if (toupper((unsigned char)d) == toupper((unsigned char)DRV[0])) snprintf(o, n, "%s", ALLFILE); else snprintf(o, n, "%s\\raw\\list-all-%c.txt", WORK, toupper((unsigned char)d)); }
static int seen_add(const char *tag, const char *path) {             /* 1 = new */
  if (NSEEN * 2 >= CSEEN) { int nc = CSEEN ? CSEEN * 2 : 65536; char **t = (char **)calloc((size_t)nc, sizeof *t); if (!t) return 1;
    for (int i = 0; i < CSEEN; i++) if (SEEN[i]) { unsigned h = 2166136261u; for (const char *q = SEEN[i]; *q; q++) h = (h ^ (unsigned char)*q) * 16777619u; unsigned k = h & (unsigned)(nc - 1); while (t[k]) k = (k + 1) & (unsigned)(nc - 1); t[k] = SEEN[i]; }
    free(SEEN); SEEN = t; CSEEN = nc; }
  char key[PM + 80]; snprintf(key, sizeof key, "%s|%s", tag, path); lowerc_db(key); unsigned h = 2166136261u; for (const char *q = key; *q; q++) h = (h ^ (unsigned char)*q) * 16777619u;
  unsigned k = h & (unsigned)(CSEEN - 1); while (SEEN[k]) { if (!strcmp(SEEN[k], key)) return 0; k = (k + 1) & (unsigned)(CSEEN - 1); }
  SEEN[k] = _strdup(key); NSEEN++; return 1; }
#define TEMP_MAX (500ULL << 20)                                     /* largest file taken from the Temp folders */
/* RAW-TEMP: every file is noted first; then programs and scripts, then the newest files are taken until temp_total_mb is used, the rest is listed */
typedef struct { char *p; uint64_t sz, mt; int prog; } tmpf;
static int temp_prog(const char *p) {
  static const char *const x[] = { "exe", "dll", "sys", "scr", "com", "pif", "cpl", "ocx", "msi", "msp", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sct", "py", "jar", "lnk", "inf", "reg" };
  const char *b = strrchr(p, '\\'), *e = strrchr(b ? b : p, '.'); if (!e) return 0;
  for (size_t i = 0; i < sizeof x / sizeof x[0]; i++) if (!_stricmp(e + 1, x[i])) return 1;
  return 0; }
static tmpf *TMF; static int NTMF, CTMF, TMP_LEFT; static uint64_t TMP_LEFTB, TEMP_TOTAL = 2048ULL << 20, CAT_MT;   /* CAT_MT: modified time of the file that is being added */
static int tmpf_cmp(const void *a, const void *b) { int d = ((const tmpf *)b)->prog - ((const tmpf *)a)->prog; if (d) return d; uint64_t x = ((const tmpf *)a)->mt, y = ((const tmpf *)b)->mt; return x < y ? 1 : x > y ? -1 : strcmp(((const tmpf *)a)->p, ((const tmpf *)b)->p); }
static void ft_str(const FILETIME *ft, char *o, size_t n);
static void cat_put(lst *l, const char *fullpath, uint64_t size);
static void cat_add_file(lst *l, const char *id, const char *fullpath, uint64_t size) {
  if (!isalpha((unsigned char)fullpath[0]) || fullpath[1] != ':' || !seen_add(id, fullpath)) return;
  uint64_t lim = !strcmp(id, "RAW-TEMP") && MAXFILE > TEMP_MAX ? TEMP_MAX : MAXFILE;
  if (size > lim) { char m[160]; snprintf(m, sizeof m, "%llu bytes is above the size limit of %llu MB (%s)", (unsigned long long)size, (unsigned long long)(lim >> 20), lim == MAXFILE ? "max_file_mb" : "Temp folders");
    fprintf(FAILS, "%s,", id); csvq(FAILS, fullpath); fprintf(FAILS, ",SKIPPED_TOO_LARGE,"); csvq(FAILS, m); fprintf(FAILS, "\n"); l->skip++; N_SKIPPED++; return; }
  if (!strcmp(id, "RAW-TEMP")) { if (NTMF == CTMF) { int nc = CTMF ? CTMF * 2 : 4096; tmpf *t = (tmpf *)realloc(TMF, (size_t)nc * sizeof *t); if (t) { TMF = t; CTMF = nc; } }
    char *q = NTMF < CTMF ? _strdup(fullpath) : NULL; if (q) { TMF[NTMF].p = q; TMF[NTMF].sz = size; TMF[NTMF].prog = temp_prog(q); TMF[NTMF++].mt = CAT_MT; return; } }   /* no memory: taken at once */
  cat_put(l, fullpath, size);
}
static void cat_put(lst *l, const char *fullpath, uint64_t size) {
  int d = toupper((unsigned char)fullpath[0]) - 'A', sys = toupper((unsigned char)DRV[0]) - 'A' == d;   /* files of another volume carry their drive letter in the category list */
  fprintf(l->f, "%s\n", sys ? fullpath + 2 : fullpath); l->n++;
  if (!seen_add("", fullpath)) return;
  if (!VOLF[d] && !sys) { char vf[PM]; vol_file(fullpath[0], vf, sizeof vf); VOLF[d] = fopen_u(vf, L"wb"); }
  FILE *vl = sys ? ALLF : VOLF[d]; if (vl) { fprintf(vl, "%s\n", fullpath + 2); VOLN[d]++; } l->sum += size;
}
static void temp_choose(lst *l) {
  if (!NTMF) return;
  qsort(TMF, (size_t)NTMF, sizeof *TMF, tmpf_cmp); uint64_t sum = 0; FILE *f = NULL; char p[PM], t[48];
  for (int i = 0; i < NTMF; i++) {                                    /* a file that does not fit any more is listed; a smaller one after it can still fit */
    if (sum + TMF[i].sz <= TEMP_TOTAL) { sum += TMF[i].sz; cat_put(l, TMF[i].p, TMF[i].sz); }
    else { if (!f) { snprintf(p, sizeof p, "%s\\raw\\lists\\RAW-TEMP-not-copied.csv", WORK); f = fopen_u(p, L"wb"); if (f) fprintf(f, "path,bytes,modified_utc\n"); }
      if (f) { FILETIME m; m.dwLowDateTime = (DWORD)TMF[i].mt; m.dwHighDateTime = (DWORD)(TMF[i].mt >> 32); ft_str(&m, t, sizeof t); csvq(f, TMF[i].p); fprintf(f, ",%llu,%s\n", (unsigned long long)TMF[i].sz, t); } TMP_LEFT++; TMP_LEFTB += TMF[i].sz; }
    free(TMF[i].p); }
  if (f) fclose(f);
  free(TMF); TMF = NULL; NTMF = CTMF = 0; }
/* the folders of C0F itself are never collected (the kit can be started from Downloads or Temp) */
static int own_path(const char *p) { const char *const o[3] = { WORK, KIT, SUPPATH }; for (int i = 0; i < 3; i++) { size_t n = strlen(o[i]); if (n && !_strnicmp(p, o[i], n) && (!p[n] || p[n] == '\\')) return 1; } return 0; }
/* one pattern or several: "a*|b*" matches when one of them does, "<x" takes x out again ("*|<*.exe"), "<name\" leaves out a sub folder of that name */
static int glob_any(const wchar_t *pats, const wchar_t *name, int dir) {   /* dir = 1: is this sub folder left out? */
  int hit = 0; wchar_t one[260];
  for (const wchar_t *p = pats;;) { size_t n = wcscspn(p, L"|");
    if (n && n < 260) { memcpy(one, p, n * sizeof *p); one[n] = 0; int fold = one[0] == L'<' && one[n - 1] == L'\\'; if (fold) one[n - 1] = 0;
      if (one[0] == L'<') { if (fold == dir && glob_ci(one + 1, name)) return dir; } else if (!dir && !hit && glob_ci(one, name)) hit = 1; }
    if (!p[n]) return hit;
    p += n + 1; } }
/* long paths: u2wp adds the \\?\ prefix, so folders deeper than 260 characters are read too; what is longer than this program can hold is listed */
/* a link to another folder is not followed; a OneDrive folder is not a link, although Windows can mark it with the same attribute */
static int link_dir(const WIN32_FIND_DATAW *fd) { return (fd->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && (fd->dwReserved0 & 0xFFFF0FFFu) != 0x9000001Au /* IO_REPARSE_TAG_CLOUD_x */; }
static void cat_scan_dir(lst *l, const char *id, const char *dir, const wchar_t *pat, int recurse) {
  wchar_t *w = (wchar_t *)malloc((PM + 8) * sizeof *w); char *sub = (char *)malloc(PM); WIN32_FIND_DATAW fd; char nm[800]; if (!w || !sub) { free(w); free(sub); return; }
  u2wp(dir, w, PM); size_t n = wcslen(w); if (n && w[n - 1] == L'\\') n--;
  wcscpy(w + n, L"\\*"); HANDLE h = FindFirstFileW(w, &fd); free(w); if (h == INVALID_HANDLE_VALUE) { free(sub); return; }
  do {
    if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm);
    if (snprintf(sub, PM, "%s\\%s", dir, nm) >= PM) { fprintf(FAILS, "%s,", id); csvq(FAILS, dir); fprintf(FAILS, ",FAILED,\"path longer than %d characters: not collected\"\n", PM - 1); N_SKIPPED++; continue; }
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (recurse && !link_dir(&fd) && !own_path(sub) && !glob_any(pat, fd.cFileName, 1)) cat_scan_dir(l, id, sub, pat, recurse); }
    else if (glob_any(pat, fd.cFileName, 0)) { CAT_MT = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime; cat_add_file(l, id, sub, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow); }
  } while (FindNextFileW(h, &fd));
  FindClose(h); free(sub);
}
static void cat_one_file(lst *l, const char *id, const char *fullpath) {
  wchar_t w[PM]; WIN32_FIND_DATAW fd; u2wp(fullpath, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return; FindClose(h);
  if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { return; }
  CAT_MT = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime; cat_add_file(l, id, fullpath, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
}
static void cat_hive(lst *l, const char *id, const char *base) { char p[PM]; cat_one_file(l, id, base); snprintf(p, sizeof p, "%s.LOG1", base); cat_one_file(l, id, p); snprintf(p, sizeof p, "%s.LOG2", base); cat_one_file(l, id, p); }
static void cat_names(lst *l, const char *id, const char *dir, const char *names) {   /* see CHROMIUM_NAMES for the form of names */
  wchar_t here[2048]; size_t k = 0;
  for (const char *t = names; *t;) { size_t n = strcspn(t, "|"); char one[300], p[PM];
    if (n && n < sizeof one) { memcpy(one, t, n); one[n] = 0; char *b = strrchr(one, '\\');
      if (!b) { if (k + n + 2 < 2048) { if (k) here[k++] = L'|'; for (size_t i = 0; i < n; i++) here[k++] = (wchar_t)(unsigned char)one[i]; } }
      else { wchar_t pt[260]; *b++ = 0; int rec = !strcmp(b, "**"); u2w(rec ? "*" : b, pt, 260); if ((size_t)snprintf(p, sizeof p, "%s\\%s", dir, one) < sizeof p) cat_scan_dir(l, id, p, pt, rec); } }
    t += n; if (*t) t++; }
  here[k] = 0; if (k) cat_scan_dir(l, id, dir, here, 0);
}
static void cat_profile_files(lst *l, const char *id, const char *base, const char *names) {   /* the base folder itself and each sub folder (Default, Profile 1, ...) */
  if (!is_dir_u(base)) return;
  cat_names(l, id, base, names);
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2wp(base, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); w[PM - 1] = 0;
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", base, nm); cat_names(l, id, sub, names);
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void cat_sql(lst *l, const char *id, const char *base) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2wp(base, wd, PM); _snwprintf(w, PM, L"%ls\\MSSQL*", wd); w[PM - 1] = 0;
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s\\MSSQL\\Log", base, nm); cat_scan_dir(l, id, sub, L"*", 0); } while (FindNextFileW(h, &fd));
  FindClose(h);
}

static void cat_pgdata(lst *l, const char *id, const char *base) {      /* every PostgreSQL <version>\data folder, whole (includes pg_wal, global, base) */
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2wp(base, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); w[PM - 1] = 0;
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s\\data", base, nm); cat_scan_dir(l, id, sub, L"*", 1); } while (FindNextFileW(h, &fd));
  FindClose(h);
}

/* ---- database folders found by dbloc.inc: logs and configuration always, the forensic files only when the database question is answered Y */
static void cat_db_dir(lst *l, const char *id, const dbroot *r, const wchar_t *const *pats, int n) { for (int i = 0; i < n; i++) cat_scan_dir(l, id, r->path, pats[i], r->rec); }
#define PL(a) (a), (int)(sizeof(a) / sizeof((a)[0]))
static void cat_db_roots(lst *l, const char *id) {
  static const wchar_t *const yl[] = { L"*.err", L"my.ini", L"my.cnf", L"*slow*.log", L"*general*.log", L"*audit*.log" }, *const pl[] = { L"*.log", L"*.csv", L"postgresql*.conf", L"pg_hba.conf", L"pg_ident.conf" }, *const gl[] = { L"*.log", L"mongod.c*" },
    *const ol[] = { L"alert*.log", L"log.xml", L"listener.log", L"sqlnet.log", L"listener.ora", L"sqlnet.ora", L"tnsnames.ora", L"init*.ora", L"*.aud", L"*.audit" },
    *const sf[] = { L"*.mdf", L"*.ndf", L"*.ldf", L"*.bak", L"*.trn", L"*.sqlaudit", L"*.xel" }, *const of[] = { L"redo*.log", L"*.arc", L"arc0*", L"*.ctl", L"spfile*.ora", L"pwd*.ora" }, *const all[] = { L"*" };
  int log = !strcmp(id, "RAW-DBLOG"), sql = !strcmp(id, "RAW-SQL"), forn = !strcmp(id, "RAW-DBFOR");
  for (int i = 0; i < NDBR; i++) { const dbroot *r = &DBR[i];
    if (sql && r->kind == 'L') cat_db_dir(l, id, r, PL(all));
    if (log) switch (r->kind) { case 'Y': case 'I': cat_db_dir(l, id, r, PL(yl)); break; case 'P': cat_db_dir(l, id, r, PL(pl)); break; case 'G': case 'g': cat_db_dir(l, id, r, PL(gl)); break; case 'O': cat_db_dir(l, id, r, PL(ol)); break; default: break; }
    if (forn) switch (r->kind) { case 'S': cat_db_dir(l, id, r, PL(sf)); break; case 'Y': case 'P': case 'G': cat_db_dir(l, id, r, PL(all)); break; case 'O': cat_db_dir(l, id, r, PL(of)); break; default: break; } } }
/* what was found and how; Oracle data files are listed here (name and size), they are not copied */
static void dbf_list(FILE *f, const char *dir, int rec) {
  char p[PM], nm[PM]; wchar_t w[PM]; WIN32_FIND_DATAW fd; snprintf(p, sizeof p, "%s\\*", dir); u2wp(p, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do { if (fd.cFileName[0] == L'.') continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(p, sizeof p, "%s\\%s", dir, nm); if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (rec && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) dbf_list(f, p, 1); }
    else if (glob_ci(L"*.dbf", fd.cFileName) && seen_add("dbf", p)) { fprintf(f, "Oracle data file (not copied),"); csvq(f, p); fprintf(f, ",%llu\n", ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow); } } while (FindNextFileW(h, &fd)); FindClose(h); }
static void db_locations(void) {
  if (!NDBR) return;
  char p[PM]; snprintf(p, sizeof p, "%s\\live\\db-locations.csv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return; fprintf(f, "type,path,found_by_or_size\n");
  for (int i = 0; i < NDBR; i++) { const char *n = "configuration or log folder"; switch (DBR[i].kind) { case 'S': n = "SQL Server"; break; case 'L': n = "SQL Server error log"; break; case 'Y': n = "MySQL/MariaDB"; break; case 'P': n = "PostgreSQL"; break; case 'G': n = "MongoDB"; break; case 'O': n = "Oracle"; break; default: break; }
    fprintf(f, "%s,", n); csvq(f, DBR[i].path); fputc(',', f); csvq(f, DBR[i].src); fputc('\n', f); }
  for (int i = 0; i < NDBR; i++) if (DBR[i].kind == 'O') dbf_list(f, DBR[i].path, DBR[i].rec);
  fclose(f); }
/* a volume that is not NTFS (ReFS, exFAT) cannot be read by c0f-ntfs: normal file copy, files locked by a program fail and are listed */
static void plain_copy(char d, const char *listfile, const char *od, const char *lg) {
  FILE *f = fopen_u(listfile, L"rb"), *o = NULL; if (!f) return; int nw = !exists(lg); o = fopen_u(lg, L"ab"); if (!o) { fclose(f); return; } if (nw) fprintf(o, "time_utc,volume,path,stream,output,status,bytes,skipped_sparse_bytes,sha256,md5,error\n");
  char line[PM + 8]; while (fgets(line, sizeof line, f)) { size_t n = strlen(line); while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0; if (!n || space_low(0)) continue;
    char s[PM + 16], t[2 * PM], sha[65] = "", md5[33] = ""; wchar_t ws[PM], wt[PM]; uint64_t sz = 0; snprintf(s, sizeof s, "%c:%s", d, line); snprintf(t, sizeof t, "%s\\%c%s", od, d, line);
    if (strlen(t) >= PM || strlen(s) >= PM) continue;
    for (char *q = t + strlen(od) + 1; (q = strchr(q, '\\')) != NULL; q++) { *q = 0; wchar_t wd[PM]; u2wp(t, wd, PM); CreateDirectoryW(wd, NULL); *q = '\\'; }
    u2wp(s, ws, PM); u2wp(t, wt, PM); now_file(s, 0); BOOL ok = CopyFileW(ws, wt, FALSE); DWORD e = ok ? 0 : GetLastError(); if (ok) file_hash(t, sha, md5, &sz);
    char u[48]; utc_now(u, sizeof u); fprintf(o, "%s,%c:,", u, d); csvq(o, line); fprintf(o, ",,"); csvq(o, t); int nf = !ok && (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND); fprintf(o, ",%s,%llu,0,%s,%s,", ok ? "OK" : nf ? "NOT_FOUND" : "FAIL", (unsigned long long)sz, sha, md5); if (!ok && !nf) fprintf(o, "copy error %lu (normal copy: the volume is not NTFS or cannot be read as a raw volume)", (unsigned long)e); fputc('\n', o); fflush(o); if (STOP) break; }
  fclose(f); fclose(o); now_file(NULL, 0); }
/* build every list; sizes feed the space estimate */
/* a folder with the version in its name ("MariaDB 11.8"): every path component of the catalog entry may hold a '*'. names: as K_UPROF, else NULL */
static void cat_scan_wild(lst *l, const char *id, const char *path, const wchar_t *pat, int rec, const char *names) {
  const char *st = strchr(path, '*');
  if (!st) { if (names) cat_profile_files(l, id, path, names); else cat_scan_dir(l, id, path, pat, rec); return; }
  char *comp = (char *)malloc(PM), *full = (char *)malloc(3 * PM); const char *b = st, *e = strchr(st, '\\'); while (b > path && *b != '\\') b--;
  size_t nb = (size_t)(b - path), nc = e ? (size_t)(e - path) : strlen(path); WIN32_FIND_DATAW fd; HANDLE h = INVALID_HANDLE_VALUE;
  if (comp && full && nc < PM) { wchar_t w[PM]; memcpy(comp, path, nc); comp[nc] = 0; u2wp(comp, w, PM); h = FindFirstFileW(w, &fd); }
  if (h != INVALID_HANDLE_VALUE) {
    do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || link_dir(&fd) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
      char name[800]; w2u(fd.cFileName, name, sizeof name); int k = snprintf(full, 3 * PM, "%.*s\\%s%s", (int)nb, path, name, e ? e : ""); if (k > 0 && k < PM && !own_path(full)) cat_scan_wild(l, id, full, pat, rec, names);
    } while (FindNextFileW(h, &fd));
    FindClose(h); }
  free(comp); free(full);
}
/* folders that are not fixed paths: the Recycle Bin of every fixed drive, and the transcript folder set by Group Policy */
static void cat_extra_roots(lst *l, const char *id) {
  if (!strcmp(id, "RAW-RECYCLE")) { DWORD m = GetLogicalDrives(); for (int i = 0; i < 26; i++) { if (!(m & (1u << i))) continue; char r[4] = { (char)('A' + i), ':', '\\', 0 }, p[40]; if (IMG ? i != toupper((unsigned char)DRV[0]) - 'A' : GetDriveTypeA(r) != DRIVE_FIXED || own_drive(i)) continue; snprintf(p, sizeof p, "%c:\\$Recycle.Bin\\*", 'A' + i); cat_scan_wild(l, id, p, L"$I*", 0, NULL); } }
  for (int i = 0; i < NANYF; i++) if (!strcmp(id, ANYF[i].kind == 'T' ? "RAW-TRANSFER" : ANYF[i].kind == 'N' ? "RAW-SCAN" : "RAW-PSTRANS") && !own_path(ANYF[i].p)) cat_one_file(l, id, ANYF[i].p);   /* found while the drives were searched for databases */
  if (IMG) return;                                                   /* what follows are settings of the running Windows */
  if (!strcmp(id, "RAW-FIREWALL")) { static const char *const pr[] = { "Domain", "Standard", "Public", "Private" }; for (int i = 0; i < 8; i++) { char k[200], v[PM], x8[PM + 8]; snprintf(k, sizeof k, "%s\\%sProfile\\Logging", i < 4 ? "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy" : "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall", pr[i & 3]);
      if (!reg_str(k, "LogFilePath", v, sizeof v)) continue;
      if (v[0] == '%') { wchar_t a[PM], b[PM]; u2w(v, a, PM); DWORD e = ExpandEnvironmentStringsW(a, b, PM); if (!e || e > PM) continue; w2u(b, v, sizeof v); }
      cat_one_file(l, id, v); snprintf(x8, sizeof x8, "%s.old", v); if (strlen(x8) < PM) cat_one_file(l, id, x8); } }
  if (!strcmp(id, "RAW-PSTRANS")) { static const char *const k[] = { "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription", "SOFTWARE\\Policies\\Microsoft\\PowerShellCore\\Transcription" };
    for (int i = 0; i < 2; i++) { wchar_t wk[200], v[PM], x[PM]; char p[PM]; HKEY h; DWORD n = sizeof v - 2, t = 0; u2w(k[i], wk, 200); if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, wk, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) continue;
      if (RegQueryValueExW(h, L"OutputDirectory", NULL, &t, (BYTE *)v, &n) == ERROR_SUCCESS && (t == REG_SZ || t == REG_EXPAND_SZ)) { v[n / 2] = 0; DWORD e = ExpandEnvironmentStringsW(v, x, PM); if (e && e <= PM) { w2u(x, p, sizeof p); size_t q = strlen(p); while (q > 3 && p[q - 1] == '\\') p[--q] = 0;
          char r[4] = { p[0], ':', '\\', 0 }; if (isalpha((unsigned char)p[0]) && p[1] == ':' && GetDriveTypeA(r) == DRIVE_FIXED) cat_scan_dir(l, id, p, L"PowerShell_transcript*", 1); } }
      RegCloseKey(h); } } }
/* the output folder is known only after the search for databases: what was found on the external disk that holds it is taken out again */
static void own_prune(void) {
  int n = 0; for (int i = 0; i < NDBR; i++) { if (DBR[i].src && !strcmp(DBR[i].src, "found by its files") && own_drive(toupper((unsigned char)DBR[i].path[0]) - 'A')) continue; if (n != i) DBR[n] = DBR[i]; n++; }
  NDBR = n; n = 0; for (int i = 0; i < NANYF; i++) { if (own_drive(toupper((unsigned char)ANYF[i].p[0]) - 'A')) { free(ANYF[i].p); continue; } if (n != i) ANYF[n] = ANYF[i]; n++; }
  NANYF = n; }
static void cat_build(void) {
  char dirp[PM]; snprintf(ALLFILE, sizeof ALLFILE, "%s\\raw\\list-all.txt", WORK); ALLF = fopen_u(ALLFILE, L"wb");
  profiles_find(); own_prune(); const char *cur = NULL; cstate *c = NULL; snprintf(dirp, sizeof dirp, "%s\\raw\\lists", WORK); dir_make(dirp);
  for (int i = 0; i < NCAT; i++) {
    const cat_t *e = &CAT[i];
    if (!OPT_DBFOR && !strcmp(e->id, "RAW-DBFOR")) { if (e->what) item(e->id, e->what, "SKIPPED", "not collected: answer N (default) to the database question"); continue; }
    if (!OPT_CTRDATA && !strcmp(e->id, "RAW-CTRVOL")) { if (e->what) item(e->id, e->what, "SKIPPED", "not collected: answer N (default) to the container question"); continue; }
    if (!OPT_TEMP && !strcmp(e->id, "RAW-TEMP")) { if (e->what) item(e->id, e->what, "SKIPPED", "not collected: temp_files=N in c0f.conf"); continue; }
    if (!cur || strcmp(cur, e->id)) {
      if (NCS >= 96) { fprintf(stderr, "[C0F] catalog: too many items\n"); break; }
      c = &CS[NCS++]; c->id = e->id; c->what = e->what; c->domain = e->domain; cur = e->id;
      snprintf(c->file, sizeof c->file, "%s\\raw\\lists\\%s.txt", WORK, e->id); c->l.f = fopen_u(c->file, L"wb"); c->l.n = 0; c->l.sum = 0; c->l.skip = 0;
      if (!c->l.f) { fprintf(stderr, "cannot write %s\n", c->file); return; }
      cat_db_roots(&c->l, e->id); cat_extra_roots(&c->l, e->id);
    }
    lst *l = &c->l; char p[PM], om[PM]; const char *rel = OLD_SYS && e->kind < K_UFILE ? old_path(e->rel, om, sizeof om) : e->rel;
    switch (e->kind) {
      case K_FILE: snprintf(p, sizeof p, "%s%s", DRV, rel); cat_one_file(l, e->id, p); break;
      case K_BLIND: fprintf(l->f, "%s\n", e->rel); if (ALLF) { fprintf(ALLF, "%s\n", e->rel); VOLN[toupper((unsigned char)DRV[0]) - 'A']++; } l->n++; break;
      case K_DIR: snprintf(p, sizeof p, "%s%s", DRV, rel); if (strchr(rel, '*')) cat_scan_wild(l, e->id, p, e->pat, 0, NULL); else cat_scan_dir(l, e->id, p, e->pat, 0); break;
      case K_DIRR: snprintf(p, sizeof p, "%s%s", DRV, rel); if (strchr(rel, '*')) cat_scan_wild(l, e->id, p, e->pat, 1, NULL); else cat_scan_dir(l, e->id, p, e->pat, 1); break;
      case K_HIVE: snprintf(p, sizeof p, "%s%s", DRV, rel); cat_hive(l, e->id, p); break;
      case K_SQL: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_sql(l, e->id, p); break;
      case K_PGDATA: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_pgdata(l, e->id, p); break;
      default:
        for (int u = 0; u < NPROF; u++) {
          if (prof_old(PROF[u])) rel = old_path(e->rel, om, sizeof om); else { rel = e->rel; if (!strncmp(rel, "Local Settings\\", 15) || !strncmp(rel, "Application Data\\", 17)) continue; }   /* since Vista these are links to AppData: same files */
          snprintf(p, sizeof p, "%s%s%s", PROF[u], rel[0] ? "\\" : "", rel);
          if (e->kind == K_UFILE) cat_one_file(l, e->id, p);
          else if ((e->kind == K_UDIR || e->kind == K_UDIRR) && strchr(rel, '*')) cat_scan_wild(l, e->id, p, e->pat, e->kind == K_UDIRR, NULL);
          else if (e->kind == K_UDIR) cat_scan_dir(l, e->id, p, e->pat, 0);
          else if (e->kind == K_UDIRR) cat_scan_dir(l, e->id, p, e->pat, 1);
          else if (e->kind == K_UHIVE) cat_hive(l, e->id, p);
          else if (e->kind == K_UPROF) cat_scan_wild(l, e->id, p, NULL, 0, e->names);
        }
    }
  }
  for (int i = 0; i < NCS; i++) if (!strcmp(CS[i].id, "RAW-TEMP")) temp_choose(&CS[i].l);
  for (int i = 0; i < NCS; i++) { fclose(CS[i].l.f); CS[i].l.f = NULL; EST_RAW += CS[i].l.sum; if (!strcmp(CS[i].id, "RAW-EVTX")) { EST_RAW += CS[i].l.sum; } }   /* parsed event CSVs are about as big as the logs */
  if (ALLF) { fclose(ALLF); ALLF = NULL; }
  for (int i = 0; i < 26; i++) if (VOLF[i]) { fclose(VOLF[i]); VOLF[i] = NULL; }
  db_locations();
}

/* ---- split the c0f-ntfs log back into categories */
typedef struct { char *key; char st; uint64_t sz; } lrow;
static int lrow_cmp(const void *a, const void *b) { return strcmp(((const lrow *)a)->key, ((const lrow *)b)->key); }
static void lowerc(char *s) { for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s = (char)(*s + 32); }
/* field n (0-based) of a csv line into out (unquoted); returns 0 when missing */
static int csv_field(const char *line, int n, char *out, size_t on) {
  int f = 0, q = 0; size_t o = 0; for (const char *p = line; *p; p++) {
    if (*p == '"') { if (q && p[1] == '"') { if (f == n && o + 1 < on) out[o++] = '"'; p++; } else q = !q; }
    else if (*p == ',' && !q) { if (f == n) { out[o] = 0; return 1; } f++; }
    else if (*p == '\r' || *p == '\n') { if (!q) break; }
    else if (f == n && o + 1 < on) out[o++] = *p;
  }
  if (f == n) { out[o] = 0; return 1; } return 0;
}
static lrow *LR; static int NLR;
static void log_load(const char *logcsv) {
  FILE *f = fopen_u(logcsv, L"rb"); char *line = (char *)malloc(16384); int cap = 0; NLR = 0; LR = NULL; if (!f || !line) { if (f) fclose(f); free(line); return; }
  if (!fgets(line, 16384, f)) { fclose(f); free(line); return; }
  while (fgets(line, 16384, f)) {
    char path[PM], stream[PM], st[32], vol[16], key[2 * PM + 24]; if (!csv_field(line, 1, vol, sizeof vol) || !csv_field(line, 2, path, sizeof path) || !csv_field(line, 5, st, sizeof st)) continue;
    if (!strcmp(st, "TOOL")) { continue; }
    csv_field(line, 3, stream, sizeof stream); snprintf(key, sizeof key, "%.2s%s%s%s", toupper((unsigned char)vol[0]) == toupper((unsigned char)DRV[0]) ? "" : vol, path, stream[0] ? "|" : "", stream); lowerc(key);
    if (NLR == cap) { cap = cap ? cap * 2 : 4096; lrow *n = (lrow *)realloc(LR, (size_t)cap * sizeof *n); if (!n) break; LR = n; }
    LR[NLR].key = _strdup(key); { char bz[32] = ""; csv_field(line, 6, bz, sizeof bz); LR[NLR].sz = _strtoui64(bz, NULL, 10); }
    LR[NLR].st = !strcmp(st, "OK") ? 'o' : !strcmp(st, "NOT_FOUND") ? 'n' : 'f'; NLR++;
  }
  fclose(f); free(line); qsort(LR, (size_t)NLR, sizeof *LR, lrow_cmp);
}
static void log_free(void) { for (int i = 0; i < NLR; i++) free(LR[i].key); free(LR); LR = NULL; NLR = 0; }
static void cat_result(cstate *c, int ran, int timed_out, DWORD rc) {   /* timed_out: 1 = time limit, 2 = stopped at the free space floor */
  char det[500]; ITEM_BYTES = 0; if (c->l.n == 0) { snprintf(det, sizeof det, "no matching file on this system%s", c->l.skip ? " (large files skipped)" : ""); item(c->id, c->what, c->l.skip ? "SKIPPED" : "NOT_FOUND", det); return; }
  int ok = 0, nf = 0, bad = 0, miss = 0; FILE *f = fopen_u(c->file, L"rb"); char line[PM + 8];
  while (f && fgets(line, sizeof line, f)) { size_t n = strlen(line); while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0; if (!n) continue; lowerc(line);
    lrow k; k.key = line; lrow *r = (lrow *)bsearch(&k, LR, (size_t)NLR, sizeof *LR, lrow_cmp); if (!r) miss++; else if (r->st == 'o') { ok++; ITEM_BYTES += r->sz; } else if (r->st == 'n') nf++; else bad++; }
  if (f) fclose(f);
  snprintf(det, sizeof det, "listed %d, copied %d, not found %d, failed %d%s%s%s", c->l.n, ok, nf, bad, miss ? ", not processed" : "", "", c->l.skip ? " (some large files skipped, see failures.csv)" : "");
  if (miss) { char m[24]; snprintf(m, sizeof m, "%d", miss); size_t L = strlen(det); snprintf(det + L, sizeof det - L, " [%s]", m); }
  if (TMP_LEFT && !strcmp(c->id, "RAW-TEMP")) { size_t L = strlen(det); char z[32]; human(TMP_LEFTB, z, sizeof z); snprintf(det + L, sizeof det - L, "; %d files (%s) did not fit in temp_total_mb=%llu: listed in raw\\lists\\RAW-TEMP-not-copied.csv", TMP_LEFT, z, (unsigned long long)(TEMP_TOTAL >> 20)); }
  if (!ran) item(c->id, c->what, "FAILED", "cannot start c0f-ntfs");
  else if (timed_out == 2 && miss) { size_t L = strlen(det); snprintf(det + L, sizeof det - L, "; NO_SPACE: stopped at the free space floor"); item(c->id, c->what, ok ? "PARTIAL" : "SKIPPED", det); }
  else if (timed_out && miss) item(c->id, c->what, ok ? "PARTIAL" : "TIMEOUT", det);
  else if (bad || miss) item(c->id, c->what, ok ? "PARTIAL" : "FAILED", det);
  else if (ok) item(c->id, c->what, "OK", det); else item(c->id, c->what, "NOT_FOUND", det);
  (void)rc;
}
/* every file that could not be copied goes to errors.csv with the likely cause and the fix */
static void raw_errors(const char *lg) {
  FILE *f = fopen_u(lg, L"rb"); char *line = (char *)malloc(16384); if (!f || !line) { if (f) fclose(f); free(line); return; }
  while (fgets(line, 16384, f)) { if (!strstr(line, ",FAIL,")) { if (OPT_DEBUG) { size_t l = strlen(line); while (l && (unsigned char)line[l - 1] < ' ') line[--l] = 0; dbg("file %.2000s", line); } continue; }
    char vol[16], path[PM], er[600], full[PM + 20]; if (!csv_field(line, 1, vol, sizeof vol) || !csv_field(line, 2, path, sizeof path)) continue;
    er[0] = 0; csv_field(line, 10, er, sizeof er); snprintf(full, sizeof full, "%s%s", vol, path); err_row("RAW-FILES", full, er); }
  fclose(f); free(line);
}
/* one c0f-ntfs call for everything */
/* some image programs show only the files: the drive has no volume that can be read sector by sector. Then the files are copied normally */
static int raw_opens(const char *dv) { wchar_t v[16]; _snwprintf(v, 16, L"\\\\.\\%hs", dv); HANDLE h = CreateFileW(v, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return 0; CloseHandle(h); return 1; }
static void cat_collect(void) {
  int total = 0; for (int i = 0; i < NCS; i++) total += CS[i].l.n;
  if (total && space_low(0)) { for (int i = 0; i < NCS; i++) if (CS[i].l.n) item(CS[i].id, CS[i].what, "SKIPPED", "NO_SPACE: not enough free space on the output drive (floor reached)"); else cat_result(&CS[i], 1, 0, 0); return; }
  if (total == 0) { for (int i = 0; i < NCS; i++) cat_result(&CS[i], 1, 0, 0); return; }
  char od[PM], lg[PM], oc[PM], cmd[4 * PM]; snprintf(od, sizeof od, "%s\\raw\\files", WORK); dir_make(od); snprintf(lg, sizeof lg, "%s\\raw\\files.log.csv", WORK); snprintf(oc, sizeof oc, "%s\\raw\\files.console.txt", WORK);
  DWORD rc = 1; int r = 0, uniq = 0; for (int i = 0; i < 26; i++) uniq += VOLN[i]; say("Copying %d raw files (one pass per volume) ...", uniq); step("Raw file copy"); watch_list(lg, uniq);   /* a file wanted by two items is copied once */
  for (int k = 0; k < 27 && r != 2 && !STOP; k++) { int d = k == 0 ? toupper((unsigned char)DRV[0]) - 'A' : k - 1; if (k && d == toupper((unsigned char)DRV[0]) - 'A') continue; if (!VOLN[d]) continue;   /* the system volume first */
    char vf[PM], dv[4] = { (char)('A' + d), ':', 0, 0 }; vol_file((char)('A' + d), vf, sizeof vf); wchar_t rt[8], fs[64] = L""; _snwprintf(rt, 8, L"%c:\\", 'A' + d); GetVolumeInformationW(rt, NULL, 0, NULL, NULL, NULL, fs, 64);
    if (k) say("Copying %d files from volume %s ...", VOLN[d], dv);
    if (_wcsicmp(fs, L"NTFS") || (IMG && !raw_opens(dv))) { plain_copy((char)('A' + d), vf, od, lg); continue; }
    snprintf(cmd, sizeof cmd, "\"%s\" list %s \"%s\" \"%s\" \"%s\"", HELPER, dv, vf, od, lg); rc = 1; RUN_GUARD = 1; int r1 = run(cmd, oc, NULL, 4 * 3600, &rc); RUN_GUARD = 0; if (r1 > r || r1 < 0) r = r1; }
  lock_out(); list_tail(); unlock_out(); { char bz[32]; human(LIST_BYTES, bz, sizeof bz); snprintf(CTX_OUT, sizeof CTX_OUT, "%d of %d files, %s, %d failed", LIST_DONE, uniq, bz, LIST_BAD); watch_none(); say("Raw copy: %d of %d files handled, %s, %d failed", LIST_DONE, uniq, bz, LIST_BAD); }
  raw_errors(lg); log_load(lg); IN_RAW = 1; for (int i = 0; i < NCS; i++) cat_result(&CS[i], r >= 0, r > 0 ? r : STOP ? 1 : 0, rc); IN_RAW = 0; log_free();
}

/* ---- catalog.tsv: what this build collects, as data */
static void write_catalog(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\catalog.tsv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return;
  fprintf(f, "id\tdomain\tmethod\tsource\tdescription\n"); const char *kn[] = { "file", "ntfs-metadata", "folder", "folder-recursive", "registry-hive+logs", "per-user-file", "per-user-folder", "per-user-folder-recursive", "per-user-hive+logs", "per-user-browser-profiles", "sql-server-logs" , "postgresql-data-folders"};
  const char *cur = NULL, *what = ""; for (int i = 0; i < NCAT; i++) { const cat_t *e = &CAT[i]; if (!cur || strcmp(cur, e->id)) { cur = e->id; what = e->what ? e->what : ""; }
    fprintf(f, "%s\t%s\t%s\t%s%s\t%s\n", e->id, e->domain, kn[e->kind], e->rel, e->names ? " [files in each profile]" : "", what); }
  static const char *live[][3] = { { "IMG-FACTS", "W01", "only with --image: computer name, Windows version, time zone, last shutdown, addresses and user profiles of the examined system, from its registry" }, { "LIVE-SYS", "W01", "system facts (OS, host, time, time zone, last boot, memory, hardware, PowerShell)" }, { "LIVE-SEC", "W14", "security products (antivirus, EDR) with version: running programs, filter drivers, installed programs" }, { "PARSE-ACC", "W05", "accounts as one table: enabled, locked, password set and reset, created, by whom; every account event" }, { "LIVE-SMB", "W04", "SMB versions and settings, sessions, open files, share and folder permissions" }, { "LIVE-EVT", "W08", "newest events (last hour) of the main logs, exported live: Windows writes them to the disk with a delay" }, { "LIVE-AUDIT", "W08", "audit policy: which events Windows records" }, { "LIVE-PROC", "W03", "processes with start time, account, command line and image hash; loaded modules" }, { "LIVE-INJ", "W03", "executable private memory, hidden program images, threads outside program files, changed code of system libraries" }, { "LIVE-HND", "W03", "open handles with their target; named pipes" }, { "LIVE-KRN", "W03", "loaded kernel modules; driver signature, test signing, memory integrity and debugger state" }, { "LIVE-TASK", "W06", "scheduled tasks as a table, checked against the registry" }, { "LIVE-WMI", "W06", "WMI event subscriptions" }, { "LIVE-FIX", "W01", "installed Windows updates" }, { "LIVE-BDE", "W01", "BitLocker status: protection, lock state, percent encrypted, kinds of key protectors (no recovery keys)" }, { "LIVE-HW", "W01", "computer maker, model, serial number, BIOS, processor, memory modules" }, { "LIVE-VOL", "W01", "health of volumes and disks as Windows reports it" }, { "LIVE-DEF", "W14", "Defender status, detections and threats; registered antivirus products" }, { "LIVE-RP", "W01", "restore points and shadow copies" }, { "PARSE-PE", "W03", "program files: sections, entropy, imports, exports, compile time" }, { "PARSE-SIGN", "W03", "digital signatures of running programs, services, drivers and loaded libraries (offline check)" }, { "PARSE-UFILES", "W09", "Desktop, Downloads, Documents, Temp and Public of every user: hashes, signature, download source" }, { "PARSE-RECYCLE", "W09", "Recycle Bin records: original path, size, time of deletion, account" }, { "LIVE-NET", "W04", "connections, adapters, ARP, routes, DNS cache, shares, sessions" },
    { "LIVE-SVC", "W23", "services and drivers with start type" }, { "LIVE-DRV", "W01", "drives, volumes and disks attached now" }, { "PARSE-DRV", "W15", "drives connected in the past: USB, disks, SD cards, phones, network drives, per user, with connect and disconnect times" }, { "LIVE-ACC", "W05", "local users, groups, group members" }, { "LIVE-REG", "W06/W07", "autostart and security-relevant registry values (HKLM both views, loaded user hives)" },
    { "LIVE-PROG", "W27", "installed programs from the Uninstall keys" }, { "LIVE-ENV", "W01", "environment of the collector (administrator)" }, { "PARSE-EVTX", "W08", "every event of every copied .evtx as CSV, plus events-highlights.csv" }, { "MEM-RAM", "W03", "RAM image of the physical memory (WinPmem; kernel driver loaded briefly)" }, { "PARSE-ANTIFOR", "W08", "anti-forensics indicators" }, { "PARSE-PROGS", "W10", "executed-program analysis (installed versus portable)" }, { "REPORT-HTML", "W01", "HTML report to browse the collection (written into the archive)" }, { "PARSE-BKEYS", "W11", "Chromium saved-password keys exported with Windows DPAPI (report decrypts passwords with them)" }, { "PARSE-REG", "W07/W10", "registry hives as CSV: key subtrees with last-write times, UserAssist, BAM, ShimCache, Amcache" }, { "PARSE-PF", "W10", "Prefetch files as CSV (run count, last 8 run times, volumes, files loaded)" }, { "RAW-MFT", "W09/W21", "$MFT copy, mft.csv, bodyfile" }, { "RAW-USN", "W09", "USN change journal" } };
  for (size_t i = 0; i < sizeof live / sizeof live[0]; i++) fprintf(f, "%s\t%s\tlive-api\t-\t%s\n", live[i][0], live[i][1], live[i][2]);
  fclose(f);
}
