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
static const char CHROMIUM_NAMES[] = "History|Cookies|Network\\Cookies|Web Data|Login Data|Login Data For Account|Bookmarks|Favicons|Shortcuts|Top Sites|Preferences|Secure Preferences|Visited Links|Network Action Predictor";
static const char FIREFOX_NAMES[]  = "places.sqlite|cookies.sqlite|formhistory.sqlite|logins.json|key4.db|extensions.json|downloads.json|favicons.sqlite|permissions.sqlite|addons.json|prefs.js";

static const cat_t CAT[] = {
  /* W07 registry */
  { "RAW-HIVES", "registry hives with transaction logs (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, COMPONENTS, DRIVERS, BBI, ELAM, Amcache, service accounts)", "W07", K_HIVE, "\\Windows\\System32\\config\\SYSTEM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SOFTWARE", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SAM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\SECURITY", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\DEFAULT", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\COMPONENTS", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\DRIVERS", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\BBI", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\System32\\config\\ELAM", 0, 0 },
  { "RAW-HIVES", 0, "W07", K_HIVE, "\\Windows\\appcompat\\Programs\\Amcache.hve", 0, 0 },
  { "RAW-REGBACK", "registry backup (RegBack) and old copies", "W07", K_DIR, "\\Windows\\System32\\config\\RegBack", L"*", 0 },
  { "RAW-USERHIVES", "user and service-account registry hives (NTUSER.DAT, UsrClass.dat) with logs", "W07", K_UHIVE, "NTUSER.DAT", 0, 0 },
  { "RAW-USERHIVES", 0, "W07", K_UHIVE, UL "Microsoft\\Windows\\UsrClass.dat", 0, 0 },
  /* W08 event logs */
  { "RAW-EVTX", "event logs: everything under winevt (all *.evtx in Logs and every sub-folder, traces) and *.evt on Windows 2003", "W08", K_DIRR, "\\Windows\\System32\\winevt", L"*", 0 },
  { "RAW-EVTX", 0, "W08", K_DIR, "\\Windows\\System32\\config", L"*.evt", 0 },
  { "RAW-EVTX", 0, "W08", K_FILE, "\\ProgramData\\Microsoft\\Diagnosis\\EventTranscript\\EventTranscript.db", 0, 0 },
  /* W09 NTFS metadata (the $MFT and the USN journal have their own steps) */
  { "RAW-NTFSMETA", "NTFS metadata files ($LogFile, $MFTMirr, $Boot, $Bitmap, $Secure:$SDS)", "W09", K_BLIND, "\\$LogFile", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$MFTMirr", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Boot", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Bitmap", 0, 0 },
  { "RAW-NTFSMETA", 0, "W09", K_BLIND, "\\$Secure|$SDS", 0, 0 },
  /* W10 execution evidence */
  { "RAW-PREFETCH", "Prefetch files (*.pf)", "W10", K_DIR, "\\Windows\\Prefetch", L"*.pf", 0 },
  { "RAW-SRUM", "SRUM database", "W10", K_FILE, "\\Windows\\System32\\sru\\SRUDB.dat", 0, 0 },
  { "RAW-SRUM", 0, "W10", K_FILE, "\\Windows\\System32\\sru\\SRU.log", 0, 0 },
  { "RAW-EXEC", "Amcache helpers, RecentFileCache, PCA program compatibility records, Timeline", "W10", K_DIRR, "\\Windows\\appcompat\\Programs", L"*", 0 },
  { "RAW-EXEC", 0, "W10", K_BLIND, "\\System Volume Information\\Syscache.hve", 0, 0 },
  { "RAW-EXEC", 0, "W10", K_BLIND, "\\System Volume Information\\Syscache.hve.LOG1", 0, 0 },
  { "RAW-EXEC", 0, "W10", K_BLIND, "\\System Volume Information\\Syscache.hve.LOG2", 0, 0 },
  { "RAW-EXEC", 0, "W10", K_DIRR, "\\Windows\\appcompat\\pca", L"*", 0 },
  { "RAW-EXEC", 0, "W10", K_UDIRR, UL "ConnectedDevicesPlatform", L"*.db", 0 },
  { "RAW-LNK", "recent files: LNK, Jump Lists (Automatic/Custom Destinations), Office recent", "W10", K_UDIRR, UP "Recent", L"*", 0 },
  { "RAW-LNK", 0, "W10", K_UDIRR, "AppData\\Roaming\\Microsoft\\Office\\Recent", L"*", 0 },
  { "RAW-THUMB", "thumbnail caches (thumbcache_*.db)", "W10", K_UDIR, UL "Microsoft\\Windows\\Explorer", L"*.db", 0 },
  { "RAW-SEARCH", "Windows Search database", "W10", K_DIRR, "\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows", L"*", 0 },
  /* W06 persistence / W13 PowerShell */
  { "RAW-TASKS", "scheduled tasks (task XML files)", "W06", K_DIRR, "\\Windows\\System32\\Tasks", L"*", 0 },
  { "RAW-TASKS", 0, "W06", K_FILE, "\\Windows\\Tasks\\SchedLgU.txt", 0, 0 },
  { "RAW-WMI", "WMI repository (permanent event subscriptions live here)", "W06", K_DIRR, "\\Windows\\System32\\wbem\\Repository", L"*", 0 },
  { "RAW-STARTUP", "Startup folders (all users and each user)", "W06", K_DIRR, "\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", L"*", 0 },
  { "RAW-STARTUP", 0, "W06", K_UDIRR, UP "Start Menu\\Programs\\Startup", L"*", 0 },
  { "RAW-GPO", "Group Policy files", "W06", K_DIRR, "\\Windows\\System32\\GroupPolicy", L"*", 0 },
  { "RAW-PSHIST", "PowerShell history (PSReadLine) and profiles", "W13", K_UDIRR, UP "PowerShell\\PSReadLine", L"*", 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\WindowsPowerShell\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\PowerShell\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_UFILE, "Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\profile.ps1", 0, 0 },
  { "RAW-PSHIST", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\Microsoft.PowerShell_profile.ps1", 0, 0 },
  /* W04 network, W15 USB, W16 remote */
  { "RAW-ETC", "drivers\\etc (hosts, services, networks, protocol, lmhosts)", "W04", K_DIR, "\\Windows\\System32\\drivers\\etc", L"*", 0 },
  { "RAW-WLAN", "Wi-Fi profiles", "W04", K_DIRR, "\\ProgramData\\Microsoft\\Wlansvc\\Profiles", L"*", 0 },
  { "RAW-USB", "device installation logs (setupapi), also the older rotated ones", "W15", K_DIR, "\\Windows\\INF", L"setupapi*.log", 0 },
  { "RAW-USB", 0, "W15", K_FILE, "\\Windows\\setupapi.log", 0, 0 },
  { "RAW-RDP", "RDP client cache and saved connections", "W16", K_UDIRR, UL "Microsoft\\Terminal Server Client\\Cache", L"*", 0 },
  { "RAW-RDP", 0, "W16", K_UFILE, "Documents\\Default.rdp", 0, 0 },
  /* W11 browsers (every profile of every user) */
  { "RAW-BROWSER", "browser data: Chrome, Edge, Brave, Vivaldi, Opera, Firefox, Internet Explorer WebCache", "W11", K_UPROF, UL "Google\\Chrome\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "Google\\Chrome\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, UL "Microsoft\\Edge\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "Microsoft\\Edge\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, UL "BraveSoftware\\Brave-Browser\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "BraveSoftware\\Brave-Browser\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, UL "Vivaldi\\User Data", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, UL "Vivaldi\\User Data\\Local State", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\Opera Software\\Opera Stable", 0, CHROMIUM_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UPROF, "AppData\\Roaming\\Mozilla\\Firefox\\Profiles", 0, FIREFOX_NAMES },
  { "RAW-BROWSER", 0, "W11", K_UFILE, "AppData\\Roaming\\Mozilla\\Firefox\\profiles.ini", 0, 0 },
  { "RAW-BROWSER", 0, "W11", K_UDIR, UL "Microsoft\\Windows\\WebCache", L"*", 0 },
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
  { "RAW-AV", 0, "W14", K_DIRR, "\\ProgramData\\Trend Micro", L"*.log", 0 },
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
  { "RAW-REMOTE", "remote access tools: AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, LogMeIn, MeshAgent, UltraViewer, Supremo, Radmin, VNC, Atera, Kaseya and others", "W04", K_UDIR, "AppData\\Roaming\\AnyDesk", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Roaming\\AnyDesk\\chat", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\AnyDesk", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Roaming\\AnyDesk", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\TeamViewer", L"Connections*.txt", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\TeamViewer", L"TeamViewer*_Logfile*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIR, "AppData\\Roaming\\TeamViewer", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\TeamViewer\\MRU", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\ScreenConnect\\App_Data", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\ProgramData\\ScreenConnect Client*", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\RustDesk\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\RustDesk\\config", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files*\\Splashtop\\Splashtop Remote\\Server\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\Splashtop\\Temp\\log", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\LogMeIn\\Logs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Local\\Temp\\LogMeInLogs", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files\\Mesh Agent", L"*.msh", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\Program Files\\Mesh Agent", L"*.log", 0 },
  { "RAW-REMOTE", 0, "W04", K_UDIRR, "AppData\\Roaming\\UltraViewer", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Program Files*\\UltraViewer", L"*log*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIRR, "\\ProgramData\\SupremoRemoteDesktop", L"*", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Windows\\SysWOW64\\rserver30", L"*.htm", 0 },
  { "RAW-REMOTE", 0, "W04", K_DIR, "\\Windows\\System32\\rserver30", L"*.htm", 0 },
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
  { "RAW-TRANSFER", "file transfer tools: rclone, WinSCP, FileZilla (settings can hold stored logins)", "W04", K_UFILE, ".rclone.conf", 0, 0 },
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
  { "RAW-PSTRANS", "PowerShell transcripts (Documents of every user and the folder set by policy)", "W13", K_UDIRR, "Documents", L"PowerShell_transcript*", 0 },
  { "RAW-PSTRANS", 0, "W13", K_UDIRR, "OneDrive\\Documents", L"PowerShell_transcript*", 0 },
  { "RAW-PSTRANS", 0, "W13", K_FILE, "\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.config.json", 0, 0 },
  { "RAW-RECYCLE", "Recycle Bin records ($I files, INFO2) of every fixed drive; the deleted content itself is not copied", "W09", K_DIRR, "\\RECYCLER", L"INFO2", 0 },
  { "RAW-BITS", "BITS transfer database (background downloads)", "W04", K_DIR, "\\ProgramData\\Microsoft\\Network\\Downloader", L"*", 0 },
  { "RAW-WER", "Windows Error Reporting and program crash dumps", "W10", K_DIRR, "\\ProgramData\\Microsoft\\Windows\\WER", L"*", 0 },
  { "RAW-WER", 0, "W10", K_UDIRR, "AppData\\Local\\Microsoft\\Windows\\WER", L"*", 0 },
  { "RAW-WER", 0, "W10", K_UDIR, "AppData\\Local\\CrashDumps", L"*", 0 },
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
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\Telegram Desktop", L"*.txt", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIR, "AppData\\Roaming\\Telegram Desktop\\tdata", L"*", 0 },
  { "RAW-CHAT", 0, "W11", K_UDIRR, "AppData\\Roaming\\Telegram Desktop\\tdata\\D877F783D5D3EF8C", L"*", 0 },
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
  { "RAW-CHAT", 0, "W11", K_UDIRR, "Application Data\\Skype", L"main.db", 0 },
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
  { "RAW-CLOUD", "cloud storage programs: OneDrive, Dropbox, Google Drive, Box, MEGA, pCloud, SugarSync, Syncthing, Nextcloud, FreeFileSync (records and logs; the stored user files are not copied)", "W09", K_UDIRR, "AppData\\Local\\Microsoft\\OneDrive\\logs", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Microsoft\\OneDrive\\settings", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Dropbox", L"info.json", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Dropbox", L"host.db*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Dropbox", L"*.dbx", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Dropbox\\instance1", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Dropbox\\instance2", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Dropbox\\machine_storage", L"tray-thumbnails.db", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Google\\DriveFS", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Google\\DriveFS\\*", L"*.db*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Google\\DriveFS\\*", L"*.sqlite*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Google\\DriveFS\\Logs", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Google\\Drive\\user_default", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Box\\Box", L"*.db*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Box\\Box", L"*.log", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Box Sync", L"*.db", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Local\\Mega Limited\\MEGAsync\\logs", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Mega Limited\\MEGAsync", L"*.db*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Mega Limited\\MEGAsync", L"*.cfg", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\pCloud", L"*.db*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UFILE, "AppData\\Local\\SugarSync\\sc1.log", 0, 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Syncthing", L"*.log", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Local\\Syncthing", L"*.xml", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Roaming\\SyncTrazor\\logs", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Roaming\\Nextcloud", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIRR, "AppData\\Roaming\\Nextcloud\\logs", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "AppData\\Roaming\\FreeFileSync\\Logs", L"*", 0 },
  { "RAW-CLOUD", 0, "W09", K_UDIR, "Dropbox*\\.dropbox.cache", L"*.log", 0 },
  { "RAW-SCAN", "network scanners: Advanced IP Scanner, SoftPerfect Network Scanner, Angry IP Scanner, Nmap/Zenmap, Advanced Port Scanner (settings, results, recent targets)", "W04", K_UDIR, "", L"advanced_ip_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Local\\Temp", L"advanced_ip_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\Windows\\Temp", L"advanced_ip_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_DIR, "\\Windows\\SysWOW64\\config\\systemprofile", L"advanced_ip_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIR, "", L"advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Local\\Temp", L"advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\Windows\\Temp", L"advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_DIR, "\\Windows\\SysWOW64\\config\\systemprofile", L"advanced_port_scanner_*.bin", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Desktop", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Desktop", L"netscan.lic", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Desktop", L"ipscan*.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Desktop", L"*.gnmap", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Downloads", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Downloads", L"netscan.lic", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Downloads", L"ipscan*.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Downloads", L"*.gnmap", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Documents", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Documents", L"netscan.lic", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Documents", L"ipscan*.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "Documents", L"*.gnmap", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Local\\Temp", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Local\\Temp", L"netscan.lic", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Local\\Temp", L"ipscan*.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Local\\Temp", L"*.gnmap", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\Program Files*\\SoftPerfect Network Scanner", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\Windows\\Temp", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\PerfLogs", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\ProgramData", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_DIRR, "\\Users\\Public", L"netscan.xml", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, "AppData\\Roaming\\SoftPerfect Network Scanner", L"*", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, ".zenmap", L"*", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, ".nmap", L"*", 0 },
  { "RAW-SCAN", 0, "W04", K_UDIRR, ".masscan", L"*", 0 },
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
  { "RAW-TEMP", "files in the Temp folders (up to 500 MB per file); switch off with temp_files=N", "W09", K_UDIRR, "AppData\\Local\\Temp", L"*", 0 },
  { "RAW-TEMP", 0, "W09", K_DIRR, "\\Windows\\Temp", L"*", 0 },
  { "RAW-TEMP", 0, "W09", K_UDIRR, "Local Settings\\Temp", L"*", 0 },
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
  { "RAW-DOCKER", "Docker: daemon settings, container configuration and logs, Docker Desktop settings, client config", "W18", K_FILE, "\\ProgramData\\Docker\\config\\daemon.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"config.v2.json", 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"hostconfig.json", 0 },
  { "RAW-DOCKER", 0, "W18", K_DIRR, "\\ProgramData\\Docker\\containers", L"*.log", 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, "AppData\\Roaming\\Docker\\settings.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, "AppData\\Roaming\\Docker\\settings-store.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UFILE, ".docker\\config.json", 0, 0 },
  { "RAW-DOCKER", 0, "W18", K_UDIRR, UL "Docker\\log", L"*.log", 0 },
  /* ---- 0.3.2: time evidence (any time-sync product, not only w32time) */
  { "RAW-TIME", "time synchronisation: Windows Time service logs and the configuration and logs of third-party NTP/PTP products", "W08", K_DIR, "\\Windows\\System32\\LogFiles\\W32Time", L"*", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\NTP", L"*.conf", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\NTP", L"*.log", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\NTP", L"*.conf", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\NTP", L"*.log", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\ProgramData\\NTP", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Meinberg", L"*.conf", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Meinberg", L"*.log", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\ProgramData\\Meinberg", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\NetTime", L"*.ini", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\NetTime", L"*.ini", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Greyware", L"*.ini", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Greyware", L"*.log", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files (x86)\\Dimension 4", L"*.ini", 0 },
  { "RAW-TIME", 0, "W08", K_DIRR, "\\Program Files\\Chrony", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\chrony", L"*", 0 }, { "RAW-TIME", 0, "W08", K_DIRR, "\\ProgramData\\chrony", L"*", 0 },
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
  { "RAW-CTRVOL", "container volume data (Docker volumes folder) and the writable layer of every Windows container (sandbox.vhdx)", "W18", K_DIRR, "\\ProgramData\\Docker\\volumes", L"*", 0 },
  { "RAW-CTRVOL", 0, "W18", K_DIR, "\\ProgramData\\Docker\\windowsfilter\\*", L"sandbox.vhdx", 0 }, { "RAW-CTRVOL", 0, "W18", K_DIR, "\\ProgramData\\Docker\\windowsfilter\\*", L"layerchain.json", 0 },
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
  { "RAW-BOOT", "boot files and setup logs (BCD, boot.ini, bootstat, Panther, CBS)", "W22", K_FILE, "\\Boot\\BCD", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\boot.ini", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\bootstat.dat", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\Logs\\CBS\\CBS.log", 0, 0 },
  { "RAW-BOOT", 0, "W22", K_DIR, "\\Windows\\Panther", L"*.log", 0 },
  { "RAW-BOOT", 0, "W22", K_FILE, "\\Windows\\System32\\LogFiles\\Srt\\SrtTrail.txt", 0, 0 },
};
#define NCAT ((int)(sizeof CAT / sizeof CAT[0]))

/* ---- per-category state (one entry per distinct id, in table order) */
typedef struct { const char *id, *what, *domain; lst l; char file[PM]; } cstate;
static cstate CS[64]; static int NCS; static FILE *ALLF; static char ALLFILE[PM];
static uint64_t MAXFILE = 2048ULL << 20; static int N_SKIPPED;

/* profile roots: every folder in \Users, the service-account profiles and systemprofile */
static char PROF[128][PM]; static int NPROF;
static void profile_scan(const char *dir) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM]; u2wp(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); w[PM - 1] = 0;
  HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    if (NPROF < 128) { w2u(fd.cFileName, nm, sizeof nm); snprintf(PROF[NPROF++], PM, "%s\\%s", dir, nm); }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void profiles_find(void) {
  char b[PM]; NPROF = 0;
  snprintf(b, sizeof b, "%s\\Users", DRV); profile_scan(b);
  snprintf(b, sizeof b, "%s\\Documents and Settings", DRV); { wchar_t w[PM]; u2wp(b, w, PM); DWORD a = GetFileAttributesW(w);   /* Windows 2003 / XP; since Vista this is only a link to \Users: do not list every profile twice */
    if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_REPARSE_POINT)) profile_scan(b); }
  snprintf(b, sizeof b, "%s\\Windows\\ServiceProfiles", DRV); profile_scan(b);
  snprintf(b, sizeof b, "%s\\Windows\\System32\\config\\systemprofile", DRV); if (exists(b) && NPROF < 128) snprintf(PROF[NPROF++], PM, "%s", b);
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
static void cat_add_file(lst *l, const char *id, const char *fullpath, uint64_t size) {
  if (!isalpha((unsigned char)fullpath[0]) || fullpath[1] != ':' || !seen_add(id, fullpath)) return;
  uint64_t lim = !strcmp(id, "RAW-TEMP") && MAXFILE > TEMP_MAX ? TEMP_MAX : MAXFILE;
  if (size > lim) { char m[160]; snprintf(m, sizeof m, "%llu bytes is above the size limit of %llu MB (%s)", (unsigned long long)size, (unsigned long long)(lim >> 20), lim == MAXFILE ? "max_file_mb" : "Temp folders");
    fprintf(FAILS, "%s,", id); csvq(FAILS, fullpath); fprintf(FAILS, ",SKIPPED_TOO_LARGE,"); csvq(FAILS, m); fprintf(FAILS, "\n"); l->skip++; N_SKIPPED++; return; }
  int d = toupper((unsigned char)fullpath[0]) - 'A', sys = toupper((unsigned char)DRV[0]) - 'A' == d;   /* files of another volume carry their drive letter in the category list */
  fprintf(l->f, "%s\n", sys ? fullpath + 2 : fullpath); l->n++;
  if (!seen_add("", fullpath)) return;
  if (!VOLF[d] && !sys) { char vf[PM]; vol_file(fullpath[0], vf, sizeof vf); VOLF[d] = fopen_u(vf, L"wb"); }
  FILE *vl = sys ? ALLF : VOLF[d]; if (vl) { fprintf(vl, "%s\n", fullpath + 2); VOLN[d]++; } l->sum += size;
}
/* the folders of C0F itself are never collected (the kit can be started from Downloads or Temp) */
static int own_path(const char *p) { const char *const o[3] = { WORK, KIT, SUPPATH }; for (int i = 0; i < 3; i++) { size_t n = strlen(o[i]); if (n && !_strnicmp(p, o[i], n) && (!p[n] || p[n] == '\\')) return 1; } return 0; }
/* long paths: u2wp adds the \\?\ prefix, so folders deeper than 260 characters are read too; what is longer than this program can hold is listed */
static void cat_scan_dir(lst *l, const char *id, const char *dir, const wchar_t *pat, int recurse) {
  wchar_t *w = (wchar_t *)malloc((PM + 8) * sizeof *w); char *sub = (char *)malloc(PM); WIN32_FIND_DATAW fd; char nm[800]; if (!w || !sub) { free(w); free(sub); return; }
  u2wp(dir, w, PM); size_t n = wcslen(w); if (n && w[n - 1] == L'\\') n--;
  wcscpy(w + n, L"\\*"); HANDLE h = FindFirstFileW(w, &fd); free(w); if (h == INVALID_HANDLE_VALUE) { free(sub); return; }
  do {
    if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm);
    if (snprintf(sub, PM, "%s\\%s", dir, nm) >= PM) { fprintf(FAILS, "%s,", id); csvq(FAILS, dir); fprintf(FAILS, ",FAILED,\"path longer than %d characters: not collected\"\n", PM - 1); N_SKIPPED++; continue; }
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (recurse && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && !own_path(sub)) cat_scan_dir(l, id, sub, pat, recurse); }
    else { if (glob_ci(pat, fd.cFileName)) cat_add_file(l, id, sub, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow); }
  } while (FindNextFileW(h, &fd));
  FindClose(h); free(sub);
}
static void cat_one_file(lst *l, const char *id, const char *fullpath) {
  wchar_t w[PM]; WIN32_FIND_DATAW fd; u2wp(fullpath, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return; FindClose(h);
  if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { return; }
  cat_add_file(l, id, fullpath, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
}
static void cat_hive(lst *l, const char *id, const char *base) { char p[PM]; cat_one_file(l, id, base); snprintf(p, sizeof p, "%s.LOG1", base); cat_one_file(l, id, p); snprintf(p, sizeof p, "%s.LOG2", base); cat_one_file(l, id, p); }
static void cat_names(lst *l, const char *id, const char *dir, const char *names) {
  char buf[1024], p[PM]; snprintf(buf, sizeof buf, "%s", names);
  for (char *t = strtok(buf, "|"); t; t = strtok(NULL, "|")) { snprintf(p, sizeof p, "%s\\%s", dir, t); cat_one_file(l, id, p);
    if ((size_t)snprintf(p, sizeof p, "%s\\%s-wal", dir, t) < sizeof p) cat_one_file(l, id, p);              /* SQLite side files: the newest entries of an open database are only there */
    if ((size_t)snprintf(p, sizeof p, "%s\\%s-journal", dir, t) < sizeof p) cat_one_file(l, id, p); }
}
static void cat_profile_files(lst *l, const char *id, const char *base, const char *names) {   /* the base folder itself and each sub folder (Default, Profile 1, ...) */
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
    char u[48]; utc_now(u, sizeof u); fprintf(o, "%s,%c:,", u, d); csvq(o, line); fprintf(o, ",,"); csvq(o, t); fprintf(o, ",%s,%llu,0,%s,%s,", ok ? "OK" : "FAIL", (unsigned long long)sz, sha, md5); if (!ok) fprintf(o, "copy error %lu (volume is not NTFS)", (unsigned long)e); fputc('\n', o); fflush(o); if (STOP) break; }
  fclose(f); fclose(o); now_file(NULL, 0); }
/* build every list; sizes feed the space estimate */
/* a folder with the version in its name ("MariaDB 11.8"): one path component of the catalog entry may hold a '*' */
static void cat_scan_wild(lst *l, const char *id, const char *path, const wchar_t *pat, int rec) {
  char base[PM], comp[PM], rest[PM]; const char *st = strchr(path, '*'), *b = st; while (b > path && *b != '\\') b--;
  const char *e = strchr(st, '\\'); size_t nb = (size_t)(b - path), nc = e ? (size_t)(e - path) : strlen(path);
  if (nb >= sizeof base || nc >= sizeof comp) return;
  memcpy(base, path, nb); base[nb] = 0; memcpy(comp, path, nc); comp[nc] = 0; snprintf(rest, sizeof rest, "%s", e ? e : "");
  wchar_t w[PM]; WIN32_FIND_DATAW fd; u2wp(comp, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || fd.cFileName[0] == L'.') continue;
    char name[PM], full[3 * PM]; w2u(fd.cFileName, name, PM); int k = snprintf(full, sizeof full, "%s\\%s%s", base, name, rest); if (k > 0 && k < PM) cat_scan_dir(l, id, full, pat, rec);
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
/* folders that are not fixed paths: the Recycle Bin of every fixed drive, and the transcript folder set by Group Policy */
static void cat_extra_roots(lst *l, const char *id) {
  if (!strcmp(id, "RAW-RECYCLE")) { DWORD m = GetLogicalDrives(); for (int i = 0; i < 26; i++) { if (!(m & (1u << i))) continue; char r[4] = { (char)('A' + i), ':', '\\', 0 }, p[40]; if (GetDriveTypeA(r) != DRIVE_FIXED) continue; snprintf(p, sizeof p, "%c:\\$Recycle.Bin\\*", 'A' + i); cat_scan_wild(l, id, p, L"$I*", 0); } }
  if (!strcmp(id, "RAW-PSTRANS")) { static const char *const k[] = { "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription", "SOFTWARE\\Policies\\Microsoft\\PowerShellCore\\Transcription" };
    for (int i = 0; i < 2; i++) { wchar_t wk[200], v[PM], x[PM]; char p[PM]; HKEY h; DWORD n = sizeof v - 2, t = 0; u2w(k[i], wk, 200); if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, wk, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) continue;
      if (RegQueryValueExW(h, L"OutputDirectory", NULL, &t, (BYTE *)v, &n) == ERROR_SUCCESS && (t == REG_SZ || t == REG_EXPAND_SZ)) { v[n / 2] = 0; DWORD e = ExpandEnvironmentStringsW(v, x, PM); if (e && e <= PM) { w2u(x, p, sizeof p); size_t q = strlen(p); while (q > 3 && p[q - 1] == '\\') p[--q] = 0;
          char r[4] = { p[0], ':', '\\', 0 }; if (isalpha((unsigned char)p[0]) && p[1] == ':' && GetDriveTypeA(r) == DRIVE_FIXED) cat_scan_dir(l, id, p, L"PowerShell_transcript*", 1); } }
      RegCloseKey(h); } } }
static void cat_build(void) {
  char dirp[PM]; snprintf(ALLFILE, sizeof ALLFILE, "%s\\raw\\list-all.txt", WORK); ALLF = fopen_u(ALLFILE, L"wb");
  profiles_find(); const char *cur = NULL; cstate *c = NULL; snprintf(dirp, sizeof dirp, "%s\\raw\\lists", WORK); dir_make(dirp);
  for (int i = 0; i < NCAT; i++) {
    const cat_t *e = &CAT[i];
    if (!OPT_DBFOR && !strcmp(e->id, "RAW-DBFOR")) { if (e->what) item(e->id, e->what, "SKIPPED", "not collected: answer N (default) to the database question"); continue; }
    if (!OPT_CTRIMG && !strcmp(e->id, "RAW-CTRVOL")) { if (e->what) item(e->id, e->what, "SKIPPED", "not collected: answer N (default) to the container question"); continue; }
    if (!OPT_TEMP && !strcmp(e->id, "RAW-TEMP")) { if (e->what) item(e->id, e->what, "SKIPPED", "not collected: temp_files=N in c0f.conf"); continue; }
    if (!cur || strcmp(cur, e->id)) {
      if (NCS >= 64) { break; }
      c = &CS[NCS++]; c->id = e->id; c->what = e->what; c->domain = e->domain; cur = e->id;
      snprintf(c->file, sizeof c->file, "%s\\raw\\lists\\%s.txt", WORK, e->id); c->l.f = fopen_u(c->file, L"wb"); c->l.n = 0; c->l.sum = 0; c->l.skip = 0;
      if (!c->l.f) { fprintf(stderr, "cannot write %s\n", c->file); return; }
      cat_db_roots(&c->l, e->id); cat_extra_roots(&c->l, e->id);
    }
    lst *l = &c->l; char p[PM];
    switch (e->kind) {
      case K_FILE: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_one_file(l, e->id, p); break;
      case K_BLIND: fprintf(l->f, "%s\n", e->rel); if (ALLF) { fprintf(ALLF, "%s\n", e->rel); VOLN[toupper((unsigned char)DRV[0]) - 'A']++; } l->n++; break;
      case K_DIR: snprintf(p, sizeof p, "%s%s", DRV, e->rel); if (strchr(e->rel, '*')) cat_scan_wild(l, e->id, p, e->pat, 0); else cat_scan_dir(l, e->id, p, e->pat, 0); break;
      case K_DIRR: snprintf(p, sizeof p, "%s%s", DRV, e->rel); if (strchr(e->rel, '*')) cat_scan_wild(l, e->id, p, e->pat, 1); else cat_scan_dir(l, e->id, p, e->pat, 1); break;
      case K_HIVE: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_hive(l, e->id, p); break;
      case K_SQL: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_sql(l, e->id, p); break;
      case K_PGDATA: snprintf(p, sizeof p, "%s%s", DRV, e->rel); cat_pgdata(l, e->id, p); break;
      default:
        for (int u = 0; u < NPROF; u++) {
          if (atoi(OSVER) >= 6 && (!strncmp(e->rel, "Local Settings\\", 15) || !strncmp(e->rel, "Application Data\\", 17))) break;   /* on Vista and later these are links to AppData: same files */
          snprintf(p, sizeof p, "%s%s%s", PROF[u], e->rel[0] ? "\\" : "", e->rel);
          if (e->kind == K_UFILE) cat_one_file(l, e->id, p);
          else if ((e->kind == K_UDIR || e->kind == K_UDIRR) && strchr(e->rel, '*')) cat_scan_wild(l, e->id, p, e->pat, e->kind == K_UDIRR);
          else if (e->kind == K_UDIR) cat_scan_dir(l, e->id, p, e->pat, 0);
          else if (e->kind == K_UDIRR) cat_scan_dir(l, e->id, p, e->pat, 1);
          else if (e->kind == K_UHIVE) cat_hive(l, e->id, p);
          else if (e->kind == K_UPROF) cat_profile_files(l, e->id, p, e->names);
        }
    }
  }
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
  char det[300]; if (c->l.n == 0) { snprintf(det, sizeof det, "no matching file on this system%s", c->l.skip ? " (large files skipped)" : ""); item(c->id, c->what, c->l.skip ? "SKIPPED" : "NOT_FOUND", det); return; }
  int ok = 0, nf = 0, bad = 0, miss = 0; ITEM_BYTES = 0; FILE *f = fopen_u(c->file, L"rb"); char line[PM + 8];
  while (f && fgets(line, sizeof line, f)) { size_t n = strlen(line); while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0; if (!n) continue; lowerc(line);
    lrow k; k.key = line; lrow *r = (lrow *)bsearch(&k, LR, (size_t)NLR, sizeof *LR, lrow_cmp); if (!r) miss++; else if (r->st == 'o') { ok++; ITEM_BYTES += r->sz; } else if (r->st == 'n') nf++; else bad++; }
  if (f) fclose(f);
  snprintf(det, sizeof det, "listed %d, copied %d, not found %d, failed %d%s%s%s", c->l.n, ok, nf, bad, miss ? ", not processed" : "", "", c->l.skip ? " (some large files skipped, see failures.csv)" : "");
  if (miss) { char m[24]; snprintf(m, sizeof m, "%d", miss); size_t L = strlen(det); snprintf(det + L, sizeof det - L, " [%s]", m); }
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
static void cat_collect(void) {
  int total = 0; for (int i = 0; i < NCS; i++) total += CS[i].l.n;
  if (total && space_low(0)) { for (int i = 0; i < NCS; i++) if (CS[i].l.n) item(CS[i].id, CS[i].what, "SKIPPED", "NO_SPACE: not enough free space on the output drive (floor reached)"); else cat_result(&CS[i], 1, 0, 0); return; }
  if (total == 0) { for (int i = 0; i < NCS; i++) cat_result(&CS[i], 1, 0, 0); return; }
  char od[PM], lg[PM], oc[PM], cmd[4 * PM]; snprintf(od, sizeof od, "%s\\raw\\files", WORK); dir_make(od); snprintf(lg, sizeof lg, "%s\\raw\\files.log.csv", WORK); snprintf(oc, sizeof oc, "%s\\raw\\files.console.txt", WORK);
  DWORD rc = 1; int r = 0, uniq = 0; for (int i = 0; i < 26; i++) uniq += VOLN[i]; say("Copying %d raw files (one pass per volume) ...", uniq); step("Raw file copy"); watch_list(lg, uniq);   /* a file wanted by two items is copied once */
  for (int k = 0; k < 27 && r != 2 && !STOP; k++) { int d = k == 0 ? toupper((unsigned char)DRV[0]) - 'A' : k - 1; if (k && d == toupper((unsigned char)DRV[0]) - 'A') continue; if (!VOLN[d]) continue;   /* the system volume first */
    char vf[PM], dv[4] = { (char)('A' + d), ':', 0, 0 }; vol_file((char)('A' + d), vf, sizeof vf); wchar_t rt[8], fs[64] = L""; _snwprintf(rt, 8, L"%c:\\", 'A' + d); GetVolumeInformationW(rt, NULL, 0, NULL, NULL, NULL, fs, 64);
    if (k) say("Copying %d files from volume %s ...", VOLN[d], dv);
    if (_wcsicmp(fs, L"NTFS")) { plain_copy((char)('A' + d), vf, od, lg); continue; }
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
  static const char *live[][3] = { { "LIVE-SYS", "W01", "system facts (OS, host, time, memory)" }, { "LIVE-SEC", "W14", "security products (antivirus, EDR) with version: running programs, filter drivers, installed programs" }, { "PARSE-ACC", "W05", "accounts as one table: enabled, locked, password set and reset, created, by whom; every account event" }, { "LIVE-SMB", "W04", "SMB versions and settings, sessions, open files, share and folder permissions" }, { "LIVE-EVT", "W08", "newest events (last hour) of the main logs, exported live: Windows writes them to the disk with a delay" }, { "LIVE-AUDIT", "W08", "audit policy: which events Windows records" }, { "LIVE-PROC", "W03", "processes with start time, account, command line and image hash; loaded modules" }, { "LIVE-INJ", "W03", "executable private memory, hidden program images, threads outside program files, changed code of system libraries" }, { "LIVE-HND", "W03", "open handles with their target; named pipes" }, { "LIVE-KRN", "W03", "loaded kernel modules; driver signature, test signing, memory integrity and debugger state" }, { "LIVE-TASK", "W06", "scheduled tasks as a table, checked against the registry" }, { "LIVE-WMI", "W06", "WMI event subscriptions" }, { "LIVE-FIX", "W01", "installed Windows updates" }, { "LIVE-BDE", "W01", "BitLocker status (no recovery keys)" }, { "LIVE-DEF", "W14", "Defender status, detections and threats; registered antivirus products" }, { "LIVE-RP", "W01", "restore points and shadow copies" }, { "PARSE-PE", "W03", "program files: sections, entropy, imports, exports, compile time" }, { "PARSE-SIGN", "W03", "digital signatures of running programs, services, drivers and loaded libraries (offline check)" }, { "PARSE-UFILES", "W09", "Desktop, Downloads, Documents, Temp and Public of every user: hashes, signature, download source" }, { "PARSE-RECYCLE", "W09", "Recycle Bin records: original path, size, time of deletion, account" }, { "LIVE-NET", "W04", "connections, adapters, ARP, routes, DNS cache, shares, sessions" },
    { "LIVE-SVC", "W23", "services and drivers with start type" }, { "LIVE-DRV", "W01", "drives, volumes and disks attached now" }, { "PARSE-DRV", "W15", "drives connected in the past: USB, disks, SD cards, phones, network drives, per user, with connect and disconnect times" }, { "LIVE-ACC", "W05", "local users, groups, group members" }, { "LIVE-REG", "W06/W07", "autostart and security-relevant registry values (HKLM both views, loaded user hives)" },
    { "LIVE-PROG", "W27", "installed programs from the Uninstall keys" }, { "LIVE-ENV", "W01", "environment of the collector (administrator)" }, { "PARSE-EVTX", "W08", "every event of every copied .evtx as CSV, plus events-highlights.csv" }, { "MEM-RAM", "W03", "RAM image of the physical memory (WinPmem; kernel driver loaded briefly)" }, { "PARSE-ANTIFOR", "W08", "anti-forensics indicators" }, { "PARSE-PROGS", "W10", "executed-program analysis (installed versus portable)" }, { "REPORT-HTML", "W01", "HTML report to browse the collection (written into the archive)" }, { "PARSE-BKEYS", "W11", "Chromium saved-password keys exported with Windows DPAPI (report decrypts passwords with them)" }, { "PARSE-REG", "W07/W10", "registry hives as CSV: key subtrees with last-write times, UserAssist, BAM, ShimCache, Amcache" }, { "PARSE-PF", "W10", "Prefetch files as CSV (run count, last 8 run times, volumes, files loaded)" }, { "RAW-MFT", "W09/W21", "$MFT copy, mft.csv, bodyfile" }, { "RAW-USN", "W09", "USN change journal" } };
  for (size_t i = 0; i < sizeof live / sizeof live[0]; i++) fprintf(f, "%s\t%s\tlive-api\t-\t%s\n", live[i][0], live[i][1], live[i][2]);
  fclose(f);
}
