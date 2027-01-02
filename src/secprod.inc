/* secprod.inc - security products on this system: product name and version. Included by c0f.c after visib.inc.
 * Four ways to find one, so a product that is not in the list of known programs is found too:
 *   program    a running program of a known product, version from its file
 *   driver     a file system filter driver in the load-order groups "FSFilter Anti-Virus" and "FSFilter Activity Monitor" (every product that
 *              watches files needs one; works on Windows Server too), name and version from the driver file
 *   installed  an entry in the list of installed programs with a typical name
 *   registered Windows Security Center (Windows client only), added later by LIVE-DEF
 * Finding nothing does not prove that there is nothing. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"
typedef struct { char prod[160], ver[64], src[16], file[300], state[40]; } secp;
static secp SECP[96]; static int NSECP;
static void sec_add(const char *prod, const char *ver, const char *src, const char *file, const char *state) {
  for (int i = 0; i < NSECP; i++) if (!_stricmp(SECP[i].prod, prod) && !strcmp(SECP[i].src, src) && !_stricmp(SECP[i].file, file)) return;
  if (NSECP >= (int)(sizeof SECP / sizeof SECP[0])) return;
  secp *s = &SECP[NSECP++]; snprintf(s->prod, sizeof s->prod, "%s", prod[0] ? prod : "type unknown"); snprintf(s->ver, sizeof s->ver, "%s", ver[0] ? ver : "unknown"); snprintf(s->src, sizeof s->src, "%s", src); snprintf(s->file, sizeof s->file, "%s", file); snprintf(s->state, sizeof s->state, "%s", state); }
/* ProductName, FileDescription and version of a program file; empty when it has none */
static void file_ver(const char *path, char *prod, size_t pn, char *desc, size_t dn, char *ver, size_t vn) {
  typedef DWORD (WINAPI *gs_t)(LPCWSTR, LPDWORD); typedef BOOL (WINAPI *gi_t)(LPCWSTR, DWORD, DWORD, LPVOID); typedef BOOL (WINAPI *vq_t)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
  static gs_t gs; static gi_t gi; static vq_t vq; static int got; prod[0] = desc[0] = ver[0] = 0;
  if (!got) { got = 1; HMODULE m = LoadLibraryA("version.dll"); if (m) { gs = (gs_t)(void *)GetProcAddress(m, "GetFileVersionInfoSizeW"); gi = (gi_t)(void *)GetProcAddress(m, "GetFileVersionInfoW"); vq = (vq_t)(void *)GetProcAddress(m, "VerQueryValueW"); } }
  if (!gs || !gi || !vq || !path[0]) return;
  wchar_t w[PM]; u2wp(path, w, PM); DWORD h = 0, n = gs(w, &h); if (!n || n > (4u << 20)) return;
  BYTE *b = (BYTE *)malloc(n); if (!b) return;
  if (gi(w, 0, n, b)) { void *p = NULL; UINT l = 0;
    if (vq(b, L"\\", &p, &l) && l >= sizeof(VS_FIXEDFILEINFO)) { VS_FIXEDFILEINFO v; memcpy(&v, p, sizeof v); snprintf(ver, vn, "%u.%u.%u.%u", HIWORD(v.dwFileVersionMS), LOWORD(v.dwFileVersionMS), HIWORD(v.dwFileVersionLS), LOWORD(v.dwFileVersionLS)); if (!strcmp(ver, "0.0.0.0")) ver[0] = 0; }
    WORD lang[2] = { 0x0409, 1200 }; if (vq(b, L"\\VarFileInfo\\Translation", &p, &l) && l >= 4) memcpy(lang, p, 4);
    static const wchar_t *const k[2] = { L"ProductName", L"FileDescription" }; for (int i = 0; i < 2; i++) { wchar_t q[80]; _snwprintf(q, 80, L"\\StringFileInfo\\%04x%04x\\%ls", lang[0], lang[1], k[i]);
      if (vq(b, q, &p, &l) && l && p) { wchar_t t[200]; UINT c = l < 199 ? l : 199; memcpy(t, p, c * sizeof(wchar_t)); t[c] = 0; char *o = i ? desc : prod; w2u(t, o, (int)(i ? dn : pn)); one_line(o); size_t e = strlen(o); while (e && o[e - 1] == ' ') o[--e] = 0; } } }
  free(b); }
static const char *const SEC_EXE[][2] = {
  { "MsMpEng.exe", "Microsoft Defender" }, { "MsSense.exe", "Microsoft Defender for Endpoint" }, { "Sysmon.exe", "Microsoft Sysmon" }, { "Sysmon64.exe", "Microsoft Sysmon" }, { "CSFalconService.exe", "CrowdStrike Falcon" }, { "SentinelAgent.exe", "SentinelOne" }, { "cb.exe", "Carbon Black EDR" }, { "RepMgr.exe", "Carbon Black Cloud" },
  { "ccSvcHst.exe", "Symantec Endpoint Protection" }, { "cyserver.exe", "Palo Alto Cortex XDR" }, { "CyveraService.exe", "Palo Alto Cortex XDR" }, { "ekrn.exe", "ESET" }, { "avp.exe", "Kaspersky" }, { "klnagent.exe", "Kaspersky Security Center agent" }, { "SophosFileScanner.exe", "Sophos" }, { "SavService.exe", "Sophos Anti-Virus" }, { "SEDService.exe", "Sophos Endpoint Defense" },
  { "bdservicehost.exe", "Bitdefender" }, { "vsserv.exe", "Bitdefender" }, { "EPSecurityService.exe", "Bitdefender GravityZone" }, { "elastic-endpoint.exe", "Elastic Defend" }, { "TmListen.exe", "Trend Micro Apex One" }, { "Ntrtscan.exe", "Trend Micro Apex One" }, { "ds_agent.exe", "Trend Micro Deep Security" }, { "coreServiceShell.exe", "Trend Micro" },
  { "mfemms.exe", "Trellix / McAfee Endpoint Security" }, { "mfetp.exe", "Trellix / McAfee Endpoint Security" }, { "mcshield.exe", "Trellix / McAfee" }, { "masvc.exe", "Trellix / McAfee Agent" }, { "xagt.exe", "Trellix HX" }, { "FortiEDRCollectorService.exe", "Fortinet FortiEDR" }, { "FortiClient.exe", "Fortinet FortiClient" }, { "FCDBLog.exe", "Fortinet FortiClient" },
  { "minionhost.exe", "Cybereason" }, { "CrsSvc.exe", "Cybereason" }, { "CylanceSvc.exe", "BlackBerry Cylance" }, { "fshoster32.exe", "WithSecure / F-Secure" }, { "fsorsp64.exe", "WithSecure / F-Secure" }, { "AvastSvc.exe", "Avast" }, { "AVGSvc.exe", "AVG" }, { "avguard.exe", "Avira" }, { "MBAMService.exe", "Malwarebytes" }, { "WRSA.exe", "Webroot" }, { "PSANHost.exe", "Panda / WatchGuard" },
  { "cpda.exe", "Check Point Endpoint Security" }, { "HuntressAgent.exe", "Huntress" }, { "ir_agent.exe", "Rapid7 Insight Agent" }, { "threatlockerservice.exe", "ThreatLocker" }, { "NortonSecurity.exe", "Norton" }, { "TaniumClient.exe", "Tanium" }, { "QualysAgent.exe", "Qualys Cloud Agent" }, { "wazuh-agent.exe", "Wazuh agent" }, { "ossec-agent.exe", "Wazuh / OSSEC agent" }, { "osqueryd.exe", "osquery" }, { "Velociraptor.exe", "Velociraptor" },
  { "ZhuDongFangYu.exe", "360 Total Security" }, { "HipsDaemon.exe", "Huorong" }, { "QQPCRTP.exe", "Tencent PC Manager" }, { "Smadav.exe", "Smadav" }, { "SmadavProtect64.exe", "Smadav" }, { "K7TSecurity.exe", "K7 Security" } };
static void sec_programs(void) {
  typedef BOOL (WINAPI *qf_t)(HANDLE, DWORD, LPWSTR, PDWORD); qf_t q = (qf_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryFullProcessImageNameW");
  HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (h == INVALID_HANDLE_VALUE) return;
  PROCESSENTRY32W pe; pe.dwSize = sizeof pe; if (Process32FirstW(h, &pe)) do { char e[300]; w2u(pe.szExeFile, e, sizeof e);
      for (size_t i = 0; i < sizeof SEC_EXE / sizeof SEC_EXE[0]; i++) if (!_stricmp(e, SEC_EXE[i][0])) { char path[PM] = "", pr[160], ds[160], vr[64];
        HANDLE p = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pe.th32ProcessID); if (p) { wchar_t wp[PM]; DWORD l = PM; if (q && q(p, 0, wp, &l)) w2u(wp, path, sizeof path); CloseHandle(p); }
        file_ver(path, pr, sizeof pr, ds, sizeof ds, vr, sizeof vr); sec_add(SEC_EXE[i][1], vr, "program", path[0] ? path : e, "running"); break; } } while (Process32NextW(h, &pe));
  CloseHandle(h); }
static int reg_text(HKEY k, const wchar_t *name, char *o, size_t n) { wchar_t v[PM]; DWORD sz = sizeof v - 2, ty = 0; o[0] = 0; if (RegQueryValueExW(k, name, NULL, &ty, (BYTE *)v, &sz) != ERROR_SUCCESS || (ty != REG_SZ && ty != REG_EXPAND_SZ)) return 0; v[sz / 2] = 0; w2u(v, o, (int)n); return o[0] != 0; }
/* ImagePath of a driver: \SystemRoot\..., system32\..., \??\C:\... or nothing (then drivers\<name>.sys) */
static void drv_path(const char *img, const char *svc, char *o, size_t n) {
  char win[PM]; wchar_t w[PM]; if (!GetSystemWindowsDirectoryW(w, PM)) wcscpy(w, L"C:\\Windows"); w2u(w, win, sizeof win);
  if (!img[0]) snprintf(o, n, "%s\\System32\\drivers\\%s.sys", win, svc); else if (!_strnicmp(img, "\\SystemRoot\\", 12)) snprintf(o, n, "%s\\%s", win, img + 12); else if (!strncmp(img, "\\??\\", 4)) snprintf(o, n, "%s", img + 4);
  else if (!_strnicmp(img, "system32\\", 9)) snprintf(o, n, "%s\\%s", win, img); else if (img[0] == '%') { wchar_t a[PM], b[PM]; u2w(img, a, PM); DWORD k = ExpandEnvironmentStringsW(a, b, PM); if (k && k <= PM) w2u(b, o, (int)n); else snprintf(o, n, "%s", img); } else snprintf(o, n, "%s", img); }
static void sec_drivers(void) {
  HKEY r; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ | KEY_WOW64_64KEY, &r) != ERROR_SUCCESS) return;
  for (DWORD i = 0; ; i++) { wchar_t nm[300]; DWORD l = 300; LONG e = RegEnumKeyExW(r, i, nm, &l, NULL, NULL, NULL, NULL); if (e == ERROR_NO_MORE_ITEMS) break; if (e != ERROR_SUCCESS) continue;
    HKEY k; if (RegOpenKeyExW(r, nm, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) continue;
    char grp[200], img[PM], svc[300], path[PM], pr[160], ds[160], vr[64], st[40]; DWORD start = 9, sz = sizeof start; 
    if (reg_text(k, L"Group", grp, sizeof grp) && (!_strnicmp(grp, "FSFilter Anti-Virus", 19) || !_strnicmp(grp, "FSFilter Activity Monitor", 25))) {
      reg_text(k, L"ImagePath", img, sizeof img); w2u(nm, svc, sizeof svc); drv_path(img, svc, path, sizeof path); file_ver(path, pr, sizeof pr, ds, sizeof ds, vr, sizeof vr); RegQueryValueExW(k, L"Start", NULL, NULL, (BYTE *)&start, &sz);
      snprintf(st, sizeof st, "driver, start: %s", start == 0 ? "boot" : start == 1 ? "system" : start == 2 ? "automatic" : start == 3 ? "on demand" : start == 4 ? "disabled" : "unknown");
      char name[200]; if (!_stricmp(svc, "WdFilter")) strcpy(name, "Microsoft Defender"); else if (!_stricmp(svc, "MsSecFlt")) strcpy(name, "Microsoft Security Events (part of Windows)"); else if (!_stricmp(svc, "SysmonDrv")) strcpy(name, "Microsoft Sysmon");
      else if (!_strnicmp(pr, "Microsoft", 9) && strstr(pr, "Windows")) snprintf(name, sizeof name, "%s (part of Windows)", ds[0] ? ds : svc);
      else if (pr[0]) snprintf(name, sizeof name, "%s", pr); else snprintf(name, sizeof name, "%s (type unknown)", ds[0] ? ds : svc);
      sec_add(name, vr, "driver", path, st); }
    RegCloseKey(k); }
  RegCloseKey(r); }
static void sec_installed(void) {
  static const char *const kw[] = { "antivirus", "anti-virus", "antimalware", "anti-malware", "endpoint", "internet security", "total security", " xdr", " edr", "falcon", "sentinel agent", "sentinelone", "cortex", "trellix", "mcafee", "crowdstrike", "carbon black", "sophos", "kaspersky", "eset ", "bitdefender", "symantec", "trend micro", "forticlient", "malwarebytes", "cylance", "cybereason", "f-secure", "withsecure", "avast", "avira", "norton", "webroot", "wazuh", "sysmon", "threatlocker", "huntress", "smadav" };
  for (int v = 0; v < (IS64 ? 2 : 1); v++) { REGSAM view = v ? KEY_WOW64_32KEY : KEY_WOW64_64KEY; HKEY r; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0, KEY_READ | view, &r) != ERROR_SUCCESS) continue;
    for (DWORD i = 0; ; i++) { wchar_t nm[300]; DWORD l = 300; LONG e = RegEnumKeyExW(r, i, nm, &l, NULL, NULL, NULL, NULL); if (e == ERROR_NO_MORE_ITEMS) break; if (e != ERROR_SUCCESS) continue;
      HKEY k; if (RegOpenKeyExW(r, nm, 0, KEY_READ | view, &k) != ERROR_SUCCESS) continue;
      char dn[200], low[200], vr[64]; if (reg_text(k, L"DisplayName", dn, sizeof dn)) { snprintf(low, sizeof low, "%s", dn); for (char *q = low; *q; q++) *q = (char)tolower((unsigned char)*q);
        for (size_t j = 0; j < sizeof kw / sizeof kw[0]; j++) if (strstr(low, kw[j])) { reg_text(k, L"DisplayVersion", vr, sizeof vr); one_line(dn); one_line(vr); sec_add(dn, vr, "installed", "list of installed programs", "installed"); break; } }
      RegCloseKey(k); }
    RegCloseKey(r); } }
static void sec_log(int from) { for (int i = from; i < NSECP; i++) logf_("SECURITY PRODUCT %s | version %s | %s | found by: %s | %s", SECP[i].prod, SECP[i].ver, SECP[i].state, SECP[i].src, SECP[i].file); }
/* the names for one line on the screen: running programs first, every name once; parts of Windows are left out */
static void sec_names(char *o, size_t n, int with_ver) {
  o[0] = 0; for (int pass = 0; pass < 2; pass++) for (int i = 0; i < NSECP; i++) { if ((pass == 0) != !strcmp(SECP[i].src, "program") || strstr(SECP[i].prod, "(part of Windows)")) continue;
      if (strstr(o, SECP[i].prod)) continue;
      size_t k = strlen(o); if (k + 260 > n) return; if (with_ver) snprintf(o + k, n - k, "%s%s version %s", k ? ", " : "", SECP[i].prod, SECP[i].ver); else snprintf(o + k, n - k, "%s%s", k ? ", " : "", SECP[i].prod); } }
static void sec_detect(void) {
  char l[1400]; NSECP = 0; sec_programs(); sec_drivers(); sec_installed(); sec_log(0); sec_names(l, sizeof l, 1);
  if (l[0]) say("Security products found%s: %s", IMG ? " on this computer (not in the image)" : "", l); else say("No known security product found (this does not prove that there is none)"); }
/* Does C0F know where this product keeps its own logs, reports or quarantine, and were files found there? The raw copy list (RAW-AV, RAW-DEFENDER) is
 * made before the live data, so it can be asked. Product name (part of it) -> folder name in the path. */
static const char *const SEC_DIR[][2] = { { "defender", "\\windows defender\\" }, { "defender", "\\microsoft antimalware\\" }, { "crowdstrike", "\\crowdstrike\\" }, { "falcon", "\\crowdstrike\\" }, { "sentinel", "\\sentinel\\" }, { "symantec", "\\symantec\\" }, { "cortex", "\\cyvera\\" }, { "cortex", "\\paloaltonetworks\\" }, { "globalprotect", "\\globalprotect\\" },
  { "eset", "\\eset\\" }, { "kaspersky", "\\kaspersky" }, { "sophos", "\\sophos\\" }, { "bitdefender", "\\bitdefender" }, { "elastic", "\\elastic\\" }, { "trend micro", "\\trend micro\\" }, { "trellix", "\\mcafee\\" }, { "mcafee", "\\mcafee\\" }, { "cybereason", "\\crs1\\" }, { "cybereason", "\\apv2\\" }, { "cybereason", "\\crb1\\" }, { "cylance", "\\cylance\\" },
  { "f-secure", "\\f-secure\\" }, { "withsecure", "\\f-secure\\" }, { "avast", "\\avast software\\" }, { "avg", "\\avg\\" }, { "avira", "\\avira\\" }, { "malwarebytes", "\\malwarebytes\\" }, { "webroot", "\\wrdata\\" }, { "vipre", "\\vipre" }, { "hitmanpro", "\\hitmanpro" }, { "emsisoft", "\\emsisoft\\" }, { "totalav", "\\totalav\\" }, { "superantispyware", "\\superantispyware\\" }, { "roguekiller", "\\roguekiller\\" } };
#define NSECDIR (sizeof SEC_DIR / sizeof SEC_DIR[0])
static int SEC_HITS[NSECDIR], SEC_HAVE, SEC_NOLOG; static char SEC_NOL[400];
static void lowcase(char *s) { for (; *s; s++) *s = (char)tolower((unsigned char)*s); }
static void sec_lists(void) {
  static const char *const l[] = { "RAW-AV", "RAW-DEFENDER" }; static char line[4 * PM]; if (SEC_HAVE) return;
  for (int i = 0; i < 2; i++) { char p[PM]; snprintf(p, sizeof p, "%s\\raw\\lists\\%s.txt", WORK, l[i]); FILE *f = fopen_u(p, L"rb"); if (!f) continue; SEC_HAVE = 1; while (fgets(line, sizeof line, f)) { lowcase(line); for (size_t k = 0; k < NSECDIR; k++) if (strstr(line, SEC_DIR[k][1])) SEC_HITS[k]++; } fclose(f); } }
/* number of files found; -1 = C0F knows no log folder of this product, -2 = part of Windows or a tool that writes to the event log */
static int sec_logs(const char *prod) {
  char lo[160]; int n = 0, known = 0; snprintf(lo, sizeof lo, "%s", prod); lowcase(lo); if (strstr(lo, "(part of windows)") || strstr(lo, "sysmon")) return -2;
  for (size_t k = 0; k < NSECDIR; k++) if (strstr(lo, SEC_DIR[k][0])) { known = 1; n += SEC_HITS[k]; }
  return known ? n : -1; }
static void sec_write(void) {
  FILE *f = csvopen("security-products.csv", "product,version,state,found_by,file,own_log_files"); if (!f) return; sec_lists(); SEC_NOLOG = 0; SEC_NOL[0] = 0;
  for (int i = 0; i < NSECP; i++) { csvq(f, SECP[i].prod); fputc(',', f); csvq(f, SECP[i].ver); fputc(',', f); csvq(f, SECP[i].state); fprintf(f, ",%s,", SECP[i].src); csvq(f, SECP[i].file); int n = sec_logs(SECP[i].prod);
    if (n > 0) fprintf(f, ",%d files listed for the copy\n", n); else if (n == -2) fputs(",in the event logs\n", f); else { fputs(n ? ",no log folder known to C0F: look in the folders of this product\n" : ",none found in the known folders\n", f); if (!strstr(SEC_NOL, SECP[i].prod)) { size_t k = strlen(SEC_NOL); if (k + 180 < sizeof SEC_NOL) snprintf(SEC_NOL + k, sizeof SEC_NOL - k, "%s%s", k ? ", " : "", SECP[i].prod); SEC_NOLOG++; } } }
  fclose(f); }
static void live_security(void) {
  sec_write(); char d[640]; snprintf(d, sizeof d, "security-products.csv, %d entries (programs, filter drivers, installed programs)", NSECP); if (SEC_NOLOG) { size_t k = strlen(d); snprintf(d + k, sizeof d - k, "; no own log files found for: %s", SEC_NOL); }
  item("LIVE-SEC", "security products with version (antivirus, EDR)", NSECP ? "OK" : "EMPTY", NSECP ? d : "no known security product found (this does not prove that there is none)"); }
/* Windows Security Center names, written by LIVE-DEF */
static void sec_registered(void) {
  char p[PM], line[4096], nm[200], ex[600]; snprintf(p, sizeof p, "%s\\live\\antivirus-products.csv", WORK); FILE *f = fopen_u(p, L"rb"); if (!f) return; int from = NSECP; if (!fgets(line, sizeof line, f)) { fclose(f); return; }
  while (fgets(line, sizeof line, f)) { if (!csv_field(line, 0, nm, sizeof nm) || !nm[0]) continue; ex[0] = 0; csv_field(line, 3, ex, sizeof ex); char pr[160], ds[160], vr[64]; wchar_t a[PM], b[PM]; u2w(ex, a, PM); DWORD k = ExpandEnvironmentStringsW(a, b, PM); if (k && k <= PM) w2u(b, ex, sizeof ex); file_ver(ex, pr, sizeof pr, ds, sizeof ds, vr, sizeof vr); sec_add(nm, vr, "registered", ex[0] ? ex : "Windows Security Center", "registered in Windows Security Center"); }
  fclose(f); if (NSECP > from) { sec_log(from); sec_write(); } }
#pragma GCC diagnostic pop
