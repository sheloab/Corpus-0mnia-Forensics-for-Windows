/* live2.inc - more live data, all through documented Windows APIs, written as CSV. Included by c0f.c. */
#include <lm.h>

/* ---------------------------------------------------------------- registry */
static void reg_data(DWORD type, const BYTE *d, DWORD n, char *o, size_t on) {
  o[0] = 0;
  if ((type == REG_SZ || type == REG_EXPAND_SZ) && n >= 2) { wchar_t t[2048]; DWORD m = n / 2 < 2047 ? n / 2 : 2047; memcpy(t, d, m * 2); t[m] = 0; w2u(t, o, (int)on); }
  else if (type == REG_DWORD && n >= 4) { DWORD v; memcpy(&v, d, 4); snprintf(o, on, "%lu", (unsigned long)v); }
  else if (type == REG_QWORD && n >= 8) { unsigned long long v; memcpy(&v, d, 8); snprintf(o, on, "%llu", v); }
  else if (type == REG_MULTI_SZ && n >= 2) { wchar_t t[2048]; DWORD m = n / 2 < 2047 ? n / 2 : 2047; memcpy(t, d, m * 2); t[m] = 0; wchar_t *p = t; char one[512]; size_t used = 0;
    while (*p && used + 4 < on) { w2u(p, one, sizeof one); used += (size_t)snprintf(o + used, on - used, "%s%s", used ? " | " : "", one); p += wcslen(p) + 1; } }
  else { size_t used = 0; for (DWORD i = 0; i < n && i < 64 && used + 4 < on; i++) used += (size_t)snprintf(o + used, on - used, "%02x", d[i]); if (n > 64) snprintf(o + used, on - used, "...(%lu bytes)", (unsigned long)n); }
}
static int reg_dump(FILE *f, HKEY root, const char *rootname, const char *path, REGSAM view, int depth) {
  wchar_t wp[1040]; u2w(path, wp, 1040); HKEY k; int rows = 0; if (RegOpenKeyExW(root, wp, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return 0;
  DWORD nsub = 0, maxsub = 0, nval = 0, maxname = 0, maxdata = 0; RegQueryInfoKeyW(k, NULL, NULL, NULL, &nsub, &maxsub, NULL, &nval, &maxname, &maxdata, NULL, NULL);
  if (maxdata > 65536) maxdata = 65536;
  wchar_t *wn = (wchar_t *)malloc((maxname + 2) * sizeof(wchar_t)); BYTE *dt = (BYTE *)malloc(maxdata + 8); char nm[1040], da[4096];
  for (DWORD i = 0; wn && dt && i < nval; i++) { DWORD nl = maxname + 1, dl = maxdata, ty = 0; LONG r = RegEnumValueW(k, i, wn, &nl, NULL, &ty, dt, &dl); if (r != ERROR_SUCCESS && r != ERROR_MORE_DATA) continue;
    w2u(wn, nm, sizeof nm); reg_data(ty, dt, dl, da, sizeof da);
    fprintf(f, "%s,%s,", rootname, view == KEY_WOW64_32KEY ? "32" : "64"); csvq(f, path); fputc(',', f); csvq(f, nm[0] ? nm : "(Default)"); fprintf(f, ",%lu,", (unsigned long)ty); csvq(f, da); fputc('\n', f); rows++; }
  free(wn); free(dt);
  if (depth > 0) for (DWORD i = 0; i < nsub; i++) { wchar_t sn[512]; DWORD sl = 512; if (RegEnumKeyExW(k, i, sn, &sl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) continue;
    char s8[1040], sub[2200]; w2u(sn, s8, sizeof s8); snprintf(sub, sizeof sub, "%s\\%s", path, s8); rows += reg_dump(f, root, rootname, sub, view, depth - 1); }
  RegCloseKey(k); return rows;
}
typedef struct { const char *path; int depth, both; } rk;
static const rk HKLM_KEYS[] = {
  { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce", 0, 1 },
  { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", 0, 0 },
  { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, 0 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, 1 },
  { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options", 1, 1 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit", 1, 0 },
  { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 1, 0 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles", 1, 0 }, { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost", 0, 0 },
  { "SOFTWARE\\Microsoft\\Active Setup\\Installed Components", 1, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects", 1, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellExecuteHooks", 0, 1 },
  { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad", 0, 1 }, { "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", 1, 0 },
  { "SOFTWARE\\Microsoft\\Windows Defender", 0, 0 }, { "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions", 2, 0 }, { "SOFTWARE\\Policies\\Microsoft\\Windows Defender", 3, 0 }, { "SOFTWARE\\Policies\\Microsoft\\Windows", 2, 0 },
  { "SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\Lsa", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders", 0, 0 },
  { "SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors", 1, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\SafeBoot", 1, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\Terminal Server", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\ComputerName", 1, 0 },
  { "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\FileSystem", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\CrashControl", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", 1, 0 },
  { "SYSTEM\\CurrentControlSet\\Services\\PortProxy", 3, 0 }, { "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy", 2, 0 }, { "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", 1, 0 },
  { "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Shares", 0, 0 }, { "SYSTEM\\CurrentControlSet\\Services\\W32Time", 2, 0 }, { "SYSTEM\\MountedDevices", 0, 0 }, { "SYSTEM\\Select", 0, 0 },
  { "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", 3, 0 }, { "SYSTEM\\CurrentControlSet\\Enum\\USB", 3, 0 }, { "SYSTEM\\CurrentControlSet\\Control\\ProductOptions", 0, 0 },
};
static const rk HKU_KEYS[] = {
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0, 0 }, { "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, 0 },
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 0, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", 0, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU", 0, 0 },
  { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", 2, 0 }, { "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", 0, 0 },
  { "Software\\Microsoft\\Terminal Server Client\\Servers", 2, 0 }, { "Software\\Microsoft\\Terminal Server Client\\Default", 0, 0 }, { "Software\\Microsoft\\Command Processor", 0, 0 },
  { "Software\\Classes\\ms-settings\\shell\\open\\command", 2, 0 }, { "Software\\Classes\\mscfile\\shell\\open\\command", 2, 0 }, { "Environment", 0, 0 },
};
static int hku_sids(wchar_t sid[][200], int max) {          /* loaded user hives (not the _Classes copies) */
  HKEY k; int n = 0; if (RegOpenKeyExW(HKEY_USERS, NULL, 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
  for (DWORD i = 0; n < max; i++) { wchar_t nm[200]; DWORD l = 200; if (RegEnumKeyExW(k, i, nm, &l, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
    if (l > 8 && wcsstr(nm, L"_Classes")) { continue; }
    if (!wcsncmp(nm, L"S-1-5-", 6) || !wcscmp(nm, L".DEFAULT")) { wcscpy(sid[n++], nm); } }
  RegCloseKey(k); return n;
}
static void live_registry(void) {
  FILE *f = csvopen("registry-live.csv", "root,view,key,value_name,type,data"); if (!f) { item("LIVE-REG", "autostart and security registry values", "FAILED", "cannot write"); return; }
  int rows = 0; for (size_t i = 0; i < sizeof HKLM_KEYS / sizeof HKLM_KEYS[0]; i++) { rows += reg_dump(f, HKEY_LOCAL_MACHINE, "HKLM", HKLM_KEYS[i].path, KEY_WOW64_64KEY, HKLM_KEYS[i].depth);
    if (HKLM_KEYS[i].both && IS64) rows += reg_dump(f, HKEY_LOCAL_MACHINE, "HKLM", HKLM_KEYS[i].path, KEY_WOW64_32KEY, HKLM_KEYS[i].depth); }
  static wchar_t sid[64][200]; int ns = hku_sids(sid, 64);
  for (int s = 0; s < ns; s++) { char s8[200], rn[260]; w2u(sid[s], s8, sizeof s8); snprintf(rn, sizeof rn, "HKU\\%s", s8);
    for (size_t i = 0; i < sizeof HKU_KEYS / sizeof HKU_KEYS[0]; i++) {
      { char key[1300]; snprintf(key, sizeof key, "%s\\%s", s8, HKU_KEYS[i].path); rows += reg_dump(f, HKEY_USERS, rn, key, 0, HKU_KEYS[i].depth); } } }
  fclose(f); char d[140]; snprintf(d, sizeof d, "registry-live.csv, %d values; %d loaded user hive(s); users that are not logged in are covered by the raw NTUSER.DAT copies", rows, ns);
  item("LIVE-REG", "autostart and security-relevant registry values", rows ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- installed programs */
static int prog_scan(FILE *f, HKEY root, const char *src, const char *path, REGSAM view) {
  wchar_t wp[1040]; u2w(path, wp, 1040); HKEY k; int n = 0; if (RegOpenKeyExW(root, wp, 0, KEY_READ | view, &k) != ERROR_SUCCESS) return 0;
  for (DWORD i = 0;; i++) { wchar_t sn[512]; DWORD sl = 512; if (RegEnumKeyExW(k, i, sn, &sl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
    HKEY s; if (RegOpenKeyExW(k, sn, 0, KEY_READ | view, &s) != ERROR_SUCCESS) continue; static const wchar_t *vn[] = { L"DisplayName", L"DisplayVersion", L"Publisher", L"InstallDate", L"InstallLocation", L"UninstallString" }; char v[6][1024]; int have = 0;
    for (int j = 0; j < 6; j++) { v[j][0] = 0; wchar_t b[1024]; DWORD sz = sizeof b - 2, ty = 0; if (RegQueryValueExW(s, vn[j], NULL, &ty, (BYTE *)b, &sz) == ERROR_SUCCESS && (ty == REG_SZ || ty == REG_EXPAND_SZ)) { b[sz / 2 < 1023 ? sz / 2 : 1023] = 0; w2u(b, v[j], sizeof v[j]); if (j == 0 || j == 5) have = 1; } }
    RegCloseKey(s); if (!have) continue; char k8[600]; w2u(sn, k8, sizeof k8);
    csvq(f, src); fputc(',', f); csvq(f, k8); for (int j = 0; j < 6; j++) { fputc(',', f); csvq(f, v[j]); } fputc('\n', f); n++; }
  RegCloseKey(k); return n;
}
static void live_programs(void) {
  FILE *f = csvopen("installed-programs.csv", "source,key,display_name,version,publisher,install_date,install_location,uninstall_string"); if (!f) { item("LIVE-PROG", "installed programs", "FAILED", "cannot write"); return; }
  const char *u = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"; int n = prog_scan(f, HKEY_LOCAL_MACHINE, "HKLM", u, KEY_WOW64_64KEY);
  if (IS64) n += prog_scan(f, HKEY_LOCAL_MACHINE, "HKLM-32bit", u, KEY_WOW64_32KEY);
  static wchar_t sid[64][200]; int ns = hku_sids(sid, 64); for (int s = 0; s < ns; s++) { char s8[200], rn[260], p[600]; w2u(sid[s], s8, sizeof s8); snprintf(rn, sizeof rn, "HKU\\%s", s8); snprintf(p, sizeof p, "%s\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", s8); n += prog_scan(f, HKEY_USERS, rn, p, 0); }
  fclose(f); char d[80]; snprintf(d, sizeof d, "installed-programs.csv, %d entries", n); item("LIVE-PROG", "installed programs (Uninstall keys)", n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- accounts, groups, shares, sessions */
static void ft_str(const FILETIME *ft, char *o, size_t n);
typedef struct { char name[200], sid[200], last[40], pwset[40], priv[16]; int enabled, locked; unsigned long logons, bad; } acct;
static void sid_text(PSID s, char *o, size_t n) { LPWSTR w = NULL; o[0] = 0; if (ConvertSidToStringSidW(s, &w)) { w2u(w, o, (int)n); LocalFree(w); } }
static acct *ACC; static int NACC; static DWORD LOCK_SEC = 0xFFFFFFFFu; static int IS_DC;   /* also used by accounts.inc */
static void live_accounts(void) {
  HMODULE m = LoadLibraryA("netapi32.dll"); if (!m) { item("LIVE-ACC", "local accounts and groups", "FAILED", "netapi32 missing"); return; }
  typedef NET_API_STATUS (WINAPI *ue_t)(LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD); typedef NET_API_STATUS (WINAPI *fr_t)(LPVOID);
  typedef NET_API_STATUS (WINAPI *ge_t)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, PDWORD_PTR); typedef NET_API_STATUS (WINAPI *gm_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, PDWORD_PTR);
  ue_t ue = (ue_t)(void *)GetProcAddress(m, "NetUserEnum"); fr_t fr = (fr_t)(void *)GetProcAddress(m, "NetApiBufferFree"); ge_t ge = (ge_t)(void *)GetProcAddress(m, "NetLocalGroupEnum"); gm_t gm = (gm_t)(void *)GetProcAddress(m, "NetLocalGroupGetMembers");
  FILE *f = csvopen("accounts.csv", "name,enabled,privilege,password_age_days,last_logon,logon_count,bad_password_count,full_name,comment,flags,password_last_set_utc,locked,sid"); int nu = 0;
  { typedef NET_API_STATUS (WINAPI *mg_t)(LPCWSTR, DWORD, LPBYTE *); mg_t mg = (mg_t)(void *)GetProcAddress(m, "NetUserModalsGet"); LPBYTE b = NULL; if (mg && fr && mg(NULL, 3, &b) == NERR_Success && b) { LOCK_SEC = ((USER_MODALS_INFO_3 *)b)->usrmod3_lockout_duration; fr(b); }
    typedef NET_API_STATUS (WINAPI *sg_t)(LPWSTR, DWORD, LPBYTE *); sg_t sg = (sg_t)(void *)GetProcAddress(m, "NetServerGetInfo"); b = NULL; if (sg && fr && sg(NULL, 101, &b) == NERR_Success && b) { IS_DC = (((SERVER_INFO_101 *)b)->sv101_type & (SV_TYPE_DOMAIN_CTRL | SV_TYPE_DOMAIN_BAKCTRL)) != 0; fr(b); } }
  FILETIME nf; GetSystemTimeAsFileTime(&nf); uint64_t now = ((uint64_t)nf.dwHighDateTime << 32) | nf.dwLowDateTime;
  if (f && ue && fr) { LPBYTE b = NULL; DWORD er = 0, tot = 0, resume = 0; if (ue(NULL, 2, 0, &b, MAX_PREFERRED_LENGTH, &er, &tot, &resume) == NERR_Success && b) { USER_INFO_2 *u = (USER_INFO_2 *)b; static const char *pr[] = { "guest", "user", "administrator" }; ACC = (acct *)calloc(er ? er : 1, sizeof *ACC);
      for (DWORD i = 0; i < er; i++, nu++) { char a[400], fn[400], cm[600], ll[40] = ""; w2u(u[i].usri2_name, a, sizeof a); w2u(u[i].usri2_full_name ? u[i].usri2_full_name : L"", fn, sizeof fn); w2u(u[i].usri2_comment ? u[i].usri2_comment : L"", cm, sizeof cm);
        if (u[i].usri2_last_logon) { time_t t = (time_t)u[i].usri2_last_logon; struct tm *g = gmtime(&t); if (g) strftime(ll, sizeof ll, "%Y-%m-%dT%H:%M:%SZ", g); }
        csvq(f, a); fprintf(f, ",%s,%s,%lu,%s,%lu,%lu,", (u[i].usri2_flags & UF_ACCOUNTDISABLE) ? "no" : "yes", u[i].usri2_priv < 3 ? pr[u[i].usri2_priv] : "?", (unsigned long)(u[i].usri2_password_age / 86400), ll, (unsigned long)u[i].usri2_num_logons, (unsigned long)u[i].usri2_bad_pw_count);
        csvq(f, fn); fputc(',', f); csvq(f, cm); char ps[40] = "", sd[200] = ""; int lk = (u[i].usri2_flags & UF_LOCKOUT) != 0;
        if (u[i].usri2_password_age) { uint64_t t = now - (uint64_t)u[i].usri2_password_age * 10000000ULL; FILETIME pf; pf.dwLowDateTime = (DWORD)t; pf.dwHighDateTime = (DWORD)(t >> 32); ft_str(&pf, ps, sizeof ps); if (t < 116444736000000000ULL + 86400ULL * 10000000ULL * 365) ps[0] = 0; }   /* an age back to 1970 or before = never set */
        { BYTE sb[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sb, dl = 256; wchar_t dom[256]; SID_NAME_USE us; if (LookupAccountNameW(NULL, u[i].usri2_name, (PSID)sb, &sl, dom, &dl, &us) && us == SidTypeUser) { LPWSTR sw = NULL; if (ConvertSidToStringSidW((PSID)sb, &sw)) { w2u(sw, sd, sizeof sd); LocalFree(sw); } } }
        fprintf(f, ",0x%lx,%s,%s,%s\n", (unsigned long)u[i].usri2_flags, ps, lk ? "yes" : "no", sd);
        if (ACC) { acct *c = &ACC[NACC++]; snprintf(c->name, sizeof c->name, "%s", a); snprintf(c->sid, sizeof c->sid, "%s", sd); snprintf(c->last, sizeof c->last, "%s", ll); snprintf(c->pwset, sizeof c->pwset, "%s", ps); snprintf(c->priv, sizeof c->priv, "%s", u[i].usri2_priv < 3 ? pr[u[i].usri2_priv] : "?"); c->enabled = !(u[i].usri2_flags & UF_ACCOUNTDISABLE); c->locked = lk; c->logons = u[i].usri2_num_logons; c->bad = u[i].usri2_bad_pw_count; } } fr(b); } }
  if (f) fclose(f);
  FILE *g = csvopen("group-members.csv", "group,member,member_kind,member_sid,group_sid"); int ng = 0, nm = 0;
  if (g && ge && gm && fr) { LPBYTE b = NULL; DWORD er = 0, tot = 0; DWORD_PTR res = 0; if (ge(NULL, 0, &b, MAX_PREFERRED_LENGTH, &er, &tot, &res) == NERR_Success && b) { LOCALGROUP_INFO_0 *gi = (LOCALGROUP_INFO_0 *)b;
      for (DWORD i = 0; i < er; i++, ng++) { char gn[300]; w2u(gi[i].lgrpi0_name, gn, sizeof gn); LPBYTE mb = NULL; DWORD me = 0, mt = 0; DWORD_PTR mr = 0;
        char gs[200] = ""; { BYTE sb[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sb, dl = 256; wchar_t dom[256]; SID_NAME_USE us; if (LookupAccountNameW(NULL, gi[i].lgrpi0_name, (PSID)sb, &sl, dom, &dl, &us)) sid_text((PSID)sb, gs, sizeof gs); }
        static const char *const kd[] = { "", "user", "group", "domain", "alias", "well-known group", "deleted account", "invalid", "unknown (account not found)", "computer", "label" };
        if (gm(NULL, gi[i].lgrpi0_name, 2, &mb, MAX_PREFERRED_LENGTH, &me, &mt, &mr) == NERR_Success && mb) { LOCALGROUP_MEMBERS_INFO_2 *mi = (LOCALGROUP_MEMBERS_INFO_2 *)mb; for (DWORD j = 0; j < me; j++, nm++) { char mn[900], ms[200] = ""; w2u(mi[j].lgrmi2_domainandname ? mi[j].lgrmi2_domainandname : L"", mn, sizeof mn); if (mi[j].lgrmi2_sid) sid_text(mi[j].lgrmi2_sid, ms, sizeof ms);
            csvq(g, gn); fputc(',', g); csvq(g, mn[0] ? mn : ms); fprintf(g, ",%s,%s,%s\n", (unsigned)mi[j].lgrmi2_sidusage < 11 ? kd[mi[j].lgrmi2_sidusage] : "?", ms, gs); } fr(mb); } }
      fr(b); } }
  if (g) { fclose(g); }
  FreeLibrary(m);
  char d[120]; snprintf(d, sizeof d, "accounts.csv %d users; group-members.csv %d groups, %d memberships", nu, ng, nm); item("LIVE-ACC", "local accounts, groups and group members", nu ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- extra network tables */
/* IPv6 neighbours (arp.csv) and routes (routes.csv): the same files and columns as IPv4; the route mask column holds "/prefix".
 * GetIpNetTable2 and GetIpForwardTable2 need Windows Vista or later: loaded at run time, reported as not available otherwise. */
typedef DWORD (WINAPI *gn2_t)(USHORT, iphlp_ipnet_table2 **);
typedef DWORD (WINAPI *gf2_t)(USHORT, iphlp_fwd_table2 **);
typedef void (WINAPI *fm2_t)(PVOID);
static const char *nud_state[] = { "unreachable", "incomplete", "probe", "delay", "stale", "reachable", "permanent" };
/* a link-local address (fe80::/10) gets its interface number as the zone; other addresses get none */
static void ip6_zone(const BYTE *a, DWORD ifidx, char *o, size_t cap) { ip6(a, (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) ? ifidx : 0, o, cap); }
static int arp_rows2(FILE *f, HMODULE m, int v6, DWORD *err, int *missing) {
  gn2_t gn2 = (gn2_t)(void *)GetProcAddress(m, "GetIpNetTable2"); fm2_t fm = (fm2_t)(void *)GetProcAddress(m, "FreeMibTable");
  iphlp_ipnet_table2 *t = NULL; int n = 0; char a[64], mac[64];
  *missing = !gn2 || !fm; *err = 0; if (*missing) return 0;
  *err = gn2(v6 ? 23 : 2, &t); if (*err != NO_ERROR || !t) { if (t) fm(t); return 0; }
  iphlp_ipnet_row2 *rows = (iphlp_ipnet_row2 *)((BYTE *)t + offsetof(iphlp_ipnet_table2, Table));
  for (DWORD i = 0; i < t->NumEntries; i++) {
    iphlp_ipnet_row2 *r = rows + i; const BYTE *ad = (const BYTE *)&r->Address;
    if (ad[0] != (v6 ? 23 : 2) || ad[1] != 0) continue;          /* AF_INET6 or AF_INET */
    if (v6) ip6_zone(ad + 8, r->InterfaceIndex, a, sizeof a); else { DWORD v4; memcpy(&v4, ad + 4, 4); ip4(v4, a); }
    mac[0] = 0; for (DWORD j = 0; j < r->PhysicalAddressLength && j < 8; j++) snprintf(mac + strlen(mac), sizeof mac - strlen(mac), "%s%02x", j ? ":" : "", r->PhysicalAddress[j]);
    const char *st = r->State < 7 ? nud_state[r->State] : "?"; char in[700]; fprintf(f, "%s,%s,%s,%lu,%s,", a, mac, v6 ? st : r->State == 6 ? "static" : "dynamic", (unsigned long)r->InterfaceIndex, st); csvq(f, if_name(r->InterfaceIndex, v6, in, sizeof in)); fputc('\n', f); n++;
  }
  fm(t); return n;
}
static int ip6_route_rows(FILE *f, HMODULE m, DWORD *err, int *missing) {
  gf2_t gf2 = (gf2_t)(void *)GetProcAddress(m, "GetIpForwardTable2"); fm2_t fm = (fm2_t)(void *)GetProcAddress(m, "FreeMibTable");
  iphlp_fwd_table2 *t = NULL; int n = 0; char da[64], na[64], ml[16];
  *missing = !gf2 || !fm; *err = 0; if (*missing) return 0;
  *err = gf2(23, &t); if (*err != NO_ERROR || !t) { if (t) fm(t); return 0; }
  iphlp_fwd_row2 *rows = (iphlp_fwd_row2 *)((BYTE *)t + offsetof(iphlp_fwd_table2, Table));
  for (DWORD i = 0; i < t->NumEntries; i++) {
    iphlp_fwd_row2 *r = rows + i; const BYTE *d = (const BYTE *)&r->DestinationPrefix.Prefix, *nh = (const BYTE *)&r->NextHop;
    if (d[0] != 23 || d[1] != 0) continue;                       /* AF_INET6 only */
    ip6(d + 8, 0, da, sizeof da); ip6_zone(nh + 8, r->InterfaceIndex, na, sizeof na);
    snprintf(ml, sizeof ml, "/%u", (unsigned)r->DestinationPrefix.PrefixLength);
    char in[700]; fprintf(f, "%s,%s,%s,%lu,%lu,", da, ml, na, (unsigned long)r->InterfaceIndex, (unsigned long)r->Metric); csvq(f, if_name(r->InterfaceIndex, 1, in, sizeof in)); fputc('\n', f); n++;
  }
  fm(t); return n;
}

#define DNS_HEAD "name,type,entry,data,ttl_seconds,section,status"
static int dns_wmi(void);   /* state.inc: rows written; 0 = nothing, -1 = not available, -2 = still running, do not touch its file */
static void live_network2(void) {
  HMODULE m = LoadLibraryA("iphlpapi.dll"); if (!m) { item("LIVE-NET2", "adapters, ARP, routes", "FAILED", "iphlpapi missing"); return; }
  int na = 0, nr = 0, nd = 0, ns = 0, nw = 0; char a[24], b[24], c[24], v6n[200] = "";
  typedef DWORD (WINAPI *gai_t)(PIP_ADAPTER_INFO, PULONG); gai_t gai = (gai_t)(void *)GetProcAddress(m, "GetAdaptersInfo");
  FILE *f = csvopen("adapters.csv", "name,description,mac,ip,mask,gateway,dhcp_enabled,dhcp_server,connection_name,all_ip_addresses,all_gateways,dns_servers,dns_suffix,status,speed_bits_per_second,type,mtu,interface_index"); ada_load(m);
  if (f && gai) { ULONG sz = 0; gai(NULL, &sz); IP_ADAPTER_INFO *ai = (IP_ADAPTER_INFO *)malloc(sz + 4096); if (ai && gai(ai, &sz) != NO_ERROR) { free(ai); ai = NULL; } for (IP_ADAPTER_INFO *p = ai; p; p = p->Next, na++) {
      char mac[40] = ""; for (UINT i = 0; i < p->AddressLength && i < 8; i++) snprintf(mac + strlen(mac), sizeof mac - strlen(mac), "%s%02x", i ? ":" : "", p->Address[i]);
      csvq(f, p->AdapterName); fputc(',', f); csvq(f, p->Description); fprintf(f, ",%s,", mac); csvq(f, p->IpAddressList.IpAddress.String); fputc(',', f); csvq(f, p->IpAddressList.IpMask.String); fputc(',', f); csvq(f, p->GatewayList.IpAddress.String);
      fprintf(f, ",%s,", p->DhcpEnabled ? "yes" : "no"); csvq(f, p->DhcpServer.IpAddress.String); IP_ADAPTER_ADDRESSES_LH *x = ADA; while (x && (!x->AdapterName || _stricmp(x->AdapterName, p->AdapterName))) x = x->Next; ada_cols(f, x); fputc('\n', f); }
    for (IP_ADAPTER_ADDRESSES_LH *x = ADA; x; x = x->Next) { int have = 0; for (IP_ADAPTER_INFO *p = ai; p && sz; p = p->Next) if (x->AdapterName && !_stricmp(p->AdapterName, x->AdapterName)) { have = 1; break; } if (have) continue;   /* loopback, tunnels, adapters with IPv6 only */
      char ds[900], mac[40] = ""; w2u(x->Description ? x->Description : L"", ds, sizeof ds); for (ULONG i = 0; i < x->PhysicalAddressLength && i < 8; i++) snprintf(mac + strlen(mac), sizeof mac - strlen(mac), "%s%02x", i ? ":" : "", x->PhysicalAddress[i]); csvq(f, x->AdapterName ? x->AdapterName : ""); fputc(',', f); csvq(f, ds); fprintf(f, ",%s,,,,,", mac); ada_cols(f, x); fputc('\n', f); na++; }
    free(ai); }
  if (f) fclose(f);
  typedef DWORD (WINAPI *gnt_t)(PMIB_IPNETTABLE, PULONG, BOOL); gnt_t gnt = (gnt_t)(void *)GetProcAddress(m, "GetIpNetTable"); f = csvopen("arp.csv", "ip,mac,type,interface_index,state,interface"); DWORD e4 = 0; int m4 = 0; if (f) nr = arp_rows2(f, m, 0, &e4, &m4);
  if (f && gnt && (m4 || e4 || !nr)) { ULONG sz = 0; gnt(NULL, &sz, TRUE); MIB_IPNETTABLE *t = (MIB_IPNETTABLE *)malloc(sz + 4096); static const char *ty[] = { "?", "other", "invalid", "dynamic", "static" };
    if (t && gnt(t, &sz, TRUE) == NO_ERROR) for (DWORD i = 0; i < t->dwNumEntries; i++, nr++) { MIB_IPNETROW *r = &t->table[i]; char mac[40] = ""; for (DWORD j = 0; j < r->dwPhysAddrLen && j < 8; j++) snprintf(mac + strlen(mac), sizeof mac - strlen(mac), "%s%02x", j ? ":" : "", r->bPhysAddr[j]);
      ip4(r->dwAddr, a); char in[700]; fprintf(f, "%s,%s,%s,%lu,,", a, mac, r->dwType < 5 ? ty[r->dwType] : "?", (unsigned long)r->dwIndex); csvq(f, if_name(r->dwIndex, 0, in, sizeof in)); fputc('\n', f); } free(t); }
  if (f && m) { DWORD e = 0; int miss = 0; nr += arp_rows2(f, m, 1, &e, &miss);
    if (miss) snprintf(v6n, sizeof v6n, "; IPv6 neighbours not available (needs Windows Vista or later)");
    else if (e) snprintf(v6n, sizeof v6n, "; IPv6 neighbours not readable (error %lu)", (unsigned long)e); }
  if (f) fclose(f);
  typedef DWORD (WINAPI *gft_t)(PMIB_IPFORWARDTABLE, PULONG, BOOL); gft_t gft = (gft_t)(void *)GetProcAddress(m, "GetIpForwardTable"); f = csvopen("routes.csv", "destination,mask,next_hop,interface_index,metric,interface");
  if (f && gft) { ULONG sz = 0; gft(NULL, &sz, TRUE); MIB_IPFORWARDTABLE *t = (MIB_IPFORWARDTABLE *)malloc(sz + 4096);
    if (t && gft(t, &sz, TRUE) == NO_ERROR) { for (DWORD i = 0; i < t->dwNumEntries; i++, nd++) { MIB_IPFORWARDROW *r = &t->table[i]; ip4(r->dwForwardDest, a); ip4(r->dwForwardMask, b); ip4(r->dwForwardNextHop, c); char in[700]; fprintf(f, "%s,%s,%s,%lu,%lu,", a, b, c, (unsigned long)r->dwForwardIfIndex, (unsigned long)r->dwForwardMetric1); csvq(f, if_name(r->dwForwardIfIndex, 0, in, sizeof in)); fputc('\n', f); } }
    free(t); }
  if (f && m) { DWORD e = 0; int miss = 0; nd += ip6_route_rows(f, m, &e, &miss);
    if (miss) snprintf(v6n + strlen(v6n), sizeof v6n - strlen(v6n), "; IPv6 routes not available (needs Windows Vista or later)");
    else if (e) snprintf(v6n + strlen(v6n), sizeof v6n - strlen(v6n), "; IPv6 routes not readable (error %lu)", (unsigned long)e); }
  if (f) { fclose(f); }
  FreeLibrary(m);
  /* DNS resolver cache: WMI (Windows 8, Server 2012 and later) gives every entry with its data. Older Windows, or no answer: a function that dnsapi.dll
     exports without documentation; it is read only and gives names only */
  ns = dns_wmi(); HMODULE dn = ns > 0 ? NULL : LoadLibraryA("dnsapi.dll"); f = ns > 0 || ns == -2 ? NULL : csvopen("dns-cache.csv", DNS_HEAD); if (ns < 0) ns = 0;
  if (dn && f) { typedef struct dce { struct dce *next; PWSTR name; WORD type, len; ULONG flags; } dce; typedef BOOL (WINAPI *dg_t)(dce **); dg_t dg = (dg_t)(void *)GetProcAddress(dn, "DnsGetCacheDataTable");
    dce *t = NULL; if (dg && dg(&t)) for (dce *p = t; p && ns < 100000; p = p->next, ns++) { char nm[512]; if (!p->name) continue; w2u(p->name, nm, sizeof nm); csvq(f, nm); fprintf(f, ",%u,,,,,\n", (unsigned)p->type); } }
  if (f) { fclose(f); }
  if (dn) { FreeLibrary(dn); }
  HMODULE nm = LoadLibraryA("netapi32.dll"); f = csvopen("shares.csv", "name,path,remark,type");
  if (nm && f) { typedef NET_API_STATUS (WINAPI *se_t)(LPWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD); typedef NET_API_STATUS (WINAPI *fr_t)(LPVOID); se_t se = (se_t)(void *)GetProcAddress(nm, "NetShareEnum"); fr_t fr = (fr_t)(void *)GetProcAddress(nm, "NetApiBufferFree");
    LPBYTE bb = NULL; DWORD er = 0, tot = 0, res = 0; if (se && fr && se(NULL, 2, &bb, MAX_PREFERRED_LENGTH, &er, &tot, &res) == NERR_Success && bb) { SHARE_INFO_2 *s = (SHARE_INFO_2 *)bb; for (DWORD i = 0; i < er; i++, nw++) { char n1[300], p1[600], r1[600]; w2u(s[i].shi2_netname, n1, sizeof n1); w2u(s[i].shi2_path ? s[i].shi2_path : L"", p1, sizeof p1); w2u(s[i].shi2_remark ? s[i].shi2_remark : L"", r1, sizeof r1);
        csvq(f, n1); fputc(',', f); csvq(f, p1); fputc(',', f); csvq(f, r1); fprintf(f, ",0x%lx\n", (unsigned long)s[i].shi2_type); } fr(bb); } }
  if (f) { fclose(f); }
  if (nm) { FreeLibrary(nm); }
  /* logon sessions of the terminal service */
  int nse = 0; HMODULE wt = LoadLibraryA("wtsapi32.dll"); f = csvopen("sessions.csv", "session_id,name,state,user,domain,client_name,client_address,logon_time_utc,connect_time_utc,disconnect_time_utc,last_input_utc,idle_seconds");
  if (wt && f) { typedef struct { DWORD id; LPWSTR name; int state; } wsi; typedef BOOL (WINAPI *es_t)(HANDLE, DWORD, DWORD, wsi **, DWORD *); typedef BOOL (WINAPI *qs_t)(HANDLE, DWORD, int, LPWSTR *, DWORD *); typedef void (WINAPI *fm_t)(PVOID);
    es_t es = (es_t)(void *)GetProcAddress(wt, "WTSEnumerateSessionsW"); qs_t qs = (qs_t)(void *)GetProcAddress(wt, "WTSQuerySessionInformationW"); fm_t fm = (fm_t)(void *)GetProcAddress(wt, "WTSFreeMemory"); wsi *s = NULL; DWORD cnt = 0;
    static const char *stn[] = { "active", "connected", "connect_query", "shadow", "disconnected", "idle", "listen", "reset", "down", "init" };
    if (es && qs && fm && es(NULL, 0, 1, &s, &cnt)) { for (DWORD i = 0; i < cnt; i++, nse++) { char u[200] = "", d[200] = "", nn[200]; LPWSTR bw = NULL; DWORD bl = 0; if (qs(NULL, s[i].id, 5, &bw, &bl) && bw) { w2u(bw, u, sizeof u); fm(bw); } bw = NULL; if (qs(NULL, s[i].id, 7, &bw, &bl) && bw) { w2u(bw, d, sizeof d); fm(bw); }
        w2u(s[i].name ? s[i].name : L"", nn, sizeof nn); fprintf(f, "%lu,", (unsigned long)s[i].id); csvq(f, nn); fprintf(f, ",%s,", s[i].state >= 0 && s[i].state < 10 ? stn[s[i].state] : "?"); csvq(f, u); fputc(',', f); csvq(f, d);
        char cn[200] = "", ca[80] = ""; bw = NULL; if (qs(NULL, s[i].id, 10 /* client name */, &bw, &bl) && bw) { w2u(bw, cn, sizeof cn); fm(bw); } bw = NULL;
        if (qs(NULL, s[i].id, 14 /* client address: family, 20 bytes */, &bw, &bl) && bw) { const BYTE *q = (const BYTE *)bw; if (bl >= 24 && q[0] == 2) snprintf(ca, sizeof ca, "%u.%u.%u.%u", q[6], q[7], q[8], q[9]); else if (bl >= 24 && q[0] == 23) ip6(q + 4, 0, ca, sizeof ca); fm(bw); }
        fputc(',', f); csvq(f, cn); fprintf(f, ",%s", strcmp(ca, "0.0.0.0") ? ca : ""); bw = NULL;
        if (qs(NULL, s[i].id, 24 /* session info: Windows Vista and later */, &bw, &bl) && bw) { LONGLONG t[5]; char ts[4][48]; if (bl >= WTSI_TIMES + sizeof t) { memcpy(t, (const BYTE *)bw + WTSI_TIMES, sizeof t); fts(t[3], ts[0], 48); fts(t[0], ts[1], 48); fts(t[1], ts[2], 48); fts(t[2], ts[3], 48); fprintf(f, ",%s,%s,%s,%s,", ts[0], ts[1], ts[2], ts[3]); if (t[2] > 0 && t[4] >= t[2]) fprintf(f, "%llu", (unsigned long long)((t[4] - t[2]) / 10000000)); } else fputs(",,,,,", f); fm(bw); } else fputs(",,,,,", f);
        fputc('\n', f); } fm(s); } }
  if (f) { fclose(f); }
  if (wt) { FreeLibrary(wt); }
  int nl = logon_sessions(); free(ADA); ADA = NULL;
  char dd[300]; snprintf(dd, sizeof dd, "adapters %d, arp %d, routes %d, dns-cache %d, shares %d, sessions %d, logon-sessions %d", na, nr, nd, ns, nw, nse, nl);
  if (v6n[0]) strncat(dd, v6n, sizeof dd - strlen(dd) - 1);
  item("LIVE-NET2", "adapters, ARP, routes, DNS cache, shares, sessions, logons", (na + nr + nd) ? "OK" : "EMPTY", dd);
}

/* ---------------------------------------------------------------- environment (modules per process: visib.inc) */
static void live_env(void) {
  FILE *f = csvopen("environment.csv", "variable,value"); if (!f) { item("LIVE-ENV", "environment variables", "FAILED", "cannot write"); return; }
  wchar_t *e = GetEnvironmentStringsW(); int n = 0; if (e) { for (wchar_t *p = e; *p; p += wcslen(p) + 1) { if (*p == L'=') continue; wchar_t *q = wcschr(p, L'='); if (!q) continue; *q = 0; char k[512], v[4096]; w2u(p, k, sizeof k); w2u(q + 1, v, sizeof v); csvq(f, k); fputc(',', f); csvq(f, v); fputc('\n', f); *q = L'='; n++; } FreeEnvironmentStringsW(e); }
  fclose(f); char d[48]; snprintf(d, sizeof d, "environment.csv, %d variables", n); item("LIVE-ENV", "environment variables of the collector", n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- os-profile.tsv: what kind of system this is, so the report can say which items apply */
static void write_os_profile(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\os-profile.tsv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return; fprintf(f, "key\tvalue\n");
  fprintf(f, "os_name\t%s\nos_version\t%s\narchitecture\t%s\nsystem_drive\t%s\n", OSNAME, OSVER, ARCH, DRV);
  HKEY k; char pt[64] = "", ed[128] = ""; wchar_t b[128]; DWORD sz = sizeof b - 2, ty; if (IMG) { fprintf(f, "source\tdisk image\n"); img_get("SYSTEM\\CurrentControlSet\\Control\\ProductOptions", "ProductType", pt, sizeof pt, NULL); img_get("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "EditionID", ed, sizeof ed, NULL); }
  if (!IMG && RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", 0, KEY_READ, &k) == ERROR_SUCCESS) { if (RegQueryValueExW(k, L"ProductType", NULL, &ty, (BYTE *)b, &sz) == ERROR_SUCCESS) { b[sz / 2 < 127 ? sz / 2 : 127] = 0; w2u(b, pt, sizeof pt); } RegCloseKey(k); }
  sz = sizeof b - 2; if (!IMG && RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) { if (RegQueryValueExW(k, L"EditionID", NULL, &ty, (BYTE *)b, &sz) == ERROR_SUCCESS) { b[sz / 2 < 127 ? sz / 2 : 127] = 0; w2u(b, ed, sizeof ed); } RegCloseKey(k); }
  fprintf(f, "product_type\t%s\nrole\t%s\nedition\t%s\n", pt, !strcmp(pt, "LanmanNT") ? "domain controller" : !strcmp(pt, "ServerNT") ? "server" : !strcmp(pt, "WinNT") ? "workstation" : "unknown", ed);
  static const struct { const char *key, *path; } feat[] = { { "iis", "\\Windows\\System32\\inetsrv" }, { "sql_server", "\\Program Files\\Microsoft SQL Server" }, { "docker", "\\ProgramData\\Docker" }, { "wsl", "\\Windows\\System32\\wsl.exe" }, { "hyper_v", "\\Windows\\System32\\vmms.exe" },
    { "dns_server", "\\Windows\\System32\\dns" }, { "dhcp_server", "\\Windows\\System32\\dhcp" }, { "active_directory", "\\Windows\\NTDS" }, { "sysvol", "\\Windows\\SYSVOL" }, { "exchange", "\\Program Files\\Microsoft\\Exchange Server" }, { "kubernetes_node", "\\var\\lib\\kubelet" }, { "defender", "\\ProgramData\\Microsoft\\Windows Defender" } };
  for (size_t i = 0; i < sizeof feat / sizeof feat[0]; i++) { char q[PM]; snprintf(q, sizeof q, "%s%s", DRV, feat[i].path); fprintf(f, "%s\t%s\n", feat[i].key, exists(q) ? "present" : "absent"); }
  fprintf(f, "profiles_found\t%d\n", NPROF); fclose(f);
}
