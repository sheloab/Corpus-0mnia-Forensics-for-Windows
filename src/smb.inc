/* smb.inc - SMB state of this system: configuration, versions, sessions, open files, share and folder permissions, audit policy (read only) */
#ifndef STYPE_SPECIAL
#define STYPE_SPECIAL 0x80000000
#endif
typedef struct { LPWSTR cname, user; DWORD opens, time, idle, flags; LPWSTR cltype, transport; } sess502;
typedef struct { DWORD id, perm, locks; LPWSTR path, user; } file3;
typedef struct { LPWSTR name; DWORD type; LPWSTR remark; DWORD perm, max, cur; LPWSTR path, pass; DWORD res; PSECURITY_DESCRIPTOR sd; } share502;
static const char *smb_s(LPCWSTR w, char *o, int n) { o[0] = 0; if (w) w2u(w, o, n); return o; }
static int smb_dw(const char *path, const char *name, DWORD *v) { HKEY k; DWORD ty = 0, sz = sizeof *v; if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 0; LONG r = RegQueryValueExA(k, name, NULL, &ty, (LPBYTE)v, &sz); RegCloseKey(k); return r == ERROR_SUCCESS && ty == REG_DWORD; }
static int svc_state(const char *name) {   /* -1 = not installed, else SERVICE_* state */
  SC_HANDLE m = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT), s; int r = -1; if (!m) return -1; s = OpenServiceA(m, name, SERVICE_QUERY_STATUS); if (s) { SERVICE_STATUS st; r = QueryServiceStatus(s, &st) ? (int)st.dwCurrentState : 0; CloseServiceHandle(s); } CloseServiceHandle(m); return r; }
static const char *svc_word(int s) { return s < 0 ? "not installed" : s == SERVICE_RUNNING ? "running" : s == SERVICE_STOPPED ? "stopped" : "other state"; }
static int port_listens(int port) {
  HMODULE m = LoadLibraryA("iphlpapi.dll"); if (!m) return -1; typedef DWORD (WINAPI *gt_t)(PMIB_TCPTABLE, PULONG, BOOL); gt_t g = (gt_t)(void *)GetProcAddress(m, "GetTcpTable"); int r = 0; ULONG z = 0; if (!g) { FreeLibrary(m); return -1; } g(NULL, &z, FALSE); z += 8192;
  MIB_TCPTABLE *t = (MIB_TCPTABLE *)malloc(z); if (t && g(t, &z, FALSE) == NO_ERROR) { for (DWORD i = 0; i < t->dwNumEntries; i++) { DWORD p = t->table[i].dwLocalPort; if ((int)(((p & 0xff) << 8) | ((p >> 8) & 0xff)) == port && t->table[i].dwState == 2) r = 1; } } else r = -1; free(t); FreeLibrary(m); return r; }
/* one row per permission entry */
static int acl_rows(FILE *f, const char *share, const char *kind, const char *obj, PSECURITY_DESCRIPTOR sd) {
  BOOL pres = FALSE, def = FALSE; PACL a = NULL; int n = 0; if (!sd || !GetSecurityDescriptorDacl(sd, &pres, &a, &def)) { csvq(f, share); fprintf(f, ",%s,", kind); csvq(f, obj); fputs(",,,,,no descriptor returned: the Windows default applies\n", f); return 1; }
  if (!pres || !a) { csvq(f, share); fprintf(f, ",%s,", kind); csvq(f, obj); fputs(",Everyone,S-1-1-0,allow,full,no access list: EVERYONE HAS FULL ACCESS\n", f); return 1; }
  for (DWORD i = 0; i < a->AceCount; i++) { ACE_HEADER *h = NULL; if (!GetAce(a, i, (LPVOID *)&h) || h->AceType > 1) continue; ACCESS_ALLOWED_ACE *e = (ACCESS_ALLOWED_ACE *)h; PSID s = (PSID)&e->SidStart; DWORD k = e->Mask;
    wchar_t un[256] = L"", dn[256] = L""; DWORD ul = 256, dl = 256; SID_NAME_USE use; char u8[512], d8[512], who[1040], sid[200] = ""; LPSTR ss = NULL;
    if (LookupAccountSidW(NULL, s, un, &ul, dn, &dl, &use)) { w2u(un, u8, sizeof u8); w2u(dn, d8, sizeof d8); snprintf(who, sizeof who, "%s%s%s", d8, d8[0] ? "\\" : "", u8); } else strcpy(who, "(unknown account)");
    if (ConvertSidToStringSidA(s, &ss)) { snprintf(sid, sizeof sid, "%s", ss); LocalFree(ss); }
    const char *r = ((k & 0x1F01FF) == 0x1F01FF || (k & 0x10000000)) ? "full" : ((k & 0x1301BF) == 0x1301BF) ? "change" : ((k & 0x1200A9) == 0x1200A9 || (k & 0xA0000000)) ? ((k & 0x2) ? "read+write" : "read") : (k & 0x2) ? "special (includes write)" : "special";
    csvq(f, share); fprintf(f, ",%s,", kind); csvq(f, obj); fputc(',', f); csvq(f, who); fprintf(f, ",%s,%s,%s,0x%lx%s\n", sid, h->AceType ? "DENY" : "allow", r, (unsigned long)k, (h->AceFlags & 0x10) ? " inherited" : ""); n++; }
  return n;
}
static int priv_on(const char *name) { HANDLE t; TOKEN_PRIVILEGES p; int ok = 0; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return 0; p.PrivilegeCount = 1; p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; if (LookupPrivilegeValueA(NULL, name, &p.Privileges[0].Luid)) ok = AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS; CloseHandle(t); return ok; }

static int AUD_SHARE = -1, AUD_DETAIL = -1;                       /* -1 unknown, else bit 0 success, bit 1 failure */
static const char *aud_word(int v) { return v < 0 ? "unknown" : (v & 3) == 3 ? "success and failure" : (v & 1) ? "success" : (v & 2) ? "failure" : "off"; }
static void live_audit(void) {
  typedef struct { GUID sub; ULONG info; GUID cat; } apinfo; typedef BOOLEAN (WINAPI *ec_t)(GUID **, PULONG); typedef BOOLEAN (WINAPI *es_t)(const GUID *, BOOLEAN, GUID **, PULONG); typedef BOOLEAN (WINAPI *q_t)(const GUID *, ULONG, apinfo **); typedef BOOLEAN (WINAPI *n_t)(const GUID *, LPWSTR *); typedef VOID (WINAPI *fr_t)(PVOID);
  HMODULE m = GetModuleHandleA("advapi32.dll"); ec_t ec = (ec_t)(void *)GetProcAddress(m, "AuditEnumerateCategories"); es_t es = (es_t)(void *)GetProcAddress(m, "AuditEnumerateSubCategories"); q_t q = (q_t)(void *)GetProcAddress(m, "AuditQuerySystemPolicy"); n_t cn = (n_t)(void *)GetProcAddress(m, "AuditLookupCategoryNameW"), sn = (n_t)(void *)GetProcAddress(m, "AuditLookupSubCategoryNameW"); fr_t fr = (fr_t)(void *)GetProcAddress(m, "AuditFree");
  if (!ec || !es || !q || !cn || !sn || !fr) { item("LIVE-AUDIT", "audit policy (which events Windows records)", "NOT_FOUND", "this Windows version has no advanced audit policy (needs Vista/2008 or newer)"); return; }
  priv_on("SeSecurityPrivilege"); FILE *f = csvopen("audit-policy.csv", "category,subcategory,guid,setting"); GUID *cats = NULL; ULONG nc = 0; int n = 0, on = 0; DWORD le = 0;
  if (f && ec(&cats, &nc)) { for (ULONG c = 0; c < nc; c++) { GUID *subs = NULL; ULONG ns = 0; LPWSTR w = NULL; char c8[300] = ""; if (cn(&cats[c], &w) && w) { w2u(w, c8, sizeof c8); fr(w); } if (!es(&cats[c], FALSE, &subs, &ns)) { le = GetLastError(); continue; } apinfo *ai = NULL;
      if (ns && q(subs, ns, &ai) && ai) { for (ULONG i = 0; i < ns; i++) { char s8[300] = "", g[48]; w = NULL; if (sn(&ai[i].sub, &w) && w) { w2u(w, s8, sizeof s8); fr(w); } GUID *u = &ai[i].sub; int v = (int)(ai[i].info & 3);
          snprintf(g, sizeof g, "%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", (unsigned long)u->Data1, u->Data2, u->Data3, u->Data4[0], u->Data4[1], u->Data4[2], u->Data4[3], u->Data4[4], u->Data4[5], u->Data4[6], u->Data4[7]);
          if (u->Data1 == 0x0CCE9224) AUD_SHARE = v;
          if (u->Data1 == 0x0CCE9244) AUD_DETAIL = v;
          csvq(f, c8); fputc(',', f); csvq(f, s8); fprintf(f, ",%s,%s\n", g, aud_word(v)); n++; if (v) on++; } fr(ai); } else le = GetLastError();
      if (subs) fr(subs); } fr(cats); } else le = GetLastError();
  if (f) fclose(f);
  char d[200]; if (n) snprintf(d, sizeof d, "audit-policy.csv, %d settings, %d on; file share: %s; detailed file share: %s", n, on, aud_word(AUD_SHARE), aud_word(AUD_DETAIL)); else snprintf(d, sizeof d, "the audit policy could not be read, Windows error %lu", (unsigned long)le);
  item("LIVE-AUDIT", "audit policy (which events Windows records)", n ? "OK" : "FAILED", d);
}

static void live_smb(void) {
  typedef NET_API_STATUS (WINAPI *se_t)(LPWSTR, LPWSTR, LPWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD); typedef NET_API_STATUS (WINAPI *sh_t)(LPWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD); typedef NET_API_STATUS (WINAPI *fe_t)(LPWSTR, LPWSTR, LPWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, PDWORD_PTR); typedef NET_API_STATUS (WINAPI *fr_t)(LPVOID);
  HMODULE m = LoadLibraryA("netapi32.dll"); if (!m) { item("LIVE-SMB", "SMB server state, sessions, open files, permissions", "FAILED", "netapi32 missing"); return; }
  se_t se = (se_t)(void *)GetProcAddress(m, "NetSessionEnum"); sh_t sh = (sh_t)(void *)GetProcAddress(m, "NetShareEnum"); fe_t fe = (fe_t)(void *)GetProcAddress(m, "NetFileEnum"); fr_t fr = (fr_t)(void *)GetProcAddress(m, "NetApiBufferFree");
  char a[1100], b[1100], c[400], e[400]; int nses = 0, nf = 0, ns = 0, nacl = 0, anon = 0; NET_API_STATUS r1 = 0, r2 = 0, r3 = 0; LPBYTE p; DWORD er, tot, res;
  /* the most volatile first: who is connected, what is open */
  FILE *f = csvopen("smb-sessions.csv", "client,user,open_files,connected_seconds,idle_seconds,guest,client_type,transport"); res = 0;
  if (f && se && fr) { do { p = NULL; er = tot = 0; r1 = se(NULL, NULL, NULL, 502, &p, MAX_PREFERRED_LENGTH, &er, &tot, &res); if (p && (r1 == NERR_Success || r1 == ERROR_MORE_DATA)) { sess502 *s = (sess502 *)p; for (DWORD i = 0; i < er; i++, nses++) { csvq(f, smb_s(s[i].cname, a, sizeof a)); fputc(',', f); smb_s(s[i].user, b, sizeof b); if (!b[0]) anon++; csvq(f, b[0] ? b : "(anonymous)"); fprintf(f, ",%lu,%lu,%lu,%s,", (unsigned long)s[i].opens, (unsigned long)s[i].time, (unsigned long)s[i].idle, (s[i].flags & 1) ? "yes" : "no"); csvq(f, smb_s(s[i].cltype, c, sizeof c)); fputc(',', f); csvq(f, smb_s(s[i].transport, e, sizeof e)); fputc('\n', f); } } if (p) fr(p); } while (r1 == ERROR_MORE_DATA && er); }
  if (f) fclose(f);
  f = csvopen("smb-open-files.csv", "id,path,user,access,locks"); DWORD_PTR rh = 0;
  if (f && fe && fr) { do { p = NULL; er = tot = 0; r2 = fe(NULL, NULL, NULL, 3, &p, MAX_PREFERRED_LENGTH, &er, &tot, &rh); if (p && (r2 == NERR_Success || r2 == ERROR_MORE_DATA)) { file3 *x = (file3 *)p; for (DWORD i = 0; i < er; i++, nf++) { fprintf(f, "%lu,", (unsigned long)x[i].id); csvq(f, smb_s(x[i].path, a, sizeof a)); fputc(',', f); csvq(f, smb_s(x[i].user, b, sizeof b)); DWORD k = x[i].perm; fprintf(f, ",%s%s%s%s,%lu\n", (k & 1) ? "read" : "", (k & 2) ? ((k & 1) ? "+write" : "write") : "", (k & 4) ? ((k & 3) ? "+create" : "create") : "", (k & 7) ? "" : "none", (unsigned long)x[i].locks); } } if (p) fr(p); } while (r2 == ERROR_MORE_DATA && er); }
  if (f) fclose(f);
  f = csvopen("share-acl.csv", "share,permission_of,object,account,sid,type,rights,note"); FILE *g = csvopen("shares-detail.csv", "name,path,remark,hidden_admin_share,current_users,max_users,sddl"); res = 0;
  if (f && g && sh && fr) { do { p = NULL; er = tot = 0; r3 = sh(NULL, 502, &p, MAX_PREFERRED_LENGTH, &er, &tot, &res); if (p && (r3 == NERR_Success || r3 == ERROR_MORE_DATA)) { share502 *s = (share502 *)p; for (DWORD i = 0; i < er; i++, ns++) { smb_s(s[i].name, a, sizeof a); smb_s(s[i].path, b, sizeof b); LPSTR sd = NULL;
          csvq(g, a); fputc(',', g); csvq(g, b); fputc(',', g); csvq(g, smb_s(s[i].remark, c, sizeof c)); fprintf(g, ",%s,%lu,", (s[i].type & STYPE_SPECIAL) ? "yes" : "no", (unsigned long)s[i].cur); if (s[i].max == (DWORD)-1) fputs("unlimited,", g); else fprintf(g, "%lu,", (unsigned long)s[i].max);
          if (s[i].sd && ConvertSecurityDescriptorToStringSecurityDescriptorA(s[i].sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sd, NULL) && sd) { csvq(g, sd); LocalFree(sd); } fputc('\n', g);
          nacl += acl_rows(f, a, "share", b, s[i].sd);
          if ((s[i].type & 0xFF) == 0 && b[0]) { PSECURITY_DESCRIPTOR fd = NULL; wchar_t wp[PM]; DWORD rr; u2w(b, wp, PM); rr = GetNamedSecurityInfoW(wp, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &fd); if (rr == ERROR_SUCCESS) { nacl += acl_rows(f, a, "folder", b, fd); LocalFree(fd); } else { char t[100]; csvq(f, a); fputs(",folder,", f); csvq(f, b); snprintf(t, sizeof t, ",,,,,cannot read the folder permissions: Windows error %lu\n", (unsigned long)rr); fputs(t, f); } } } } if (p) fr(p); } while (r3 == ERROR_MORE_DATA && er); }
  if (f) fclose(f);
  if (g) fclose(g);
  FreeLibrary(m);
  /* versions (dialects) per connection: only the SMB cmdlets of Windows 8 / 2012 and newer know them */
  int maj = 0, min = 0; sscanf(OSVER, "%d.%d", &maj, &min); int newos = maj > 6 || (maj == 6 && min >= 2), dial = 0;
  if (newos) { char o[PM], cmd[4 * PM]; DWORD rc = 1; snprintf(o, sizeof o, "%s\\live\\smb-versions.txt", WORK);
    snprintf(cmd, sizeof cmd, "powershell.exe -NoProfile -NonInteractive -Command \"$ErrorActionPreference='Continue'; '=== sessions TO this server (dialect = SMB version in use)'; Get-SmbSession | Select-Object ClientComputerName,ClientUserName,Dialect,NumOpens,SecondsExists,SecondsIdle | ConvertTo-Csv -NoTypeInformation; '=== connections FROM this system to other servers'; Get-SmbConnection | Select-Object ServerName,ShareName,UserName,Dialect,NumOpens | ConvertTo-Csv -NoTypeInformation; '=== server configuration'; Get-SmbServerConfiguration | Format-List *; '=== client configuration'; Get-SmbClientConfiguration | Format-List *\"");
    int r = run(cmd, o, NULL, 120, &rc); dial = r == 0 && rc == 0 && file_size_u(o) > 200; if (!dial) dbg("SMB cmdlets: run=%d exit=%lu", r, (unsigned long)rc); }
  /* the summary a reader looks at first */
  const char *P = "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", *W = "SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", *L = "SYSTEM\\CurrentControlSet\\Control\\Lsa"; DWORD v; char o[PM]; snprintf(o, sizeof o, "%s\\live\\smb-summary.txt", WORK); f = fopen_u(o, L"wb");
  int srv = svc_state("LanmanServer"), run_ = srv == SERVICE_RUNNING; char sr[PM]; wchar_t wr[PM]; GetWindowsDirectoryW(wr, PM); w2u(wr, sr, sizeof sr); char s1p[PM + 40]; snprintf(s1p, sizeof s1p, "%s\\System32\\drivers\\srv.sys", sr); int s1file = exists(s1p), s1set = smb_dw(P, "SMB1", &v), s1val = s1set ? (int)v : -1, s2set = smb_dw(P, "SMB2", &v), s2val = s2set ? (int)v : -1, smb1 = s1file && s1val != 0, smb2 = maj >= 6 && s2val != 0;
  if (f) { fprintf(f, "SMB SUMMARY\r\n===========\r\nSMB server service (LanmanServer) : %s\r\nport 445 listening                : %s\r\nport 139 (NetBIOS) listening      : %s\r\n\r\n", svc_word(srv), port_listens(445) == 1 ? "yes" : port_listens(445) == 0 ? "no" : "unknown", port_listens(139) == 1 ? "yes" : port_listens(139) == 0 ? "no" : "unknown");
    fprintf(f, "SMB versions this SERVER accepts\r\n  SMB1     : %s", smb1 ? "ON  <- insecure, used by WannaCry/EternalBlue" : "off"); if (!s1file) fputs(" (SMB1 server component is not installed)", f); else if (s1set) fprintf(f, " (registry value SMB1=%d)", s1val); else fputs(" (no registry value: Windows default)", f);
    fprintf(f, "\r\n  SMB2/3   : %s", maj < 6 ? "not available on this Windows version" : smb2 ? "ON" : "off"); if (s2set) fprintf(f, " (registry value SMB2=%d)", s2val); fputs("\r\n", f);
    if (svc_state("LanmanWorkstation") == SERVICE_RUNNING) fprintf(f, "  as a CLIENT, SMB1 driver (mrxsmb10): %s\r\n", svc_word(svc_state("mrxsmb10")));
    fputs("\r\nSettings (value in the registry; 'not set' = Windows default)\r\n", f);
    struct { const char *k, *n, *t; } S[] = { { P, "RequireSecuritySignature", "server: signing required" }, { P, "EnableSecuritySignature", "server: signing offered (SMB1)" }, { W, "RequireSecuritySignature", "client: signing required" }, { P, "EncryptData", "server: encryption for all shares" }, { P, "RejectUnencryptedAccess", "server: refuse clients without encryption" }, { P, "RestrictNullSessAccess", "server: anonymous access restricted (default 1)" }, { L, "RestrictAnonymous", "LSA: restrict anonymous" }, { L, "RestrictAnonymousSAM", "LSA: restrict anonymous SAM listing (default 1)" }, { L, "EveryoneIncludesAnonymous", "LSA: Everyone includes anonymous (default 0)" }, { P, "AutoShareServer", "hidden admin shares on servers (default 1)" }, { P, "AutoShareWks", "hidden admin shares on workstations (default 1)" }, { P, "AuditSmb1Access", "SMB1 access is logged" }, { W, "AllowInsecureGuestAuth", "client: insecure guest logons allowed" } };
    for (size_t i = 0; i < sizeof S / sizeof S[0]; i++) { if (smb_dw(S[i].k, S[i].n, &v)) fprintf(f, "  %-48s: %lu\r\n", S[i].t, (unsigned long)v); else fprintf(f, "  %-48s: not set\r\n", S[i].t); }
    fprintf(f, "\r\nRight now\r\n  shares           : %d   (shares-detail.csv, share-acl.csv)\r\n  sessions         : %d, %d of them anonymous   (smb-sessions.csv)\r\n  open files       : %d   (smb-open-files.csv)\r\n  version in use   : %s\r\n", ns, nses, anon, nf, newos ? dial ? "see smb-versions.txt, column Dialect" : "could not be read (see smb-versions.txt)" : "Windows 8 / Server 2012 or newer is needed to see it per session");
    fprintf(f, "\r\nWho accessed what in the past\r\n  audit 'File Share' (event 5140, share accessed)           : %s\r\n  audit 'Detailed File Share' (event 5145, file accessed)   : %s\r\n", aud_word(AUD_SHARE), aud_word(AUD_DETAIL));
    fputs(AUD_SHARE == 0 && AUD_DETAIL == 0 ? "  Both are off NOW: no such events are being written. Older ones can exist if auditing was on before.\r\n  Network logons (Security event 4624, logon type 3) still show the user and the source address.\r\n" : "  See parsed\\events-highlights.csv: 5140, 5142-5145, and 4624 with logon type 3.\r\n", f); fclose(f); }
  char d[400]; int bad = (run_ && (r1 || r2 || r3)); snprintf(d, sizeof d, "server service %s, SMB1 %s, SMB2/3 %s, %d shares, %d sessions, %d open files, %d permission entries", svc_word(srv), smb1 ? "ON" : "off", smb2 ? "ON" : "off", ns, nses, nf, nacl);
  if (bad) { size_t l = strlen(d); snprintf(d + l, sizeof d - l, "; not everything could be read: sessions error %lu, files error %lu, shares error %lu", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3); }
  item("LIVE-SMB", "SMB: version, shares, permissions, sessions, open files", !f ? "FAILED" : bad ? "PARTIAL" : "OK", d);
}

/* Windows keeps the newest events in memory for a minute or more before they reach the .evtx file on the disk, so the raw copy can miss them.
   The last hour of the main logs is therefore also exported through the event log service, into its own folder (never mixed with the raw copies). */
static void live_events(void) {
  static const char *LG[] = { "Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-SMBServer/Security", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-Windows Defender/Operational" };
  char d[PM], sr[PM], ex[PM], oc[PM]; wchar_t w[PM]; GetWindowsDirectoryW(w, PM); w2u(w, sr, sizeof sr); snprintf(ex, sizeof ex, "%s\\System32\\wevtutil.exe", sr);
  if (!exists(ex)) { item("LIVE-EVT", "newest events (last hour), exported live", "NOT_FOUND", "wevtutil.exe is not on this Windows version (needs Vista/2008 or newer)"); return; }
  snprintf(d, sizeof d, "%s\\live\\events-last-hour", WORK); dir_make(d); snprintf(oc, sizeof oc, "%s\\wevtutil.txt", d); int ok = 0, bad = 0; unsigned long long ev = 0;
  for (size_t i = 0; i < sizeof LG / sizeof LG[0] && !STOP; i++) { char fn[300], cmd[4 * PM], o[2 * PM], c[2 * PM]; DWORD rc = 1; snprintf(fn, sizeof fn, "%s", LG[i]); for (char *q = fn; *q; q++) if (*q == '/' || *q == ' ') *q = '_';
    snprintf(o, sizeof o, "%s\\%s.evtx", d, fn); snprintf(c, sizeof c, "%s\\%s.csv", d, fn); if (strlen(o) >= PM) { bad++; continue; }
    snprintf(cmd, sizeof cmd, "\"%s\" epl \"%s\" \"%s\" \"/q:*[System[TimeCreated[timediff(@SystemTime) <= 3600000]]]\"", ex, LG[i], o);
    if (run(cmd, oc, NULL, 120, &rc) == 0 && rc == 0 && exists(o)) { FILE *f = fopen_u(c, L"wb"); if (f) { fprintf(f, "%s\n", EV_HEAD); evstat st; memset(&st, 0, sizeof st); evtx_one(o, f, NULL, "", &st); fclose(f); ev += st.events; } ok++; } else { bad++; logf_("LIVE-EVT: %s could not be exported (exit %lu); the log may not exist on this system", LG[i], (unsigned long)rc); } }
  char t[200]; snprintf(t, sizeof t, "live\\events-last-hour: %d logs, %llu events (.evtx and .csv); %d logs not present or not readable", ok, ev, bad); item("LIVE-EVT", "newest events (last hour), exported live", ok ? "OK" : "FAILED", t);
}
