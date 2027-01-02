/* visib.inc - more visibility: process details, digital signatures, user files with their download source, deleted files. Included by c0f.c.
 *   live\processes.csv            start time, account, session and command line of every process
 *   parsed\signatures.csv         digital signature of every program, driver and library that was running or registered as a service
 *   parsed\user-files.csv         Desktop, Downloads, Documents and Temp of every user: hashes, signature, download source (Mark of the Web)
 *   parsed\recycle-bin.csv        original path, size and deletion time from the $I files that were copied
 * The signature check never uses the network: no revocation download, no certificate download. */
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"

static void ft_str(const FILETIME *ft, char *o, size_t n) {
  SYSTEMTIME s; o[0] = 0; if ((!ft->dwLowDateTime && !ft->dwHighDateTime) || !FileTimeToSystemTime(ft, &s)) return;
  snprintf(o, n, "%04d-%02d-%02dT%02d:%02d:%02dZ", s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond); }
static void one_line(char *s) { for (; *s; s++) if ((unsigned char)*s < 0x20) *s = ' '; }   /* a CSV row stays on one line */

/* ---------------------------------------------------------------- command line of another process
 * Windows 8.1 and later: NtQueryInformationProcess class 60, works for every process that can be queried.
 * Older: read from the process memory (PEB); this program is 32-bit, so a 64-bit system needs the NtWow64 functions. */
typedef LONG (WINAPI *nqip_t)(HANDLE, int, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *nrvm64_t)(HANDLE, ULONGLONG, PVOID, ULONGLONG, PULONGLONG);
static int cmdline_peb(HANDLE h, wchar_t *out, size_t cap) {
  HMODULE nt = GetModuleHandleA("ntdll.dll"); USHORT len = 0; size_t max = (cap - 1) * sizeof(wchar_t);
  if (IS64) {
    nqip_t q = (nqip_t)(void *)GetProcAddress(nt, "NtWow64QueryInformationProcess64"); nrvm64_t rd = (nrvm64_t)(void *)GetProcAddress(nt, "NtWow64ReadVirtualMemory64"); if (!q || !rd) return 0;
    ULONGLONG pbi[6] = { 0 }, par = 0, buf = 0; if (q(h, 0, pbi, sizeof pbi, NULL) < 0 || !pbi[1]) return 0;
    if (rd(h, pbi[1] + 0x20, &par, 8, NULL) < 0 || !par || rd(h, par + 0x70, &len, 2, NULL) < 0 || rd(h, par + 0x78, &buf, 8, NULL) < 0 || !buf) return 0;
    if (len > max) len = (USHORT)max;
    if (rd(h, buf, out, len, NULL) < 0) return 0;
  } else {
    nqip_t q = (nqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess"); if (!q) return 0;
    DWORD pbi[6] = { 0 }, par = 0, buf = 0; if (q(h, 0, pbi, sizeof pbi, NULL) < 0 || !pbi[1]) return 0;
#define RD(a, v, n) ReadProcessMemory(h, (LPCVOID)(uintptr_t)(a), v, n, NULL)
    if (!RD(pbi[1] + 0x10, &par, 4) || !par || !RD(par + 0x40, &len, 2) || !RD(par + 0x44, &buf, 4) || !buf) return 0;
    if (len > max) len = (USHORT)max;
    if (!RD(buf, out, len)) return 0;
#undef RD
  }
  out[len / 2] = 0; return 1; }
static int cmdline_get(DWORD pid, HANDLE hq, char *u8, int cap) {
  static BYTE raw[70000]; static wchar_t w[33000]; u8[0] = 0; nqip_t q = (nqip_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
  typedef struct { USHORT len, max; PWSTR buf; } ustr;
  if (hq && q) { ULONG got = 0; ustr us; if (q(hq, 60, raw, sizeof raw - 2, &got) >= 0) { memcpy(&us, raw, sizeof us); BYTE *p = (BYTE *)us.buf;
      if (!us.len) return 1;
      if (p >= raw && p + us.len <= raw + sizeof raw - 2) { memcpy(w, p, us.len); w[us.len / 2] = 0; w2u(w, u8, cap); one_line(u8); return 1; } } }
  HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid); if (!h) return 0;
  int ok = cmdline_peb(h, w, 33000); CloseHandle(h); if (ok) { w2u(w, u8, cap); one_line(u8); } return ok; }

static void sid_name(PSID sid, char *o, size_t n) {                  /* DOMAIN\name, or the SID itself; every SID is looked up once */
  if (IMG && img_user(sid, o, n)) return;
  static struct { BYTE sid[SECURITY_MAX_SID_SIZE]; char name[300]; } c[128]; static int nc; o[0] = 0;
  for (int i = 0; i < nc; i++) if (EqualSid(sid, (PSID)c[i].sid)) { snprintf(o, n, "%s", c[i].name); return; }
  char nm[300] = ""; wchar_t un[128], dn[128]; DWORD ul = 128, dl = 128; SID_NAME_USE use;
  if (LookupAccountSidW(NULL, sid, un, &ul, dn, &dl, &use)) { char a[140], b[140]; w2u(un, a, sizeof a); w2u(dn, b, sizeof b); snprintf(nm, sizeof nm, "%s%s%s", b, b[0] ? "\\" : "", a); }
  else { LPWSTR s = NULL; if (ConvertSidToStringSidW(sid, &s)) { w2u(s, nm, sizeof nm); LocalFree(s); } }
  if (nc < 128 && GetLengthSid(sid) <= SECURITY_MAX_SID_SIZE) { CopySid(SECURITY_MAX_SID_SIZE, (PSID)c[nc].sid, sid); snprintf(c[nc].name, sizeof c[nc].name, "%s", nm); nc++; }
  snprintf(o, n, "%s", nm); }
static void proc_user(HANDLE h, char *o, size_t n) {
  o[0] = 0; HANDLE t; if (!OpenProcessToken(h, TOKEN_QUERY, &t)) return;
  BYTE b[512]; DWORD got = 0; if (GetTokenInformation(t, TokenUser, b, sizeof b, &got)) sid_name(((TOKEN_USER *)(void *)b)->User.Sid, o, n);
  CloseHandle(t); }

static void live_processes(void) {
  FILE *f = csvopen("processes.csv", "pid,parent_pid,threads,exe_name,image_path,sha256,start_utc,account,session_id,command_line"); if (!f) { item("LIVE-PROC", "process list", "FAILED", "cannot write"); return; }
  priv_on("SeDebugPrivilege");
  HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (s == INVALID_HANDLE_VALUE) { fclose(f); item("LIVE-PROC", "process list", "FAILED", "snapshot failed"); return; }
  typedef BOOL (WINAPI *qf_t)(HANDLE, DWORD, LPWSTR, PDWORD); qf_t q = (qf_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryFullProcessImageNameW");
  PROCESSENTRY32W pe; pe.dwSize = sizeof pe; int n = 0, nocmd = 0; char nm[PM], pth[PM]; static char cl[100000];
  if (Process32FirstW(s, &pe)) do {
    DWORD pid = pe.th32ProcessID, ses = 0; char st[40] = "", ac[300] = ""; pth[0] = 0; cl[0] = 0;
    HANDLE h = pid ? OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid) : NULL; if (!h && pid) h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);   /* the second form is for Windows 2003 / XP */
    if (h) { wchar_t wp[PM]; DWORD l = PM; if (q && q(h, 0, wp, &l)) w2u(wp, pth, sizeof pth); FILETIME c, e, k, u; if (GetProcessTimes(h, &c, &e, &k, &u)) ft_str(&c, st, sizeof st); proc_user(h, ac, sizeof ac); }
    if (pid && !cmdline_get(pid, h, cl, sizeof cl)) nocmd++;
    if (h) CloseHandle(h);
    w2u(pe.szExeFile, nm, sizeof nm); fprintf(f, "%lu,%lu,%lu,", (unsigned long)pid, (unsigned long)pe.th32ParentProcessID, (unsigned long)pe.cntThreads); csvq(f, nm); fputc(',', f); csvq(f, pth); fputc(',', f);
    { char sh[65] = "", md[33]; uint64_t sz = 0; if (pth[0] && file_hash(pth, sh, md, &sz) != 0) sh[0] = 0; fputs(sh, f); }
    fprintf(f, ",%s,", st); csvq(f, ac); fputc(',', f); if (ProcessIdToSessionId(pid, &ses)) fprintf(f, "%lu", (unsigned long)ses);
    fputc(',', f); csvq(f, cl); fputc('\n', f); n++;
  } while (Process32NextW(s, &pe));
  CloseHandle(s); fclose(f); char d[160]; snprintf(d, sizeof d, "processes.csv, %d processes; command line not readable for %d (normal for protected system processes)", n, nocmd); item("LIVE-PROC", "process list", n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- loaded modules of every process
 * This program is 32-bit: the tool help functions of Windows refuse 64-bit processes. Their module list is read from the loader data in the process memory. */
static void mod_row(FILE *f, DWORD pid, const char *pn, const char *mn, const char *mp, uint64_t base, unsigned long size) { fprintf(f, "%lu,", (unsigned long)pid); csvq(f, pn); fputc(',', f); csvq(f, mn); fputc(',', f); csvq(f, mp); fprintf(f, ",0x%llx,%lu\n", (unsigned long long)base, size); }
static int mods64(FILE *f, DWORD pid, const char *pn) {              /* -1 = not readable */
  HMODULE nt = GetModuleHandleA("ntdll.dll"); nqip_t q = (nqip_t)(void *)GetProcAddress(nt, "NtWow64QueryInformationProcess64"); nrvm64_t rd = (nrvm64_t)(void *)GetProcAddress(nt, "NtWow64ReadVirtualMemory64"); if (!q || !rd) return -1;
  HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid); if (!h) return -1;
  ULONGLONG pbi[6] = { 0 }, ldr = 0, cur = 0, head; int n = 0;
  if (q(h, 0, pbi, sizeof pbi, NULL) < 0 || !pbi[1] || rd(h, pbi[1] + 0x18, &ldr, 8, NULL) < 0 || !ldr || rd(h, ldr + 0x10, &cur, 8, NULL) < 0) { CloseHandle(h); return -1; }
  head = ldr + 0x10; static wchar_t w[33000]; static char mp[100000];
  while (cur && cur != head && n < 4096) { BYTE e[0x58]; if (rd(h, cur, e, sizeof e, NULL) < 0) break;
    ULONGLONG next, base, buf; DWORD size; USHORT len; memcpy(&next, e, 8); memcpy(&base, e + 0x30, 8); memcpy(&size, e + 0x40, 4); memcpy(&len, e + 0x48, 2); memcpy(&buf, e + 0x50, 8);
    if (base && len && buf && rd(h, buf, w, len, NULL) >= 0) { w[len / 2] = 0; w2u(w, mp, sizeof mp); one_line(mp); const char *mn = strrchr(mp, '\\'); mod_row(f, pid, pn, mn ? mn + 1 : mp, mp, base, size); n++; }
    cur = next; }
  CloseHandle(h); return n; }
static void live_modules(void) {
  FILE *f = csvopen("modules.csv", "pid,process,module,path,base_address,size"); if (!f) { item("LIVE-MOD", "loaded modules of every process", "FAILED", "cannot write"); return; }
  HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); int n = 0, np = 0, denied = 0; if (s == INVALID_HANDLE_VALUE) { fclose(f); item("LIVE-MOD", "loaded modules of every process", "FAILED", "snapshot failed"); return; }
  typedef BOOL (WINAPI *iw_t)(HANDLE, PBOOL); iw_t iw = (iw_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsWow64Process");
  PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
  if (Process32FirstW(s, &pe)) do { DWORD pid = pe.th32ProcessID; if (pid == 0) continue; np++; char pn[800]; w2u(pe.szExeFile, pn, sizeof pn);
      BOOL w32 = !IS64; if (IS64 && iw) { HANDLE h = OpenProcess(0x1000, FALSE, pid); if (!h) h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid); if (h) { if (!iw(h, &w32)) w32 = FALSE; CloseHandle(h); } }
      if (!w32) { int k = mods64(f, pid, pn); if (k < 0) denied++; else n += k; continue; }
      HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid); if (ms == INVALID_HANDLE_VALUE) { denied++; continue; }
      MODULEENTRY32W me; me.dwSize = sizeof me; char mn[800], mp[PM];
      if (Module32FirstW(ms, &me)) do { w2u(me.szModule, mn, sizeof mn); w2u(me.szExePath, mp, sizeof mp); mod_row(f, pid, pn, mn, mp, (uint64_t)(uintptr_t)me.modBaseAddr, (unsigned long)me.modBaseSize); n++; } while (Module32NextW(ms, &me));
      CloseHandle(ms); } while (Process32NextW(s, &pe));
  CloseHandle(s); fclose(f); char d[160]; snprintf(d, sizeof d, "modules.csv, %d modules of %d processes (%d processes not readable, normal for protected system processes)", n, np - denied, denied); item("LIVE-MOD", "loaded modules of every process", n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- digital signature of one open file (embedded, then catalog) */
typedef LONG (WINAPI *wvt_t)(HWND, GUID *, LPVOID); typedef CRYPT_PROVIDER_DATA *(WINAPI *wpd_t)(HANDLE); typedef CRYPT_PROVIDER_SGNR *(WINAPI *wsg_t)(CRYPT_PROVIDER_DATA *, DWORD, BOOL, DWORD); typedef CRYPT_PROVIDER_CERT *(WINAPI *wct_t)(CRYPT_PROVIDER_SGNR *, DWORD);
typedef BOOL (WINAPI *caq_t)(HCATADMIN *, const GUID *, DWORD); typedef BOOL (WINAPI *caq2_t)(HCATADMIN *, const GUID *, PCWSTR, PVOID, DWORD); typedef BOOL (WINAPI *cha_t)(HANDLE, DWORD *, BYTE *, DWORD); typedef BOOL (WINAPI *cha2_t)(HCATADMIN, HANDLE, DWORD *, BYTE *, DWORD);
typedef HCATINFO (WINAPI *cen_t)(HCATADMIN, BYTE *, DWORD, DWORD, HCATINFO *); typedef BOOL (WINAPI *cin_t)(HCATINFO, CATALOG_INFO *, DWORD); typedef BOOL (WINAPI *crc_t)(HCATADMIN, HCATINFO, DWORD); typedef BOOL (WINAPI *crl_t)(HCATADMIN, DWORD); typedef DWORD (WINAPI *cgn_t)(PCCERT_CONTEXT, DWORD, DWORD, void *, LPWSTR, DWORD);
typedef BOOL (WINAPI *fsd_t)(PVOID *); typedef BOOL (WINAPI *fsr_t)(PVOID);
/* the Windows 8 form of WINTRUST_CATALOG_INFO: the catalog context is needed for SHA-256 catalogs; older systems get the shorter size */
typedef struct { WINTRUST_CATALOG_INFO i; HCATADMIN admin; } wcat8;
static struct { wvt_t verify; wpd_t pd; wsg_t sg; wct_t ct; caq_t acq; caq2_t acq2; cha_t hash; cha2_t hash2; cen_t en; cin_t inf; crc_t rcat; crl_t rel; cgn_t name; HCATADMIN a1, a256; int ok; } SG;
static fsd_t FS_OFF; static fsr_t FS_ON;
static void sig_init(void) {                                        /* called with the normal 32-bit view of System32: the libraries are 32-bit */
  HMODULE w = LoadLibraryA("wintrust.dll"), c = LoadLibraryA("crypt32.dll"); if (!w || !c) return;
#define G(f, t, m, n) SG.f = (t)(void *)GetProcAddress(m, n)
  G(verify, wvt_t, w, "WinVerifyTrust"); G(pd, wpd_t, w, "WTHelperProvDataFromStateData"); G(sg, wsg_t, w, "WTHelperGetProvSignerFromChain"); G(ct, wct_t, w, "WTHelperGetProvCertFromChain"); G(acq, caq_t, w, "CryptCATAdminAcquireContext"); G(acq2, caq2_t, w, "CryptCATAdminAcquireContext2");
  G(hash, cha_t, w, "CryptCATAdminCalcHashFromFileHandle"); G(hash2, cha2_t, w, "CryptCATAdminCalcHashFromFileHandle2"); G(en, cen_t, w, "CryptCATAdminEnumCatalogFromHash"); G(inf, cin_t, w, "CryptCATCatalogInfoFromContext"); G(rcat, crc_t, w, "CryptCATAdminReleaseCatalogContext"); G(rel, crl_t, w, "CryptCATAdminReleaseContext"); G(name, cgn_t, c, "CertGetNameStringW");
#undef G
  GUID sub = DRIVER_ACTION_VERIFY; if (SG.acq && !SG.acq(&SG.a1, &sub, 0)) SG.a1 = NULL;
  if (SG.acq2 && SG.hash2 && !SG.acq2(&SG.a256, &sub, L"SHA256", NULL, 0)) SG.a256 = NULL;
  SG.ok = SG.verify != NULL; }
static const char *sig_word(LONG r) {
  switch ((DWORD)r) { case 0: return "valid"; case 0x800B0100u: return "not signed"; case 0x80096010u: return "INVALID: file was changed after signing"; case 0x800B0109u: return "signed, root certificate not trusted here"; case 0x800B010Au: return "signed, certificate chain incomplete"; case 0x800B0101u: return "signed, certificate expired";
    case 0x800B010Cu: return "signed, certificate REVOKED"; case 0x800B0111u: return "signed, publisher BLOCKED on this system"; case 0x800B0004u: return "signed, not trusted"; case 0x800B0003u: case 0x800B0001u: return "file type has no signature"; default: return NULL; } }
static LONG sig_run(WINTRUST_DATA *wd, char *signer, size_t sn) {
  GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2; wd->cbStruct = sizeof *wd; wd->dwUIChoice = WTD_UI_NONE; wd->fdwRevocationChecks = WTD_REVOKE_NONE; wd->dwStateAction = WTD_STATEACTION_VERIFY; wd->dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
  LONG r = SG.verify((HWND)INVALID_HANDLE_VALUE, &act, wd);
  if (signer && SG.pd && SG.sg && SG.ct && SG.name && wd->hWVTStateData) { CRYPT_PROVIDER_DATA *pd = SG.pd(wd->hWVTStateData); CRYPT_PROVIDER_SGNR *s = pd ? SG.sg(pd, 0, FALSE, 0) : NULL; CRYPT_PROVIDER_CERT *c = s ? SG.ct(s, 0) : NULL;
    if (c && c->pCert) { wchar_t nm[300]; nm[0] = 0; SG.name(c->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, nm, 300); w2u(nm, signer, (int)sn); one_line(signer); } }
  wd->dwStateAction = WTD_STATEACTION_CLOSE; SG.verify((HWND)INVALID_HANDLE_VALUE, &act, wd); return r; }
/* h: open for reading. kind: "embedded" or "catalog" */
static void sig_check(HANDLE h, const char *path, char *status, size_t stn, char *signer, size_t sn, const char **kind) {
  status[0] = signer[0] = 0; *kind = ""; if (!SG.ok) { snprintf(status, stn, "not checked"); return; }
  wchar_t wp[PM]; u2w(path, wp, PM); WINTRUST_FILE_INFO fi; memset(&fi, 0, sizeof fi); fi.cbStruct = sizeof fi; fi.pcwszFilePath = wp; fi.hFile = h; SetFilePointer(h, 0, NULL, FILE_BEGIN);
  WINTRUST_DATA wd; memset(&wd, 0, sizeof wd); wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi; LONG r = sig_run(&wd, signer, sn); if ((DWORD)r != 0x800B0100u) *kind = "embedded";
  for (int t = 0; t < 2 && (DWORD)r == 0x800B0100u && SG.en && SG.inf && SG.rcat; t++) {   /* most Windows files are signed through a catalog */
    HCATADMIN a = t ? SG.a1 : SG.a256; if (!a) continue; BYTE hb[64]; DWORD hl = sizeof hb; SetFilePointer(h, 0, NULL, FILE_BEGIN);
    if (!(t ? (SG.hash && SG.hash(h, &hl, hb, 0)) : SG.hash2(a, h, &hl, hb, 0))) continue;
    HCATINFO ci = SG.en(a, hb, hl, 0, NULL); if (!ci) continue;
    CATALOG_INFO cf; memset(&cf, 0, sizeof cf); cf.cbStruct = sizeof cf;
    if (SG.inf(ci, &cf, 0)) { wchar_t tag[140]; for (DWORD i = 0; i < hl; i++) _snwprintf(tag + i * 2, 3, L"%02X", hb[i]); tag[hl * 2] = 0;
      wcat8 w8; memset(&w8, 0, sizeof w8); w8.i.cbStruct = SG.a256 ? sizeof w8 : sizeof w8.i; w8.admin = a; w8.i.pcwszCatalogFilePath = cf.wszCatalogFile; w8.i.pcwszMemberTag = tag; w8.i.pcwszMemberFilePath = wp; w8.i.hMemberFile = h; w8.i.pbCalculatedFileHash = hb; w8.i.cbCalculatedFileHash = hl;
      memset(&wd, 0, sizeof wd); wd.dwUnionChoice = WTD_CHOICE_CATALOG; wd.pCatalog = &w8.i; SetFilePointer(h, 0, NULL, FILE_BEGIN); r = sig_run(&wd, signer, sn); *kind = "catalog"; }
    SG.rcat(a, ci, 0); }
  const char *wdw = sig_word(r); if (wdw) snprintf(status, stn, "%s", wdw); else snprintf(status, stn, "not verified (0x%08lX)", (unsigned long)r); }

/* ---------------------------------------------------------------- work that opens many files runs in its own thread with a time limit
 * A file system filter (antivirus, cloud storage) can block an open for a long time; the collection must go on. */
static volatile LONG VABORT; static int VN, VBAD; static volatile LONG VLIMIT;
typedef struct { DWORD (*fn)(void); } vjob;
static DWORD WINAPI vis_thread(LPVOID a) {
  HMODULE k = GetModuleHandleA("kernel32.dll"); FS_OFF = (fsd_t)(void *)GetProcAddress(k, "Wow64DisableWow64FsRedirection"); FS_ON = (fsr_t)(void *)GetProcAddress(k, "Wow64RevertWow64FsRedirection");
  static int once; if (!once) { once = 1; sig_init(); }
  return ((vjob *)a)->fn(); }
static int vis_run(DWORD (*fn)(void), int limit_sec) {                /* 0 = complete, 1 = stopped at the limit, 2 = the thread did not come back */
  static int stuck; if (stuck) return 2;
  static vjob j; j.fn = fn; VABORT = 0; VLIMIT = 0; VN = VBAD = 0; HANDLE h = CreateThread(NULL, 0, vis_thread, &j, 0, NULL); if (!h) return 2;
  DWORD t0 = GetTickCount(); int late = 0; while (WaitForSingleObject(h, 500) == WAIT_TIMEOUT) if (STOP || GetTickCount() - t0 > (DWORD)limit_sec * 1000) { late = 1; break; }
  if (late) { VABORT = 1; if (WaitForSingleObject(h, 60000) == WAIT_TIMEOUT) { stuck = 1; CloseHandle(h); return 2; } }
  CloseHandle(h); return (late || VLIMIT) ? 1 : 0; }

/* the worker thread keeps the normal 32-bit view of System32 (the signature libraries need it) and switches to the real one only to open or list */
static int view_real(PVOID *old) { return FS_OFF && FS_ON && FS_OFF(old); }
static HANDLE open_ro(const char *path) { wchar_t w[PM]; u2wp(path, w, PM); PVOID old = NULL; int sw = view_real(&old); HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL); if (sw) FS_ON(old); return h; }
/* hashes and signature of one file */
typedef struct { char sha[65], md5[33], sha1[41], st[80], sg[300]; const char *kind; int pe, ok; } fpr;
static void file_print(const char *path, int all, fpr *r) {
  static BYTE buf[1 << 18]; memset(r, 0, sizeof *r); r->kind = "";
  HANDLE h = open_ro(path);
  if (h == INVALID_HANDLE_VALUE) return;
  dualhash d; dual_init(&d); sha1_ctx s1; sha1_init(&s1); DWORD got; int first = 1; BOOL rd;
  while ((rd = ReadFile(h, buf, sizeof buf, &got, NULL)) != 0 && got && !VABORT) { if (first) { r->pe = got > 1 && buf[0] == 'M' && buf[1] == 'Z'; first = 0; } dual_update(&d, buf, got); sha1_update(&s1, buf, got); }
  if (rd && !VABORT) { dual_final(&d, r->sha, r->md5); sha1_final(&s1, r->sha1); r->ok = 1; if (r->pe || all) sig_check(h, path, r->st, sizeof r->st, r->sg, sizeof r->sg, &r->kind); }
  CloseHandle(h); }

#include "pe.inc"

/* ---------------------------------------------------------------- signatures of everything that runs or starts */
typedef struct { char *p; int use; } spath; static spath *SP; static int NSP, CSP;
static void sp_add(const char *p, int use) {
  if (!isalpha((unsigned char)p[0]) || p[1] != ':' || p[2] != '\\') return;
  for (int i = 0; i < NSP; i++) if (!_stricmp(SP[i].p, p)) { SP[i].use |= use; return; }
  if (NSP == CSP) { int nc = CSP ? CSP * 2 : 2048; spath *t = (spath *)realloc(SP, (size_t)nc * sizeof *t); if (!t) return; SP = t; CSP = nc; }
  SP[NSP].p = _strdup(p); if (SP[NSP].p) { SP[NSP].use = use; NSP++; } }
/* the program file inside a service command: quotes, \SystemRoot\, \??\, "system32\..." and unquoted paths with spaces */
static int svc_image(const char *cmd, char *o, size_t n) {
  char t[PM], x[PM]; wchar_t w[PM], e[PM]; const char *c = cmd; while (*c == ' ') c++; if (!*c) return 0;
  if (*c == '"') { snprintf(t, sizeof t, "%s", c + 1); char *q = strchr(t, '"'); if (q) *q = 0; } else snprintf(t, sizeof t, "%s", c);
  const char *b = t; if (!strncmp(b, "\\??\\", 4)) b += 4;
  if (!_strnicmp(b, "\\SystemRoot\\", 12)) snprintf(x, sizeof x, "%s\\Windows\\%s", DRV, b + 12); else if (!_strnicmp(b, "system32\\", 9) || !_strnicmp(b, "SysWOW64\\", 9)) snprintf(x, sizeof x, "%s\\Windows\\%s", DRV, b); else snprintf(x, sizeof x, "%s", b);
  u2w(x, w, PM); DWORD k = ExpandEnvironmentStringsW(w, e, PM); if (!k || k > PM) return 0;
  w2u(e, x, sizeof x);
  if (*c == '"') { snprintf(o, n, "%s", x); return 1; }
  for (char *p = x; ; p++) if (*p == ' ' || !*p) { char s = *p; *p = 0; wchar_t wp[PM]; u2wp(x, wp, PM); DWORD a = GetFileAttributesW(wp); if (a == INVALID_FILE_ATTRIBUTES && !strchr(strrchr(x, '\\') ? strrchr(x, '\\') : x, '.')) { char xe[PM + 8]; snprintf(xe, sizeof xe, "%s.exe", x); u2wp(xe, wp, PM); a = GetFileAttributesW(wp); if (a != INVALID_FILE_ATTRIBUTES && strlen(xe) < n) { snprintf(o, n, "%s", xe); return 1; } }
      if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) { snprintf(o, n, "%s", x); return 1; }
      if (!s) break;
      *p = s; }
  return 0; }
static void sp_csv(const char *name, const char *col, int use) {
  char p[PM]; snprintf(p, sizeof p, "%s\\live\\%s", WORK, name); FILE *f = fopen_u(p, L"rb"); if (!f) return; char *b = NULL, *fl[AN_MAXF]; size_t cap = 0; char *l = line_read(f, &b, &cap); int ci = -1; if (l) { int n = csv_split(l, fl, AN_MAXF); ci = col_of(fl, n, col); }
  while (ci >= 0 && (l = line_read(f, &b, &cap)) != NULL) { int n = csv_split(l, fl, AN_MAXF); if (ci >= n || !fl[ci][0]) continue; char img[PM]; if (use == 2) { if (svc_image(fl[ci], img, sizeof img)) sp_add(img, use); } else sp_add(fl[ci], use); }
  free(b); fclose(f); }
static FILE *VF; static int NUNS, NINV;
static DWORD sign_work(void) {
  for (int i = 0; i < NSP && !VABORT; i++) { static fpr r; file_print(SP[i].p, 1, &r); if (VABORT) break; csvq(VF, SP[i].p); int u = SP[i].use;
    fprintf(VF, ",%s%s%s%s%s,", u & 1 ? "process" : "", (u & 1) && (u & 2) ? " + " : "", u & 2 ? "service or driver" : "", (u & 3) && (u & 4) ? " + " : "", u & 4 ? "loaded library" : ""); csvq(VF, r.ok ? r.st : "file not readable"); fputc(',', VF); csvq(VF, r.sg); fprintf(VF, ",%s,%s,%s,%s\n", r.kind, r.sha, r.md5, r.sha1);
    if (r.ok && r.pe) pe_row(SP[i].p, r.sha, strcmp(r.st, "valid") || strncmp(r.sg, "Microsoft", 9)); VN++; if (!r.ok) VBAD++; else if (!strcmp(r.st, "not signed")) NUNS++; else if (!strncmp(r.st, "INVALID", 7)) NINV++; }
  return 0; }
static void live_signatures(void) {
  const char *what = "digital signatures of running programs, services, drivers and loaded libraries"; char p[PM], d[300];
  snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\signatures.csv", WORK);
  sp_csv("processes.csv", "image_path", 1); sp_csv("services.csv", "binary_path", 2); sp_csv("kernel-modules.csv", "path", 2); sp_csv("modules.csv", "path", 4);
  if (!NSP) { item("PARSE-SIGN", what, "EMPTY", "no program path in the live data"); return; }
  VF = fopen_u(p, L"wb"); if (!VF) { item("PARSE-SIGN", what, "FAILED", "cannot write"); return; }
  fprintf(VF, "path,used_as,signature,signer,signature_kind,sha256,md5,sha1\n"); pe_open(); int r = vis_run(sign_work, 2700); if (r != 2) { fclose(VF); VF = NULL; if (PEF) fclose(PEF); PEF = NULL; }
  if (r != 2 && !SG.ok) { item("PARSE-SIGN", what, "PARTIAL", "signatures.csv has the hashes; the signature functions of Windows are not available"); return; }
  snprintf(d, sizeof d, "signatures.csv, %d of %d files; %d not signed, %d changed after signing, %d not readable; checked offline (no revocation check)%s", VN, NSP, NUNS, NINV, VBAD, r ? "; stopped early" : "");
  item("PARSE-SIGN", what, r == 2 ? "TIMEOUT" : r ? "PARTIAL" : "OK", d); }

/* ---------------------------------------------------------------- user files: Desktop, Downloads, Documents, Temp */
#define UF_MAX 200000
#define UF_HASHMAX (1024ULL << 20)
static int NMOTW, NCLOUD, NBIG;
static void motw(const char *path, char *zone, size_t zn, char *host, size_t hn, char *ref, size_t rn) {   /* the Zone.Identifier stream that browsers and mail programs add */
  zone[0] = host[0] = ref[0] = 0; char s[PM + 24], b[8192]; if (snprintf(s, sizeof s, "%s:Zone.Identifier", path) >= PM) return;
  HANDLE h = open_ro(s); if (h == INVALID_HANDLE_VALUE) return;
  DWORD got = 0; if (!ReadFile(h, b, sizeof b - 1, &got, NULL)) got = 0;
  CloseHandle(h); b[got] = 0;
  for (char *l = strtok(b, "\r\n"); l; l = strtok(NULL, "\r\n")) { if (!strncmp(l, "ZoneId=", 7)) snprintf(zone, zn, "%s", l + 7); else if (!strncmp(l, "HostUrl=", 8)) snprintf(host, hn, "%s", l + 8); else if (!strncmp(l, "ReferrerUrl=", 12)) snprintf(ref, rn, "%s", l + 12); } }
static const char *zone_word(const char *z) { switch (z[0]) { case '0': return "0 this computer"; case '1': return "1 local network"; case '2': return "2 trusted site"; case '3': return "3 internet"; case '4': return "4 restricted site"; default: return z; } }
/* folders that were read: a moved folder can be inside another one */
static char UFR[600][PM]; static int NUFR, NUFNET, NUFMOV;
static int uf_seen(const char *p, int inside) { for (int i = 0; i < NUFR; i++) { size_t n = strlen(UFR[i]); if (!_strnicmp(p, UFR[i], n) && (!p[n] || (inside && (p[n] == '\\' || UFR[i][n - 1] == '\\')))) return 1; } return 0; }
static void file_owner(const char *path, char *o, size_t n) {
  static DWORD buf[4096]; DWORD need = 0; PSID s = NULL; BOOL def; wchar_t w[PM]; o[0] = 0; u2wp(path, w, PM);
  if (GetFileSecurityW(w, OWNER_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)buf, sizeof buf, &need) && GetSecurityDescriptorOwner((PSECURITY_DESCRIPTOR)buf, &s, &def) && s) sid_name(s, o, n); }
static void uf_scan(const char *dir, int depth) {
  wchar_t *w = (wchar_t *)malloc(2 * PM * sizeof *w); char *sub = (char *)malloc(PM); WIN32_FIND_DATAW fd; if (!w || !sub || depth > 64) { free(w); free(sub); return; }
  u2wp(dir, w, PM); size_t L = wcslen(w); if (L + 3 > PM) { free(w); free(sub); return; } wcscpy(w + L, L"\\*"); PVOID old = NULL; int sw = view_real(&old); HANDLE h = FindFirstFileW(w, &fd); if (sw) FS_ON(old); free(w); if (h == INVALID_HANDLE_VALUE) { free(sub); return; }
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    char nm[800]; w2u(fd.cFileName, nm, sizeof nm); if (snprintf(sub, PM, "%s\\%s", dir, nm) >= PM) { VBAD++; continue; }
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!link_dir(&fd) && !own_path(sub) && !uf_seen(sub, 0)) uf_scan(sub, depth + 1); continue; }
    if (VN >= UF_MAX) { VLIMIT = 1; break; }
    static fpr r; static char zn[64], ho[4096], re[4096]; memset(&r, 0, sizeof r); r.kind = ""; zn[0] = ho[0] = re[0] = 0; const char *note = ""; uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow; char c[40], m[40]; ft_str(&fd.ftCreationTime, c, sizeof c); ft_str(&fd.ftLastWriteTime, m, sizeof m);
    if (fd.dwFileAttributes & (0x1000 | 0x40000 | 0x400000)) { note = "only in the cloud: not opened, so nothing is downloaded"; NCLOUD++; }   /* offline, recall on open, recall on data access */
    else { motw(sub, zn, sizeof zn, ho, sizeof ho, re, sizeof re); if (zn[0]) NMOTW++;
      if (sz > UF_HASHMAX) { note = "larger than 1 GB: not hashed"; NBIG++; } else { file_print(sub, 0, &r); if (VABORT) break; if (!r.ok) { note = "not readable (in use or access denied)"; VBAD++; } } }
    csvq(VF, sub); fprintf(VF, ",%llu,%s,%s,%s,%s,%s,", (unsigned long long)sz, c, m, r.sha, r.md5, r.ok ? (r.pe ? "yes" : "no") : ""); csvq(VF, r.st); fputc(',', VF); csvq(VF, r.sg); fputc(',', VF); csvq(VF, zone_word(zn)); fputc(',', VF); one_line(ho); csvq(VF, ho); fputc(',', VF); one_line(re); csvq(VF, re); char ow[400]; file_owner(sub, ow, sizeof ow); fprintf(VF, ",%s,%s,", note, r.sha1); csvq(VF, ow); fputc('\n', VF); VN++; if (r.ok && r.pe) pe_row(sub, r.sha, strcmp(r.st, "valid") || strncmp(r.sg, "Microsoft", 9));
  } while (!VABORT && FindNextFileW(h, &fd));
  FindClose(h); free(sub); }
static void uf_root(const char *p) { wchar_t w[PM]; u2wp(p, w, PM); PVOID old = NULL; int sw = view_real(&old); DWORD a = GetFileAttributesW(w); if (sw) FS_ON(old); if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) return;
  if (a & FILE_ATTRIBUTE_REPARSE_POINT) { WIN32_FIND_DATAW fd; sw = view_real(&old); HANDLE h = FindFirstFileW(w, &fd); if (sw) FS_ON(old); if (h == INVALID_HANDLE_VALUE) return; FindClose(h); if (link_dir(&fd)) return; }   /* a cloud folder is read, a link is not */
  if (uf_seen(p, 1) || own_path(p)) return;
  if (NUFR < (int)(sizeof UFR / sizeof UFR[0])) snprintf(UFR[NUFR++], PM, "%s", p);
  uf_scan(p, 0); }
/* Desktop, Documents and Downloads that the user or a policy moved to another folder: written in the registry of the user (the copied NTUSER.DAT) */
static void uf_moved(const char *prof) {
  static const char *const nm[] = { "Desktop", "Personal", "{374DE290-123F-4565-9164-39C4925E467B}", "{F42EE2D3-909F-4907-8871-4C22FC0BF756}", "{7D83EE9B-2244-4E70-B1F5-5393042AF1E4}" }; char p[PM], v[PM], q[PM]; hive h; memset(&h, 0, sizeof h);
  if (snprintf(p, sizeof p, "%s\\raw\\files\\%c%s\\NTUSER.DAT", WORK, prof[0], prof + 2) >= PM || !hive_load(p, &h)) return;
  uint32_t k = hfind(&h, r32(h.d + 0x24), "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders");
  for (size_t i = 0; k != 0xFFFFFFFFu && i < sizeof nm / sizeof nm[0] && !VABORT; i++) { if (!hval(&h, k, nm[i], v, sizeof v, NULL) || !v[0]) continue;
    if (!_strnicmp(v, "%USERPROFILE%", 13)) { if (snprintf(q, sizeof q, "%s%s", prof, v + 13) >= PM) continue; } else if (!_strnicmp(v, "%SystemDrive%", 13)) { if (snprintf(q, sizeof q, "%s%s", DRV, v + 13) >= PM) continue; } else snprintf(q, sizeof q, "%s", v);
    size_t l = strlen(q); while (l > 3 && q[l - 1] == '\\') q[--l] = 0;
    if (q[0] == '\\') { NUFNET++; logf_("USER FILES moved folder on the network, not read: %s", q); continue; }
    if (!isalpha((unsigned char)q[0]) || q[1] != ':' || q[2] != '\\' || strchr(q, '%')) continue;
    if (IMG && _strnicmp(q, prof, strlen(prof))) { if (toupper((unsigned char)q[0]) != IMG_ROOT) { logf_("USER FILES moved folder on another drive of the examined computer, not read: %s", q); continue; } q[0] = DRV[0]; }
    wchar_t rt[8]; _snwprintf(rt, 8, L"%c:\\", q[0]); if (GetDriveTypeW(rt) == DRIVE_REMOTE && !IMG) { NUFNET++; logf_("USER FILES moved folder on a network drive, not read: %s", q); continue; }
    if (!uf_seen(q, 1)) { int b = VN; uf_root(q); if (VN > b) NUFMOV++; } }
  free(h.d); }
static DWORD uf_work(void) {
  static const char *const sub[] = { "Desktop", "Downloads", "Documents", "AppData\\Local\\Temp", "My Documents", "Local Settings\\Temp" }; char p[PM];   /* the last two: Windows 2003 / XP */
  for (int u = 0; u < NPROF && !VABORT; u++) { const char *bn = strrchr(PROF[u], '\\'); if (bn && !_stricmp(bn + 1, "Public")) { uf_root(PROF[u]); continue; }
    for (size_t i = 0; i < sizeof sub / sizeof sub[0] && !VABORT; i++) if (snprintf(p, sizeof p, "%s\\%s", PROF[u], sub[i]) < PM) uf_root(p);
    /* OneDrive, and OneDrive of a company ("OneDrive - Name") */
    WIN32_FIND_DATAW fd; wchar_t w[PM]; if (snprintf(p, sizeof p, "%s\\OneDrive*", PROF[u]) >= PM) continue; u2wp(p, w, PM); HANDLE h = FindFirstFileW(w, &fd);
    if (h != INVALID_HANDLE_VALUE) { do { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || link_dir(&fd)) continue; static const char *const od[] = { "Desktop", "Documents", "Downloads" }; char nm[800]; w2u(fd.cFileName, nm, sizeof nm); for (int i = 0; i < 3 && !VABORT; i++) if (snprintf(p, sizeof p, "%s\\%s\\%s", PROF[u], nm, od[i]) < PM) uf_root(p); } while (!VABORT && FindNextFileW(h, &fd)); FindClose(h); }
    if (!VABORT) uf_moved(PROF[u]); }
  static const char *const tmp[] = { "Windows\\Temp", "Windows\\SystemTemp", "Temp" }; for (int i = 0; i < 3 && !VABORT; i++) { snprintf(p, sizeof p, "%s\\%s", DRV, tmp[i]); uf_root(p); }
  return 0; }
static void user_files(void) {
  const char *what = "user files (Desktop, Downloads, Documents, Temp, Public): hashes, signature, download source"; char p[PM], d[400]; if (no_space("PARSE-UFILES", what, 0)) return;
  snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\user-files.csv", WORK); NUFR = NUFNET = NUFMOV = 0; VF = fopen_u(p, L"wb"); if (!VF) { item("PARSE-UFILES", what, "FAILED", "cannot write"); return; }
  fprintf(VF, "path,size,created_utc,modified_utc,sha256,md5,is_program,signature,signer,download_zone,download_url,referrer_url,note,sha1,owner\n"); pe_open(); int r = vis_run(uf_work, 2700); if (r != 2) { fclose(VF); VF = NULL; if (PEF) fclose(PEF); PEF = NULL; }
  snprintf(d, sizeof d, "user-files.csv, %d files listed (the files are not copied; the C0F folder itself is left out); %d with a download mark, %d only in the cloud, %d above 1 GB, %d not readable; %d moved folder(s) read, %d on the network not read%s", VN, NMOTW, NCLOUD, NBIG, VBAD, NUFMOV, NUFNET, r ? "; stopped at the limit (45 minutes or 200000 files) or by the operator" : "");
  item("PARSE-UFILES", what, r == 2 ? "TIMEOUT" : r ? "PARTIAL" : VN ? "OK" : "EMPTY", d);
  snprintf(d, sizeof d, "program-files.csv, %d program files (running programs, services, drivers, loaded libraries, user files); a high entropy (above 7) can mean packed or encrypted content", NPEF); item("PARSE-PE", "program files: sections, entropy, imports, exports, compile time", NPEF ? r ? "PARTIAL" : "OK" : "EMPTY", d); }

/* ---------------------------------------------------------------- Recycle Bin: the $I files that were copied (original path, size, time of deletion) */
static int recycle_one(FILE *o, const char *file, char vol, const char *sid, const char *name) {
  uint32_t n = 0; unsigned char *b = small_file(file, &n); if (!b) return 0; int ok = 0; uint64_t ver = 0, sz = 0, t = 0; static wchar_t w[33000]; static char u[100000];
  if (n >= 28) { memcpy(&ver, b, 8); memcpy(&sz, b + 8, 8); memcpy(&t, b + 16, 8); size_t off = 0, ch = 0;
    if (ver == 1) { off = 24; ch = (n - 24) / 2; if (ch > 260) ch = 260; } else if (ver == 2) { uint32_t c; memcpy(&c, b + 24, 4); off = 28; ch = c; if (ch > (n - 28) / 2) ch = (n - 28) / 2; }
    if (off) { if (ch > 32767) ch = 32767; memcpy(w, b + off, ch * 2); w[ch] = 0; w2u(w, u, sizeof u); one_line(u); FILETIME ft; ft.dwLowDateTime = (DWORD)t; ft.dwHighDateTime = (DWORD)(t >> 32); char ts[40], who[300] = "", live[PM]; ft_str(&ft, ts, sizeof ts);
      wchar_t ws[200]; PSID ps = NULL; u2w(sid, ws, 200); if (ConvertStringSidToSidW(ws, &ps)) { sid_name(ps, who, sizeof who); LocalFree(ps); }
      snprintf(live, sizeof live, "%c:\\$Recycle.Bin\\%s\\$R%s", vol, sid, name + 2);
      csvq(o, u); fprintf(o, ",%llu,%s,", (unsigned long long)sz, ts); csvq(o, who); fprintf(o, ",%s,", sid); csvq(o, live); fprintf(o, ",%s\n", exists(live) ? "yes" : "no"); ok = 1; } }
  free(b); return ok; }
static void parse_recycle(void) {
  const char *what = "Recycle Bin: original path, size and deletion time"; char p[PM], base[PM]; int n = 0, bad = 0; FILE *o = NULL;
  for (char v = 'A'; v <= 'Z'; v++) { snprintf(base, sizeof base, "%s\\raw\\files\\%c\\$Recycle.Bin", WORK, v); if (!exists(base)) continue;
    char pat[PM + 8]; wchar_t w[PM]; WIN32_FIND_DATAW fs, fi; snprintf(pat, sizeof pat, "%s\\*", base); u2wp(pat, w, PM); HANDLE hs = FindFirstFileW(w, &fs); if (hs == INVALID_HANDLE_VALUE) continue;
    do { if (fs.cFileName[0] == L'.' || !(fs.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
      char sid[300], nm[800], file[2 * PM]; w2u(fs.cFileName, sid, sizeof sid); if (snprintf(pat, sizeof pat, "%s\\%s\\$I*", base, sid) >= PM) continue; u2wp(pat, w, PM); HANDLE hi = FindFirstFileW(w, &fi); if (hi == INVALID_HANDLE_VALUE) continue;
      do { w2u(fi.cFileName, nm, sizeof nm); snprintf(file, sizeof file, "%s\\%s\\%s", base, sid, nm); if (strlen(file) >= PM) { bad++; continue; }
        if (!o) { snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\recycle-bin.csv", WORK); o = fopen_u(p, L"wb"); if (!o) break; fprintf(o, "original_path,size,deleted_utc,deleted_by,sid,content_file,content_still_there\n"); }
        if (recycle_one(o, file, v, sid, nm)) n++; else bad++; } while (FindNextFileW(hi, &fi));
      FindClose(hi); } while (FindNextFileW(hs, &fs));
    FindClose(hs); }
  /* records with a long name are stored under _long with a short name: long-paths.csv has the original path */
  for (char v = 'A'; v <= 'Z'; v++) { snprintf(base, sizeof base, "%s\\raw\\files\\%c\\_long\\long-paths.csv", WORK, v); FILE *lf = fopen_u(base, L"rb"); if (!lf) continue; static char ln[200100], op[100000], sp[2 * PM];
    while (fgets(ln, sizeof ln, lf)) { if (!csv_field(ln, 1, op, sizeof op) || _strnicmp(op + 1, ":\\$Recycle.Bin\\", 15) || !csv_field(ln, 0, sp, PM)) continue;
      char *sd = op + 16, *nm = strchr(sd, '\\'); if (!nm) continue; *nm++ = 0; if (strncmp(nm, "$I", 2) || strchr(nm, '\\')) continue;
      char file[3 * PM]; snprintf(file, sizeof file, "%s\\raw\\files\\%s", WORK, sp); if (strlen(file) >= PM) { bad++; continue; }
      if (!o) { snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\recycle-bin.csv", WORK); o = fopen_u(p, L"wb"); if (!o) break; fprintf(o, "original_path,size,deleted_utc,deleted_by,sid,content_file,content_still_there\n"); }
      if (recycle_one(o, file, op[0], sd, nm)) n++; else bad++; }
    fclose(lf); }
  if (o) fclose(o);
  char d[160]; snprintf(d, sizeof d, "recycle-bin.csv, %d deleted files and folders, %d records not readable", n, bad); item("PARSE-RECYCLE", what, n ? (bad ? "PARTIAL" : "OK") : bad ? "FAILED" : "EMPTY", n || bad ? d : "the Recycle Bin is empty"); }
#pragma GCC diagnostic pop
