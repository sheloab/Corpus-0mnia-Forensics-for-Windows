/* live3.inc - details that other live tables need: process names for the connection tables, every address and DNS server of an adapter,
 * interface names, logon sessions, facts of the system (time zone, last boot, PowerShell, hardware). Included by c0f.c before live_system.
 * Everything is loaded at run time and is optional: on an old Windows the column stays empty. */
#include <ntsecapi.h>
static void ip4(DWORD a, char *o);
static void ip6(const BYTE *a, DWORD scope, char *o, size_t cap);

/* ---------------------------------------------------------------- process id -> name and program file */
typedef struct { DWORD pid; char *name, *path; } pidrow;
static pidrow *PIDT; static int NPIDT; static DWORD PIDT_AT;
static void pids_free(void) { for (int i = 0; i < NPIDT; i++) { free(PIDT[i].name); free(PIDT[i].path); } free(PIDT); PIDT = NULL; NPIDT = 0; }
static void pids_load(void) {
  typedef BOOL (WINAPI *qf_t)(HANDLE, DWORD, LPWSTR, PDWORD); qf_t q = (qf_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryFullProcessImageNameW");
  pids_free(); PIDT_AT = GetTickCount(); HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (h == INVALID_HANDLE_VALUE) return;
  int cap = 0; PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
  if (Process32FirstW(h, &pe)) do {
      if (NPIDT == cap) { int nc = cap ? cap * 2 : 256; pidrow *t = (pidrow *)realloc(PIDT, (size_t)nc * sizeof *t); if (!t) break; PIDT = t; cap = nc; }
      char nm[800], pa[PM] = ""; w2u(pe.szExeFile, nm, sizeof nm); if (!pe.th32ProcessID) strcpy(nm, "System Idle Process");
      HANDLE p = q && pe.th32ProcessID > 4 ? OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pe.th32ProcessID) : NULL; if (p) { wchar_t wp[PM]; DWORD l = PM; if (q(p, 0, wp, &l)) w2u(wp, pa, sizeof pa); CloseHandle(p); }
      if (!pa[0] && pe.th32ProcessID > 4) { HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | 0x10 /* also 32-bit modules */, pe.th32ProcessID); if (s != INVALID_HANDLE_VALUE) { MODULEENTRY32W me; me.dwSize = sizeof me; if (Module32FirstW(s, &me)) w2u(me.szExePath, pa, sizeof pa); CloseHandle(s); } }   /* Windows XP and 2003 */
      PIDT[NPIDT].pid = pe.th32ProcessID; PIDT[NPIDT].name = _strdup(nm); PIDT[NPIDT].path = _strdup(pa); NPIDT++;
    } while (Process32NextW(h, &pe));
  CloseHandle(h); }
/* ",name,path": a connection can belong to a program that started after the list was made (the list is read once more) or that has ended */
static void pid_cols(FILE *f, DWORD pid) {
  for (int pass = 0; pass < 2; pass++) { for (int i = 0; i < NPIDT; i++) if (PIDT[i].pid == pid) { fputc(',', f); csvq(f, PIDT[i].name ? PIDT[i].name : ""); fputc(',', f); csvq(f, PIDT[i].path ? PIDT[i].path : ""); return; }
    if (pass || GetTickCount() - PIDT_AT < 1000) break;
    pids_load(); }
  fputs(",(process has ended),", f); }

/* ---------------------------------------------------------------- adapters: every address, DNS servers, state, speed */
static IP_ADAPTER_ADDRESSES_LH *ADA;
static void ada_load(HMODULE m) {
  typedef ULONG (WINAPI *gaa_t)(ULONG, ULONG, PVOID, void *, PULONG); gaa_t g = (gaa_t)(void *)GetProcAddress(m, "GetAdaptersAddresses"); ULONG sz = 32768, e = ERROR_BUFFER_OVERFLOW; free(ADA); ADA = NULL; if (!g) return;
  for (int i = 0; i < 4 && e == ERROR_BUFFER_OVERFLOW; i++) { sz += 8192; free(ADA); ADA = (IP_ADAPTER_ADDRESSES_LH *)calloc(1, sz); if (!ADA) return; e = g(0 /* IPv4 and IPv6 */, 0x10 | 0x2 | 0x4 /* prefixes; no anycast and multicast lists */, NULL, ADA, &sz); }
  if (e != NO_ERROR) { free(ADA); ADA = NULL; } }
static void sock_text(const void *sa, int len, char *o, size_t n) {   /* sockaddr_in and sockaddr_in6, read as bytes */
  const BYTE *b = (const BYTE *)sa; o[0] = 0; if (!b || len < 8) return;
  unsigned fam = b[0] | (unsigned)b[1] << 8; if (fam == 2) { DWORD a; char t[24]; memcpy(&a, b + 4, 4); ip4(a, t); snprintf(o, n, "%s", t); } else if (fam == 23 && len >= 28) { DWORD sc; memcpy(&sc, b + 24, 4); ip6(b + 8, (b[8] == 0xfe && (b[9] & 0xc0) == 0x80) ? sc : 0, o, n); } }
static const char *if_name(DWORD idx, int v6, char *o, size_t n) {   /* connection name of an interface number ("Ethernet", "Wi-Fi") */
  o[0] = 0; for (IP_ADAPTER_ADDRESSES_LH *a = ADA; a; a = a->Next) if ((v6 ? a->Ipv6IfIndex : a->IfIndex) == idx && a->FriendlyName) { w2u(a->FriendlyName, o, (int)n); break; }
  return o; }
/* ",connection_name,all_ip_addresses,all_gateways,dns_servers,dns_suffix,status,speed_bits_per_second,type,mtu,interface_index" */
static void ada_cols(FILE *f, const IP_ADAPTER_ADDRESSES_LH *a) {
  static const char *const st[] = { "", "up", "down", "testing", "unknown", "waiting", "not present", "lower layer down" }; char t[600], one[80]; size_t k;
  if (!a) { fputs(",,,,,,,,,,", f); return; }
  int lh = a->Length >= offsetof(IP_ADAPTER_ADDRESSES_LH, Ipv4Metric);   /* Windows Vista and later fill these fields */
  w2u(a->FriendlyName ? a->FriendlyName : L"", t, sizeof t); fputc(',', f); csvq(f, t);
  k = 0; t[0] = 0; for (IP_ADAPTER_UNICAST_ADDRESS_LH *u = a->FirstUnicastAddress; u && k + 60 < sizeof t; u = u->Next) { sock_text(u->Address.lpSockaddr, u->Address.iSockaddrLength, one, sizeof one); if (!one[0]) continue;
    k += (size_t)snprintf(t + k, sizeof t - k, "%s%s", k ? " | " : "", one); if (lh && u->Length > offsetof(IP_ADAPTER_UNICAST_ADDRESS_LH, OnLinkPrefixLength)) k += (size_t)snprintf(t + k, sizeof t - k, "/%u", (unsigned)u->OnLinkPrefixLength); }
  fputc(',', f); csvq(f, t);
  k = 0; t[0] = 0; if (lh) for (IP_ADAPTER_GATEWAY_ADDRESS_LH *u = a->FirstGatewayAddress; u && k + 60 < sizeof t; u = u->Next) { sock_text(u->Address.lpSockaddr, u->Address.iSockaddrLength, one, sizeof one); if (one[0]) k += (size_t)snprintf(t + k, sizeof t - k, "%s%s", k ? " | " : "", one); }
  fputc(',', f); csvq(f, t);
  k = 0; t[0] = 0; for (IP_ADAPTER_DNS_SERVER_ADDRESS_XP *u = a->FirstDnsServerAddress; u && k + 60 < sizeof t; u = u->Next) { sock_text(u->Address.lpSockaddr, u->Address.iSockaddrLength, one, sizeof one); if (one[0]) k += (size_t)snprintf(t + k, sizeof t - k, "%s%s", k ? " | " : "", one); }
  fputc(',', f); csvq(f, t);
  w2u(a->DnsSuffix ? a->DnsSuffix : L"", t, sizeof t); fputc(',', f); csvq(f, t); fprintf(f, ",%s,", (unsigned)a->OperStatus < 8 ? st[a->OperStatus] : "?");
  if (lh && a->TransmitLinkSpeed != ~0ULL) fprintf(f, "%llu", (unsigned long long)a->TransmitLinkSpeed);
  const char *ty = "other"; switch (a->IfType) { case 6: ty = "Ethernet"; break; case 71: ty = "Wi-Fi"; break; case 24: ty = "loopback"; break; case 131: ty = "tunnel"; break; case 23: ty = "PPP"; break; case 243: case 244: ty = "mobile"; break; case 53: ty = "virtual"; break; default: break; }
  fprintf(f, ",%s,", ty); if (a->Mtu != 0xFFFFFFFFu) fprintf(f, "%lu", (unsigned long)a->Mtu);
  fprintf(f, ",%lu", (unsigned long)(a->IfIndex ? a->IfIndex : a->Ipv6IfIndex)); }

/* ---------------------------------------------------------------- logon sessions of the security system: every logon that still exists, with its time and kind */
static void lsa_text(const LSA_UNICODE_STRING *s, char *o, size_t n) { wchar_t w[300]; size_t l = s->Length / 2; if (!s->Buffer || !l) { o[0] = 0; return; } if (l > 299) l = 299; memcpy(w, s->Buffer, l * 2); w[l] = 0; w2u(w, o, (int)n); }
static void fts(LONGLONG t, char *o, size_t n) { FILETIME ft; o[0] = 0; if (t <= 0 || t == 0x7FFFFFFFFFFFFFFFLL) return; ft.dwLowDateTime = (DWORD)t; ft.dwHighDateTime = (DWORD)(t >> 32); ft_str(&ft, o, n); }
static int logon_sessions(void) {
  typedef NTSTATUS (NTAPI *en_t)(PULONG, PLUID *); typedef NTSTATUS (NTAPI *gd_t)(PLUID, PSECURITY_LOGON_SESSION_DATA *); typedef NTSTATUS (NTAPI *fr_t)(PVOID); int n = 0;
  HMODULE m = LoadLibraryA("secur32.dll"); if (!m) return 0;
  en_t en = (en_t)(void *)GetProcAddress(m, "LsaEnumerateLogonSessions"); gd_t gd = (gd_t)(void *)GetProcAddress(m, "LsaGetLogonSessionData"); fr_t fr = (fr_t)(void *)GetProcAddress(m, "LsaFreeReturnBuffer"); FILE *f = csvopen("logon-sessions.csv", "logon_id,user,domain,sid,logon_type,logon_time_utc,session_id,package,logon_server");
  static const char *const lt[] = { "system", "", "interactive (at the computer)", "network", "batch (scheduled task)", "service", "proxy", "unlock", "network clear text", "new credentials (runas /netonly)", "remote interactive (RDP)", "cached interactive", "cached remote interactive", "cached unlock" };
  ULONG c = 0; PLUID l = NULL; if (f && en && gd && fr && en(&c, &l) == 0 && l) { for (ULONG i = 0; i < c; i++) { PSECURITY_LOGON_SESSION_DATA d = NULL; if (gd(&l[i], &d) != 0 || !d) continue;
      char u[900], dm[900], pk[900], sv[900], ts[48], sd[200] = ""; lsa_text(&d->UserName, u, sizeof u); lsa_text(&d->LogonDomain, dm, sizeof dm); lsa_text(&d->AuthenticationPackage, pk, sizeof pk); lsa_text(&d->LogonServer, sv, sizeof sv); fts(d->LogonTime.QuadPart, ts, sizeof ts);
      if (d->Sid) { LPWSTR s = NULL; if (ConvertSidToStringSidW(d->Sid, &s)) { w2u(s, sd, sizeof sd); LocalFree(s); } }
      fprintf(f, "0x%llx,", ((unsigned long long)(uint32_t)d->LogonId.HighPart << 32) | (uint32_t)d->LogonId.LowPart);   /* written like the event log writes TargetLogonId */ csvq(f, u); fputc(',', f); csvq(f, dm); fprintf(f, ",%s,", sd); csvq(f, d->LogonType < 14 ? lt[d->LogonType] : "?"); fprintf(f, ",%s,%lu,", ts, (unsigned long)d->Session); csvq(f, pk); fputc(',', f); csvq(f, sv); fputc('\n', f); n++; fr(d); }
    fr(l); }
  if (f) fclose(f);
  FreeLibrary(m); return n; }

/* ---------------------------------------------------------------- facts for system.csv */
static void fact(FILE *f, const char *k, const char *v) { if (!v[0]) return; fprintf(f, "%s,", k); csvq(f, v); fputc('\n', f); }
static void sys_facts(FILE *f, unsigned long long up_ms) {
  char a[600], k[300], t[48]; const char *tz = "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation";
  { FILETIME n; GetSystemTimeAsFileTime(&n); uint64_t v = ((uint64_t)n.dwHighDateTime << 32) | n.dwLowDateTime; v -= up_ms * 10000ULL; n.dwLowDateTime = (DWORD)v; n.dwHighDateTime = (DWORD)(v >> 32); ft_str(&n, t, sizeof t); fact(f, "last_boot_utc", t); }
  if (!reg_str(tz, "TimeZoneKeyName", a, sizeof a) || a[0] == '@') { reg_str(tz, "StandardName", a, sizeof a); }   /* before Vista only the name */
  fact(f, "time_zone", a); snprintf(k, sizeof k, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\%s", a); if (a[0] && reg_str(k, "Display", a, sizeof a)) fact(f, "time_zone_cities", a);
  { HANDLE p = NULL; BYTE b[512]; DWORD got = 0; if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &p)) { if (GetTokenInformation(p, TokenUser, b, sizeof b, &got)) { wchar_t n[256], d[256]; DWORD nl = 256, dl = 256; SID_NAME_USE u; char n8[700], d8[700]; if (LookupAccountSidW(NULL, ((TOKEN_USER *)(void *)b)->User.Sid, n, &nl, d, &dl, &u)) { w2u(n, n8, sizeof n8); w2u(d, d8, sizeof d8); snprintf(k, sizeof k, "%.140s\\%.140s", d8, n8); fact(f, "run_as_account", k); } } CloseHandle(p); } }
  if (reg_str("SOFTWARE\\Microsoft\\PowerShell\\3\\PowerShellEngine", "PowerShellVersion", a, sizeof a) || reg_str("SOFTWARE\\Microsoft\\PowerShell\\1\\PowerShellEngine", "PowerShellVersion", a, sizeof a)) fact(f, "windows_powershell_version", a);
  { HKEY h; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\PowerShellCore\\InstalledVersions", 0, KEY_READ | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS) { for (DWORD i = 0; i < 50; i++) { wchar_t n[200]; DWORD l = 200; char n8[600]; if (RegEnumKeyExW(h, i, n, &l, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break; w2u(n, n8, sizeof n8); snprintf(k, sizeof k, "SOFTWARE\\Microsoft\\PowerShellCore\\InstalledVersions\\%.200s", n8); if (reg_str(k, "SemanticVersion", a, sizeof a)) fact(f, "powershell_7_version", a); } RegCloseKey(h); } }
  static const char *const hw[][2] = { { "SystemManufacturer", "computer_maker" }, { "SystemProductName", "computer_model" }, { "SystemFamily", "computer_family" }, { "BIOSVendor", "bios_vendor" }, { "BIOSVersion", "bios_version" }, { "BIOSReleaseDate", "bios_date" }, { "BaseBoardManufacturer", "mainboard_maker" }, { "BaseBoardProduct", "mainboard_model" } };
  for (size_t i = 0; i < sizeof hw / sizeof hw[0]; i++) if (reg_str("HARDWARE\\DESCRIPTION\\System\\BIOS", hw[i][0], a, sizeof a)) fact(f, hw[i][1], a); }
