/* state.inc - live state that Windows offers only through COM: installed updates, BitLocker, Defender, WMI event subscriptions, scheduled tasks,
 * restore points and shadow copies. Read-only queries. ole32 and oleaut32 are loaded at run time. Included by c0f.c after visib.inc.
 * Every question runs in its own thread with a time limit: WMI can stop answering on a damaged system. */
#define COBJMACROS
#include <wbemcli.h>
#include <taskschd.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"

static const GUID G_LOC = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } }, GI_LOC = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } },
  G_CTX = { 0x674b6698, 0xee92, 0x11d0, { 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } }, GI_CTX = { 0x44aca674, 0xe8fc, 0x11d0, { 0xa0, 0x7c, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } },
  G_TS = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } }, GI_TS = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
static struct {
  HRESULT (WINAPI *init)(LPVOID, DWORD); void (WINAPI *uninit)(void); HRESULT (WINAPI *create)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *); HRESULT (WINAPI *sec)(PSECURITY_DESCRIPTOR, LONG, SOLE_AUTHENTICATION_SERVICE *, void *, DWORD, DWORD, void *, DWORD, void *);
  HRESULT (WINAPI *blanket)(IUnknown *, DWORD, DWORD, OLECHAR *, DWORD, DWORD, RPC_AUTH_IDENTITY_HANDLE, DWORD);
  BSTR (WINAPI *str)(const OLECHAR *); void (WINAPI *strfree)(BSTR); HRESULT (WINAPI *vclear)(VARIANTARG *); HRESULT (WINAPI *lb)(SAFEARRAY *, UINT, LONG *); HRESULT (WINAPI *ub)(SAFEARRAY *, UINT, LONG *); HRESULT (WINAPI *el)(SAFEARRAY *, LONG *, void *);
  int ok; } OL;
static int ole_load(void) {
  HMODULE o = LoadLibraryA("ole32.dll"), a = LoadLibraryA("oleaut32.dll"); if (!o || !a) return 0;
#define F(f, m, n) *(FARPROC *)(void *)&OL.f = GetProcAddress(m, n); if (!OL.f) return 0
  F(init, o, "CoInitializeEx"); F(uninit, o, "CoUninitialize"); F(create, o, "CoCreateInstance"); F(sec, o, "CoInitializeSecurity"); F(blanket, o, "CoSetProxyBlanket");
  F(str, a, "SysAllocString"); F(strfree, a, "SysFreeString"); F(vclear, a, "VariantClear"); F(lb, a, "SafeArrayGetLBound"); F(ub, a, "SafeArrayGetUBound"); F(el, a, "SafeArrayGetElement");
#undef F
  return OL.ok = 1; }

/* ---------------------------------------------------------------- one question = one thread with a time limit */
static struct { char st[16], det[500]; int (*fn)(void); } CJ; static volatile LONG CSTOP;
static void cj(const char *st, const char *fmt, ...) { va_list a; va_start(a, fmt); vsnprintf(CJ.det, sizeof CJ.det, fmt, a); va_end(a); snprintf(CJ.st, sizeof CJ.st, "%s", st); }
static DWORD WINAPI com_thread(LPVOID p) {
  (void)p; if (!OL.ok && !ole_load()) { cj("FAILED", "the COM libraries of Windows are not available"); return 1; }
  HRESULT h = OL.init(NULL, 0 /* COINIT_MULTITHREADED */); OL.sec(NULL, -1, NULL, NULL, 0, 3 /* impersonate */, NULL, 0, NULL);   /* "too late" is a harmless answer */
  CJ.fn(); if (SUCCEEDED(h)) OL.uninit();
  return 0; }
static int COM_STUCK;
/* run a question without an item of its own: 1 = it came back, 0 = it did not (or could not start) */
static int com_ask(int (*fn)(void), int limit) {
  if (COM_STUCK) return 0;
  CJ.fn = fn; CSTOP = 0; cj("FAILED", "no result"); HANDLE t = CreateThread(NULL, 0, com_thread, NULL, 0, NULL); if (!t) return 0;
  DWORD t0 = GetTickCount(); while (WaitForSingleObject(t, 250) == WAIT_TIMEOUT) if (STOP || GetTickCount() - t0 > (DWORD)limit * 1000) { CSTOP = 1; if (WaitForSingleObject(t, 20000) == WAIT_TIMEOUT) { COM_STUCK = 1; CloseHandle(t); return 0; } break; }
  CloseHandle(t); return 1; }
static void com_item(const char *id, const char *what, int (*fn)(void), int limit) {
  if (COM_STUCK) { item(id, what, "SKIPPED", "an earlier question to Windows (WMI or Task Scheduler) did not come back"); return; }
  CJ.fn = fn; CSTOP = 0; cj("FAILED", "no result"); HANDLE t = CreateThread(NULL, 0, com_thread, NULL, 0, NULL); if (!t) { item(id, what, "FAILED", "cannot start a thread"); return; }
  DWORD t0 = GetTickCount(); int late = 0; while (WaitForSingleObject(t, 250) == WAIT_TIMEOUT) if (STOP || GetTickCount() - t0 > (DWORD)limit * 1000) { late = 1; break; }
  if (late) { CSTOP = 1; if (WaitForSingleObject(t, 20000) == WAIT_TIMEOUT) { COM_STUCK = 1; CloseHandle(t); item(id, what, "TIMEOUT", "Windows did not answer in time; the rest of the collection continued"); return; } }
  CloseHandle(t); if (late && strcmp(CJ.st, "FAILED") && strcmp(CJ.st, "NOT_FOUND")) { size_t l = strlen(CJ.det); snprintf(CJ.det + l, sizeof CJ.det - l, "; stopped early"); item(id, what, "PARTIAL", CJ.det); return; }
  item(id, what, CJ.st, CJ.det); }

/* ---------------------------------------------------------------- WMI */
static int cim_date(const wchar_t *w, char *o, size_t n) {           /* yyyymmddHHMMSS.ffffff+mmm (local time and offset in minutes) to UTC */
  if (wcslen(w) != 25 || w[14] != L'.' || (w[21] != L'+' && w[21] != L'-')) return 0;
  for (int i = 0; i < 14; i++) if (w[i] < L'0' || w[i] > L'9') return 0;
  SYSTEMTIME s; memset(&s, 0, sizeof s); unsigned y, m, d, hh, mi, ss; if (swscanf(w, L"%4u%2u%2u%2u%2u%2u", &y, &m, &d, &hh, &mi, &ss) != 6) return 0;
  s.wYear = (WORD)y; s.wMonth = (WORD)m; s.wDay = (WORD)d; s.wHour = (WORD)hh; s.wMinute = (WORD)mi; s.wSecond = (WORD)ss; FILETIME f; if (!SystemTimeToFileTime(&s, &f)) return 0;
  ULONGLONG t = ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; t = (ULONGLONG)((LONGLONG)t - (LONGLONG)_wtoi(w + 21) * 600000000LL); f.dwLowDateTime = (DWORD)t; f.dwHighDateTime = (DWORD)(t >> 32); ft_str(&f, o, n); return o[0] != 0; }
/* text that does not fit is cut, never dropped: a long script inside a WMI subscription or a task is evidence */
static void w2u_cut(const wchar_t *w, char *o, size_t n) {
  size_t l = wcslen(w), m = (n - 40) / 3; int cut = l > m; if (cut) l = m;
  if (cut && l && (w[l - 1] & 0xfc00) == 0xd800) l--;               /* not between the two halves of one character */
  int k = l ? WideCharToMultiByte(CP_UTF8, 0, w, (int)l, o, (int)n - 40, NULL, NULL) : 0; o[k] = 0; if (cut) strcpy(o + k, " ...[cut by C0F]"); }
static void val_str(VARIANT *v, char *o, size_t n) {
  o[0] = 0; VARTYPE t = V_VT(v);
  if (t & VT_ARRAY) { LONG a = 0, b = -1; SAFEARRAY *s = V_ARRAY(v); size_t k = 0; if (!s || FAILED(OL.lb(s, 1, &a)) || FAILED(OL.ub(s, 1, &b))) return;
    for (LONG i = a; i <= b && k + 8 < n; i++) { const char *sep = i > a && (t & 0xff) != VT_UI1 ? " | " : "";
      if ((t & 0xff) == VT_BSTR) { BSTR x = NULL; if (SUCCEEDED(OL.el(s, &i, &x)) && x) { k += (size_t)snprintf(o + k, n - k, "%s", sep); if (k + 8 < n) { if (n - k > 100) w2u_cut(x, o + k, n - k); k += strlen(o + k); } OL.strfree(x); } }
      else if ((t & 0xff) == VT_UI1) { BYTE x = 0; if (SUCCEEDED(OL.el(s, &i, &x))) k += (size_t)snprintf(o + k, n - k, "%02x", x); }
      else if ((t & 0xff) == VT_I4) { LONG x = 0; if (SUCCEEDED(OL.el(s, &i, &x))) k += (size_t)snprintf(o + k, n - k, "%s%ld", sep, x); } }
    one_line(o); return; }
  switch (t) { case VT_BSTR: if (V_BSTR(v) && !cim_date(V_BSTR(v), o, n)) { if (n > 100) w2u_cut(V_BSTR(v), o, n); else w2u(V_BSTR(v), o, (int)n); } one_line(o); break; case VT_BOOL: snprintf(o, n, "%s", V_BOOL(v) ? "yes" : "no"); break; case VT_I4: snprintf(o, n, "%ld", V_I4(v)); break; case VT_I2: snprintf(o, n, "%d", V_I2(v)); break;
    case VT_UI1: snprintf(o, n, "%u", V_UI1(v)); break; case VT_R4: snprintf(o, n, "%g", (double)V_R4(v)); break; case VT_R8: snprintf(o, n, "%g", V_R8(v)); break; default: break; } }
static void wblanket(void *p) { OL.blanket((IUnknown *)p, 10, 0, NULL, 6 /* packet privacy: BitLocker asks for it */, 3, NULL, 0); }
/* rows of one WQL question go to a callback; the 64-bit provider is asked for, because this program is 32-bit. Returns rows, or the error in *err */
static IWbemServices *WSV; static IWbemContext *WCX;                    /* the connection of the question that runs now, for methods of its objects */
static int wmi_rows(const wchar_t *ns, const wchar_t *wql, void (*row)(IWbemClassObject *, void *), void *arg, HRESULT *err) {
  IWbemLocator *lo = NULL; IWbemServices *sv = NULL; IWbemContext *cx = NULL; IEnumWbemClassObject *en = NULL; int n = 0; BSTR bn = OL.str(ns), bq = OL.str(wql), bl = OL.str(L"WQL"), ba = OL.str(L"__ProviderArchitecture");
  HRESULT h = OL.create(&G_LOC, NULL, CLSCTX_INPROC_SERVER, &GI_LOC, (LPVOID *)&lo);
  if (SUCCEEDED(h) && IS64 && SUCCEEDED(OL.create(&G_CTX, NULL, CLSCTX_INPROC_SERVER, &GI_CTX, (LPVOID *)&cx))) { VARIANT v; memset(&v, 0, sizeof v); V_VT(&v) = VT_I4; V_I4(&v) = 64; IWbemContext_SetValue(cx, ba, 0, &v); }
  if (SUCCEEDED(h)) h = IWbemLocator_ConnectServer(lo, bn, NULL, NULL, NULL, 0x80 /* give up after 2 minutes */, NULL, cx, &sv);
  if (SUCCEEDED(h)) { wblanket(sv); h = IWbemServices_ExecQuery(sv, bl, bq, 0x30 /* forward only, return at once */, cx, &en); }
  WSV = sv; WCX = cx;
  if (SUCCEEDED(h)) { wblanket(en); while (!CSTOP) { IWbemClassObject *o = NULL; ULONG g = 0; HRESULT r = IEnumWbemClassObject_Next(en, 5000, 1, &o, &g); if (r == 0x40004 /* no row yet */) continue; if (FAILED(r)) { h = r; break; } if (r != 0 || !g) break; row(o, arg); n++; IWbemClassObject_Release(o); } }
  WSV = NULL; WCX = NULL; if (en) IEnumWbemClassObject_Release(en);
  if (sv) IWbemServices_Release(sv);
  if (cx) IWbemContext_Release(cx);
  if (lo) IWbemLocator_Release(lo);
  OL.strfree(bn); OL.strfree(bq); OL.strfree(bl); OL.strfree(ba); *err = h; return n; }
static void wget(IWbemClassObject *o, const wchar_t *name, char *s, size_t n) { VARIANT v; memset(&v, 0, sizeof v); s[0] = 0; if (SUCCEEDED(IWbemClassObject_Get(o, name, 0, &v, NULL, NULL))) { val_str(&v, s, n); OL.vclear(&v); } }
/* a table with fixed columns; the file is made only when there is a row */
typedef struct { const char *file; const wchar_t *const *col; int nc; FILE *f; } wtab;
static char WB[300000];
static void tab_row(IWbemClassObject *o, void *a) {
  wtab *t = (wtab *)a; if (!t->f) { char h[1200] = "", c[100]; size_t k = 0; for (int i = 0; i < t->nc; i++) { w2u(t->col[i], c, sizeof c); k += (size_t)snprintf(h + k, sizeof h - k, "%s%s", i ? "," : "", c); } t->f = csvopen(t->file, h); if (!t->f) return; }
  for (int i = 0; i < t->nc; i++) { wget(o, t->col[i], WB, sizeof WB); if (i) fputc(',', t->f); csvq(t->f, WB); } fputc('\n', t->f); }
static int wmi_table(const char *file, const wchar_t *ns, const wchar_t *cls, const wchar_t *const *col, int nc, HRESULT *e) { wchar_t q[300]; _snwprintf(q, 300, L"SELECT * FROM %ls", cls); q[299] = 0; wtab t = { file, col, nc, NULL }; int n = wmi_rows(ns, q, tab_row, &t, e); if (t.f) fclose(t.f); return n; }
#define COLS(a) (a), (int)(sizeof(a) / sizeof((a)[0]))
#define NO_CLASS(e) ((DWORD)(e) == 0x8004100Eu || (DWORD)(e) == 0x80041010u)   /* this Windows does not have the namespace or the class */

static int q_hotfix(void) {
  static const wchar_t *const c[] = { L"HotFixID", L"Description", L"InstalledOn", L"InstalledBy", L"Caption", L"ServicePackInEffect" }; HRESULT e; int n = wmi_table("hotfixes.csv", L"ROOT\\CIMV2", L"Win32_QuickFixEngineering", COLS(c), &e);
  if (n) cj(FAILED(e) ? "PARTIAL" : "OK", "hotfixes.csv, %d updates (only updates of Windows components; Office and other products are not in this list)", n); else cj(FAILED(e) ? "FAILED" : "EMPTY", FAILED(e) ? "WMI error 0x%08lx" : "no update is listed", (unsigned long)e);
  return n; }
/* call a method of the object o; one number can be given as input. Returns the answer object (to release) or NULL */
static IWbemClassObject *wmi_call(IWbemClassObject *o, const wchar_t *cls, const wchar_t *method, const wchar_t *arg, int val) {
  VARIANT p; memset(&p, 0, sizeof p); IWbemClassObject *in = NULL, *def = NULL, *c = NULL, *out = NULL; if (!WSV || FAILED(IWbemClassObject_Get(o, L"__PATH", 0, &p, NULL, NULL)) || V_VT(&p) != VT_BSTR) { OL.vclear(&p); return NULL; }
  BSTR bm = OL.str(method), bc = OL.str(cls); int go = 1;
  if (arg) { go = 0; if (SUCCEEDED(IWbemServices_GetObject(WSV, bc, 0, WCX, &c, NULL)) && c && SUCCEEDED(IWbemClassObject_GetMethod(c, method, 0, &def, NULL)) && def && SUCCEEDED(IWbemClassObject_SpawnInstance(def, 0, &in)) && in) { VARIANT v; memset(&v, 0, sizeof v); V_VT(&v) = VT_I4; V_I4(&v) = val; go = SUCCEEDED(IWbemClassObject_Put(in, arg, 0, &v, 0)); } }
  if (go && FAILED(IWbemServices_ExecMethod(WSV, V_BSTR(&p), bm, 0, WCX, in, &out, NULL))) out = NULL;
  if (in) IWbemClassObject_Release(in);
  if (def) IWbemClassObject_Release(def);
  if (c) IWbemClassObject_Release(c);
  OL.strfree(bm); OL.strfree(bc); OL.vclear(&p); return out; }
static FILE *BF; static int NBDE, NBOFF;
static const char *word(const char *v, const char *const *w, int n) { int i = atoi(v); return !isdigit((unsigned char)v[0]) ? "" : i >= 0 && i < n && w[i] ? w[i] : v; }
static void bde_row(IWbemClassObject *o, void *a) {
  (void)a; static const char *const ps[] = { "OFF", "on", "unknown (locked)" }, *const cs[] = { "fully decrypted", "fully encrypted", "encryption in progress", "decryption in progress", "encryption paused", "decryption paused" }, *const vt[] = { "system", "fixed data", "removable" },
    *const em[] = { "none", "AES 128 with diffuser", "AES 256 with diffuser", "AES 128", "AES 256", "hardware", "XTS-AES 128", "XTS-AES 256" };
  char l[40], d[300], p[20], c[20], m[20], t[20]; wget(o, L"DriveLetter", l, sizeof l); wget(o, L"DeviceID", d, sizeof d); wget(o, L"ProtectionStatus", p, sizeof p); wget(o, L"ConversionStatus", c, sizeof c); wget(o, L"EncryptionMethod", m, sizeof m); wget(o, L"VolumeType", t, sizeof t);
  if (!BF) BF = csvopen("bitlocker.csv", "drive,volume,protection,conversion,encryption_method,volume_type,lock_state,encrypted_percent,key_protectors");
  if (!BF) return;
  csvq(BF, l); fputc(',', BF); csvq(BF, d); fprintf(BF, ",%s,%s,%s,%s", word(p, ps, 3), word(c, cs, 6), word(m, em, 8), word(t, vt, 3)); NBDE++;
  static const char *const ls[] = { "unlocked", "locked" }; const wchar_t *cl = L"Win32_EncryptableVolume"; char lk[20] = "", pc[20] = "", rv[20], kp[300] = ""; size_t k = 0; IWbemClassObject *r;
  if ((r = wmi_call(o, cl, L"GetLockStatus", NULL, 0)) != NULL) { wget(r, L"ReturnValue", rv, sizeof rv); if (!strcmp(rv, "0")) wget(r, L"LockStatus", lk, sizeof lk); IWbemClassObject_Release(r); }
  if ((r = wmi_call(o, cl, L"GetConversionStatus", NULL, 0)) != NULL) { wget(r, L"ReturnValue", rv, sizeof rv); if (!strcmp(rv, "0")) wget(r, L"EncryptionPercentage", pc, sizeof pc); IWbemClassObject_Release(r); }
  static const char *const kt[] = { "", "TPM", "startup key", "recovery password", "TPM and PIN", "TPM and startup key", "TPM, PIN and startup key", "certificate", "password", "TPM certificate", "account or group" };   /* only the kind: the ids and the recovery keys are not read */
  for (int i = 1; i <= 10 && !CSTOP; i++) { if ((r = wmi_call(o, cl, L"GetKeyProtectors", L"KeyProtectorType", i)) == NULL) break; wget(r, L"VolumeKeyProtectorID", WB, sizeof WB); IWbemClassObject_Release(r); if (WB[0] && k + 40 < sizeof kp) k += (size_t)snprintf(kp + k, sizeof kp - k, "%s%s", k ? " | " : "", kt[i]); }
  fprintf(BF, ",%s,%s,", word(lk, ls, 2), pc); csvq(BF, kp); fputc('\n', BF); if (p[0] == '0') NBOFF++; }
static int q_bitlocker(void) {
  HRESULT e; wmi_rows(L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption", L"SELECT * FROM Win32_EncryptableVolume", bde_row, NULL, &e); if (BF) { fclose(BF); BF = NULL; }
  if (NBDE) cj(FAILED(e) ? "PARTIAL" : "OK", "bitlocker.csv, %d volumes, %d without protection; recovery keys are not collected", NBDE, NBOFF); else if (NO_CLASS(e)) cj("NOT_FOUND", "BitLocker is not installed on this Windows"); else cj(FAILED(e) ? "FAILED" : "EMPTY", FAILED(e) ? "WMI error 0x%08lx" : "no volume is listed", (unsigned long)e);
  return NBDE; }

/* ---- DNS cache (MSFT_DNSClientCache, Windows 8 and Server 2012 or later) */
static int dns_q(void) {
  static const wchar_t *const c[] = { L"Name", L"Type", L"Entry", L"Data", L"TimeToLive", L"Section", L"Status" }; HRESULT e; FILE *f = csvopen("dns-cache.csv", DNS_HEAD); int n; if (!f) return 0;
  wtab t = { "dns-cache.csv", c, 7, f }; n = wmi_rows(L"ROOT\\StandardCimv2", L"SELECT * FROM MSFT_DNSClientCache", tab_row, &t, &e); fclose(f); cj(FAILED(e) && !n ? "FAILED" : "OK", "%d", n); return n; }
static int dns_wmi(void) { if (!com_ask(dns_q, 60)) return COM_STUCK && CJ.fn == dns_q ? -2 : -1; return strcmp(CJ.st, "OK") ? -1 : atoi(CJ.det); }

/* every property of an object as name=value; system properties are left out */
static void obj_text(IWbemClassObject *o, char *s, size_t n, const char *sep) {
  size_t k = 0; s[0] = 0; if (FAILED(IWbemClassObject_BeginEnumeration(o, WBEM_FLAG_NONSYSTEM_ONLY))) return;
  for (;;) { BSTR nm = NULL; VARIANT v; memset(&v, 0, sizeof v); if (IWbemClassObject_Next(o, 0, &nm, &v, NULL, NULL) != 0) break;
    char a[200]; w2u(nm, a, sizeof a); val_str(&v, WB, sizeof WB); if (WB[0] && k + 8 < n) { int w = snprintf(s + k, n - k, "%s%s=%s", k ? sep : "", a, WB); k = w < 0 || (size_t)w >= n - k ? n - 1 : k + (size_t)w; }
    OL.strfree(nm); OL.vclear(&v); }
  IWbemClassObject_EndEnumeration(o); }
static char OT[400000];
/* ---- hardware, and the health that Windows reports for volumes and disks */
static FILE *HWF; static const char *HWC; static int NHW;
static void hw_row(IWbemClassObject *o, void *a) { (void)a; obj_text(o, OT, sizeof OT, "\n"); NHW++; for (char *l = strtok(OT, "\n"); l; l = strtok(NULL, "\n")) { char *q = strchr(l, '='); if (!q) continue; *q = 0; fprintf(HWF, "%s,%d,", HWC, NHW); csvq(HWF, l); fputc(',', HWF); csvq(HWF, q + 1); fputc('\n', HWF); } }
static int q_hardware(void) {
  static const struct { const char *n; const wchar_t *q; } c[] = { { "computer", L"SELECT Manufacturer,Model,SystemFamily,SystemSKUNumber,SystemType,PCSystemType,Domain,DomainRole,PartOfDomain,Workgroup,UserName,TotalPhysicalMemory,HypervisorPresent,NumberOfProcessors,NumberOfLogicalProcessors FROM Win32_ComputerSystem" }, { "computer", L"SELECT Manufacturer,Model,SystemType,Domain,DomainRole,UserName,TotalPhysicalMemory,NumberOfProcessors FROM Win32_ComputerSystem" },
    { "product", L"SELECT Vendor,Name,Version,IdentifyingNumber,UUID FROM Win32_ComputerSystemProduct" }, { "bios", L"SELECT Manufacturer,SMBIOSBIOSVersion,Version,ReleaseDate,SerialNumber FROM Win32_BIOS" }, { "mainboard", L"SELECT Manufacturer,Product,Version,SerialNumber FROM Win32_BaseBoard" }, { "enclosure", L"SELECT Manufacturer,ChassisTypes,SerialNumber,SMBIOSAssetTag FROM Win32_SystemEnclosure" },
    { "processor", L"SELECT Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,ProcessorId FROM Win32_Processor" }, { "memory module", L"SELECT BankLabel,DeviceLocator,Capacity,Speed,Manufacturer,PartNumber,SerialNumber FROM Win32_PhysicalMemory" } };
  HRESULT e, bad = 0; int done = 0; NHW = 0; HWF = csvopen("hardware.csv", "part,number,property,value"); if (!HWF) { cj("FAILED", "cannot write"); return 0; }
  for (size_t i = 0; i < sizeof c / sizeof c[0] && !CSTOP; i++) { if (i == 1 && done) continue; HWC = c[i].n; int n = wmi_rows(L"ROOT\\CIMV2", c[i].q, hw_row, NULL, &e); done += n; if (FAILED(e) && i) bad = e; }   /* the first question names properties that only newer Windows has: the second is for the older ones */
  fclose(HWF); HWF = NULL; if (done) cj(FAILED(bad) ? "PARTIAL" : "OK", "hardware.csv, %d parts%s", done, FAILED(bad) ? " (one question was not answered)" : ""); else cj("FAILED", "WMI error 0x%08lx", (unsigned long)bad);
  return done; }
static FILE *VHF; static int NVH, NVHBAD;
static void vh_row(IWbemClassObject *o, void *a) {
  int disk = *(int *)a; static const char *const hs[] = { "healthy", "warning", "unhealthy", "", "", "unknown" }, *const mt[] = { "", "", "", "HDD", "SSD", "SCM" }, *const bt[] = { "", "SCSI", "ATAPI", "ATA", "1394", "SSA", "Fibre Channel", "USB", "RAID", "iSCSI", "SAS", "SATA", "SD", "MMC", "virtual", "file backed", "Storage Spaces", "NVMe" };
  char n[300], l[300], fs[40], sz[40], fr[40], h[20], op[200], m[20], b[20], sn[200], fw[100]; n[0] = fs[0] = fr[0] = m[0] = b[0] = sn[0] = fw[0] = 0;
  wget(o, L"Size", sz, sizeof sz); wget(o, L"HealthStatus", h, sizeof h); wget(o, L"OperationalStatus", op, sizeof op); if (!strcmp(op, "2")) strcpy(op, "OK"); else if (!strcmp(op, "5")) strcpy(op, "5 (failure predicted)");
  if (disk) { wget(o, L"DeviceId", n, sizeof n); wget(o, L"FriendlyName", l, sizeof l); wget(o, L"MediaType", m, sizeof m); wget(o, L"BusType", b, sizeof b); wget(o, L"SerialNumber", sn, sizeof sn); wget(o, L"FirmwareVersion", fw, sizeof fw); }
  else { VARIANT v; memset(&v, 0, sizeof v); if (SUCCEEDED(IWbemClassObject_Get(o, L"DriveLetter", 0, &v, NULL, NULL))) { int ch = V_VT(&v) == VT_I2 ? V_I2(&v) : V_VT(&v) == VT_UI2 ? V_UI2(&v) : V_VT(&v) == VT_BSTR && V_BSTR(&v) ? V_BSTR(&v)[0] : 0; if (ch > 64 && ch < 91) snprintf(n, sizeof n, "%c:", ch); OL.vclear(&v); } if (!n[0]) wget(o, L"Path", n, sizeof n); wget(o, L"FileSystemLabel", l, sizeof l); wget(o, L"FileSystem", fs, sizeof fs); wget(o, L"SizeRemaining", fr, sizeof fr); }
  if (!VHF) VHF = csvopen("volume-health.csv", "kind,name,label_or_model,file_system,size_bytes,free_bytes,health,operational_status,media,bus,serial,firmware");
  if (!VHF) return;
  fprintf(VHF, "%s,", disk ? "disk" : "volume"); csvq(VHF, n); fputc(',', VHF); csvq(VHF, l); fprintf(VHF, ",%s,%s,%s,%s,", fs, sz, fr, word(h, hs, 6)); csvq(VHF, op); fprintf(VHF, ",%s,%s,", word(m, mt, 6), word(b, bt, 18)); csvq(VHF, sn); fputc(',', VHF); csvq(VHF, fw); fputc('\n', VHF); NVH++; if (h[0] && h[0] != '0' && h[0] != '5') NVHBAD++; }
static int q_volumes(void) {
  HRESULT e, e2; int v = 0, d = 1; const wchar_t *ns = L"ROOT\\Microsoft\\Windows\\Storage"; wmi_rows(ns, L"SELECT * FROM MSFT_Volume", vh_row, &v, &e); if (!NO_CLASS(e)) wmi_rows(ns, L"SELECT * FROM MSFT_PhysicalDisk", vh_row, &d, &e2); if (VHF) { fclose(VHF); VHF = NULL; }
  if (NVH) { cj(FAILED(e) ? "PARTIAL" : "OK", "volume-health.csv, %d volumes and disks, %d with a health warning", NVH, NVHBAD); return NVH; }
  static const wchar_t *const c[] = { L"DeviceID", L"Model", L"Status", L"Size", L"InterfaceType", L"SerialNumber", L"FirmwareRevision" }; int n = wmi_table("volume-health.csv", L"ROOT\\CIMV2", L"Win32_DiskDrive", COLS(c), &e);   /* before Windows 8: the disks only */
  if (n) cj("OK", "volume-health.csv, %d disks (this Windows does not report the health of volumes)", n); else cj(FAILED(e) ? "FAILED" : "EMPTY", FAILED(e) ? "WMI error 0x%08lx" : "no disk is listed", (unsigned long)e);
  return n; }
typedef struct { FILE *f; const wchar_t *ns; const char *kind; int n, run; } subs;
static void sub_row(IWbemClassObject *o, void *a) {
  subs *s = (subs *)a; char ns[100], c[200], nm[1000]; w2u(s->ns, ns, sizeof ns); wget(o, L"__CLASS", c, sizeof c); wget(o, L"Name", nm, sizeof nm); obj_text(o, OT, sizeof OT, "; "); int r = !strcmp(c, "CommandLineEventConsumer") || !strcmp(c, "ActiveScriptEventConsumer");
  fprintf(s->f, "%s,%s,%s,", ns, s->kind, c); csvq(s->f, nm); fputc(',', s->f); csvq(s->f, r ? "runs a program or a script when the event happens" : ""); fputc(',', s->f); csvq(s->f, OT); fputc('\n', s->f); s->n++; s->run += r; }
static int q_wmisubs(void) {
  static const wchar_t *const ns[] = { L"ROOT\\subscription", L"ROOT\\default", L"ROOT\\CIMV2" }; subs s = { csvopen("wmi-subscriptions.csv", "namespace,kind,class,name,note,properties"), NULL, NULL, 0, 0 }; HRESULT e, bad = 0; if (!s.f) { cj("FAILED", "cannot write"); return 0; }
  for (int i = 0; i < 3 && !CSTOP; i++) { s.ns = ns[i]; s.kind = "filter (when)"; wmi_rows(ns[i], L"SELECT * FROM __EventFilter", sub_row, &s, &e); if (FAILED(e)) bad = e; s.kind = "consumer (what)"; wmi_rows(ns[i], L"SELECT * FROM __EventConsumer", sub_row, &s, &e); if (FAILED(e)) bad = e;
    s.kind = "binding (connects both)"; wmi_rows(ns[i], L"SELECT * FROM __FilterToConsumerBinding", sub_row, &s, &e); if (FAILED(e)) bad = e; }
  fclose(s.f); if (FAILED(bad)) cj(s.n ? "PARTIAL" : "FAILED", "wmi-subscriptions.csv, %d objects; WMI error 0x%08lx", s.n, (unsigned long)bad); else cj(s.n ? "OK" : "EMPTY", "wmi-subscriptions.csv, %d objects, %d run a program or a script (Windows itself normally has the filter and consumer \"SCM Event Log\")", s.n, s.run);
  return s.n; }

static FILE *DF; static void def_row(IWbemClassObject *o, void *a) { (void)a; obj_text(o, OT, sizeof OT, "\n"); if (!DF) DF = csvopen("defender-status.csv", "property,value"); if (!DF) return; for (char *l = strtok(OT, "\n"); l; l = strtok(NULL, "\n")) { char *q = strchr(l, '='); if (!q) continue; *q = 0; csvq(DF, l); fputc(',', DF); csvq(DF, q + 1); fputc('\n', DF); } }
static int q_defender(void) {
  static const wchar_t *const d[] = { L"InitialDetectionTime", L"LastThreatStatusChangeTime", L"RemediationTime", L"ThreatID", L"ThreatStatusID", L"ActionSuccess", L"CleaningActionID", L"DomainUser", L"ProcessName", L"Resources", L"DetectionID" }, *const t[] = { L"ThreatID", L"ThreatName", L"SeverityID", L"CategoryID", L"IsActive", L"DidThreatExecute", L"Resources" },
    *const v[] = { L"displayName", L"productState", L"pathToSignedProductExe", L"pathToSignedReportingExe", L"timestamp" }; HRESULT e, e2; const wchar_t *ns = L"ROOT\\Microsoft\\Windows\\Defender"; int s = wmi_rows(ns, L"SELECT * FROM MSFT_MpComputerStatus", def_row, NULL, &e);
  if (NO_CLASS(e)) { ns = L"ROOT\\Microsoft\\SecurityClient"; s = wmi_rows(ns, L"SELECT * FROM AntimalwareHealthStatus", def_row, NULL, &e); }   /* System Center Endpoint Protection */
  if (DF) { fclose(DF); DF = NULL; }
  int nd = wmi_table("defender-detections.csv", ns, L"MSFT_MpThreatDetection", COLS(d), &e2), nt = wmi_table("defender-threats.csv", ns, L"MSFT_MpThreat", COLS(t), &e2), na = wmi_table("antivirus-products.csv", L"ROOT\\SecurityCenter2", L"AntiVirusProduct", COLS(v), &e2);
  if (s || nd || nt || na) cj("OK", "Defender status %s, %d detections, %d threats, %d registered antivirus products (Windows Server has no such register)", s ? "in defender-status.csv" : "not available", nd, nt, na); else if (NO_CLASS(e)) cj("NOT_FOUND", "Microsoft Defender is not installed"); else cj(FAILED(e) ? "FAILED" : "EMPTY", FAILED(e) ? "WMI error 0x%08lx (the Defender service may be stopped or replaced)" : "no answer", (unsigned long)e);
  return 0; }
static int q_restore(void) {
  static const wchar_t *const r[] = { L"SequenceNumber", L"CreationTime", L"Description", L"RestorePointType", L"EventType" }, *const s[] = { L"ID", L"InstallDate", L"VolumeName", L"DeviceObject", L"OriginatingMachine", L"ClientAccessible", L"Persistent", L"ProviderID" }; HRESULT e, e2;
  int a = wmi_table("restore-points.csv", L"ROOT\\default", L"SystemRestore", COLS(r), &e), b = wmi_table("shadow-copies.csv", L"ROOT\\CIMV2", L"Win32_ShadowCopy", COLS(s), &e2);
  if (a || b) cj("OK", "%d restore points, %d shadow copies (listed; their content is not copied)", a, b); else cj(FAILED(e2) ? "FAILED" : "EMPTY", FAILED(e2) ? "WMI error 0x%08lx" : "no restore point and no shadow copy", (unsigned long)e2);
  return a + b; }

/* ---------------------------------------------------------------- scheduled tasks */
static const char *xml_get(const char *x, const char *end, const char *tag, char *o, size_t n) {   /* text of the next <tag>, entities decoded; returns the place behind it */
  char a[60], b[60]; size_t k = 0; o[0] = 0; snprintf(a, sizeof a, "<%s>", tag); snprintf(b, sizeof b, "</%s>", tag); const char *p = strstr(x, a), *q; if (!p || p >= end) return NULL;
  p += strlen(a); q = strstr(p, b); if (!q || q > end) return NULL;
  static const char *const en[][2] = { { "&amp;", "&" }, { "&lt;", "<" }, { "&gt;", ">" }, { "&quot;", "\"" }, { "&apos;", "'" } };
  while (p < q && k + 1 < n) { int hit = 0; if (*p == '&') for (int i = 0; i < 5; i++) { size_t l = strlen(en[i][0]); if (!strncmp(p, en[i][0], l)) { o[k++] = en[i][1][0]; p += l; hit = 1; break; } } if (!hit) o[k++] = *p++; }
  o[k] = 0; one_line(o); return q + strlen(b); }
static char **TP; static int NTP, CTP; static FILE *TF; static int NHID, NREG;
static void tp_add(const char *p) { if (NTP == CTP) { int c = CTP ? CTP * 2 : 512; char **t = (char **)realloc(TP, (size_t)c * sizeof *t); if (!t) return; TP = t; CTP = c; } if ((TP[NTP] = _strdup(p)) != NULL) NTP++; }
static void date_local(DATE d, char *o, size_t n) {                  /* days since 1899-12-30, local time of the computer; years before 2000 mean "never" */
  o[0] = 0; if (d < 36526.0 || d > 2958465.0) return;
  ULONGLONG t = (ULONGLONG)((d + 109205.0) * 864000000000.0 + 5000000.0); FILETIME f, u; f.dwLowDateTime = (DWORD)t; f.dwHighDateTime = (DWORD)(t >> 32); if (LocalFileTimeToFileTime(&f, &u)) ft_str(&u, o, n); }
static void task_row(IRegisteredTask *t) {
  static char x[400000], act[40000], one[20000]; char path[2000], lr[40], nr[40], id[400], ru[400], rl[60], au[600], rg[80], hid[20], trg[600] = "", sb[80]; BSTR b = NULL; VARIANT_BOOL en = 0; TASK_STATE st = 0; DATE d1 = 0, d2 = 0; LONG res = 0, miss = 0; static const char *const sw[] = { "unknown", "disabled", "queued", "ready", "running" };
  path[0] = x[0] = act[0] = 0; if (SUCCEEDED(IRegisteredTask_get_Path(t, &b)) && b) { w2u(b, path, sizeof path); OL.strfree(b); b = NULL; }
  if (SUCCEEDED(IRegisteredTask_get_Xml(t, &b)) && b) { w2u_cut(b, x, sizeof x); OL.strfree(b); }
  IRegisteredTask_get_Enabled(t, &en); IRegisteredTask_get_State(t, &st); IRegisteredTask_get_LastRunTime(t, &d1); IRegisteredTask_get_NextRunTime(t, &d2); IRegisteredTask_get_LastTaskResult(t, &res); IRegisteredTask_get_NumberOfMissedRuns(t, &miss); date_local(d1, lr, sizeof lr); date_local(d2, nr, sizeof nr);
  const char *end = x + strlen(x), *p, *q; xml_get(x, end, "Author", au, sizeof au); xml_get(x, end, "Date", rg, sizeof rg); id[0] = rl[0] = 0; p = strstr(x, "<Principals>"); q = p ? strstr(p, "</Principals>") : NULL;   /* a logon trigger has a UserId too: only the account that runs the task counts */
  if (p && q) { xml_get(p, q, "UserId", id, sizeof id); if (!id[0]) xml_get(p, q, "GroupId", id, sizeof id); xml_get(p, q, "RunLevel", rl, sizeof rl); }
  xml_get(x, end, "Hidden", hid, sizeof hid); ru[0] = 0; if (!_strnicmp(id, "S-1-", 4)) { wchar_t ws[200]; PSID ps = NULL; u2w(id, ws, 200); if (ConvertStringSidToSidW(ws, &ps)) { sid_name(ps, ru, sizeof ru); LocalFree(ps); } }
  p = strstr(x, "<Triggers>"); q = p ? strstr(p, "</Triggers>") : NULL; static const char *const tn[] = { "BootTrigger", "LogonTrigger", "TimeTrigger", "CalendarTrigger", "EventTrigger", "IdleTrigger", "RegistrationTrigger", "SessionStateChangeTrigger", "WnfStateChangeTrigger" };
  if (p && q) { size_t k = 0; for (int i = 0; i < 9; i++) { char a[60]; snprintf(a, sizeof a, "<%s", tn[i]); const char *z = strstr(p, a); if (z && z < q) k += (size_t)snprintf(trg + k, sizeof trg - k, "%s%s", k ? " + " : "", tn[i]); } if (xml_get(p, q, "StartBoundary", sb, sizeof sb)) snprintf(trg + k, sizeof trg - k, " (from %s)", sb); }
  p = strstr(x, "<Actions"); q = p ? strstr(p, "</Actions>") : NULL; size_t k = 0;
  for (const char *z = p; z && q && k + 100 < sizeof act; ) { const char *e = strstr(z, "<Exec"), *c = strstr(z, "<ComHandler"); if (e && e >= q) e = NULL; if (c && c >= q) c = NULL; if (!e && !c) break;
    if (e && (!c || e < c)) { const char *f = strstr(e, "</Exec>"); if (!f || f > q) break; xml_get(e, f, "Command", one, sizeof one); k += (size_t)snprintf(act + k, sizeof act - k, "%s%.18000s", k ? " ; " : "", one); if (k + 100 >= sizeof act) break; if (xml_get(e, f, "Arguments", one, sizeof one)) k += (size_t)snprintf(act + k, sizeof act - k, " %.18000s", one); z = f; }
    else { const char *f = strstr(c, "</ComHandler>"); if (!f || f > q) break; xml_get(c, f, "ClassId", one, sizeof one); k += (size_t)snprintf(act + k, sizeof act - k, "%sCOM class %.200s", k ? " ; " : "", one); z = f; } }
  if (k >= sizeof act) act[sizeof act - 1] = 0;
  csvq(TF, path); fprintf(TF, ",%s,%s,%s,0x%lx,%s,%ld,", en ? "yes" : "no", st <= 4 ? sw[st] : "?", lr, (unsigned long)res, nr, miss); csvq(TF, act); fputc(',', TF); csvq(TF, trg); fputc(',', TF); csvq(TF, ru[0] ? ru : id); fputc(',', TF); csvq(TF, rl); fputc(',', TF); csvq(TF, au); fputc(',', TF); csvq(TF, rg);
  fprintf(TF, ",%s,", !strcmp(hid, "true") ? "yes" : "no"); csvq(TF, x[0] ? "" : "the definition is not readable"); fputc('\n', TF); if (!strcmp(hid, "true")) NHID++; tp_add(path); }
static void task_folder(ITaskFolder *f, int depth) {
  IRegisteredTaskCollection *c = NULL; ITaskFolderCollection *s = NULL; LONG n = 0; VARIANT i; memset(&i, 0, sizeof i); V_VT(&i) = VT_I4;
  if (SUCCEEDED(ITaskFolder_GetTasks(f, TASK_ENUM_HIDDEN, &c)) && c) { IRegisteredTaskCollection_get_Count(c, &n); for (LONG k = 1; k <= n && !CSTOP; k++) { IRegisteredTask *t = NULL; V_I4(&i) = k; if (SUCCEEDED(IRegisteredTaskCollection_get_Item(c, i, &t)) && t) { task_row(t); IRegisteredTask_Release(t); } } IRegisteredTaskCollection_Release(c); }
  n = 0; if (depth < 40 && SUCCEEDED(ITaskFolder_GetFolders(f, 0, &s)) && s) { ITaskFolderCollection_get_Count(s, &n); for (LONG k = 1; k <= n && !CSTOP; k++) { ITaskFolder *t = NULL; V_I4(&i) = k; if (SUCCEEDED(ITaskFolderCollection_get_Item(s, i, &t)) && t) { task_folder(t, depth + 1); ITaskFolder_Release(t); } } ITaskFolderCollection_Release(s); } }
/* the registry copy of the task list: a task that only exists there is hidden from the Task Scheduler program */
static int NSD;                                                     /* tasks with an SD value; older Windows versions keep it elsewhere, then a missing one means nothing */
static void task_reg(HKEY k, const char *path, int depth, int count) {
  DWORD n = 0; if (RegQueryValueExW(k, L"Id", NULL, NULL, NULL, &n) == ERROR_SUCCESS) { DWORD sd = 0; int in = 0; LONG q = RegQueryValueExW(k, L"SD", NULL, NULL, NULL, &sd); if (count && q == ERROR_SUCCESS) NSD++;
    int nosd = q == ERROR_FILE_NOT_FOUND && NSD > 0;
    for (int i = 0; i < NTP && !in; i++) in = !_stricmp(TP[i], path);
    if (!count && (!in || nosd)) { csvq(TF, path); fprintf(TF, ",,registry only,,,,,,,,,,,,"); csvq(TF, nosd ? "HIDDEN: the security descriptor (SD) of the task was removed" : "not shown by the Task Scheduler: no right to read it, or hidden"); fputc('\n', TF); NREG++; } }
  wchar_t w[300]; if (depth < 40) for (DWORD i = 0; !CSTOP; i++) { DWORD l = 300; if (RegEnumKeyExW(k, i, w, &l, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break; HKEY s; if (RegOpenKeyExW(k, w, 0, KEY_READ | KEY_WOW64_64KEY, &s) != ERROR_SUCCESS) continue;
      char nm[900]; char *p = (char *)malloc(PM); w2u(w, nm, sizeof nm); if (p && snprintf(p, PM, "%s\\%s", path, nm) < PM) task_reg(s, p, depth + 1, count); free(p); RegCloseKey(s); } }
static int q_tasks(void) {
  ITaskService *s = NULL; ITaskFolder *r = NULL; VARIANT e; memset(&e, 0, sizeof e); HRESULT h = OL.create(&G_TS, NULL, CLSCTX_INPROC_SERVER, &GI_TS, (LPVOID *)&s); if (FAILED(h)) { cj("NOT_FOUND", "this Windows has no Task Scheduler 2.0 interface; the task files are in RAW-TASKS"); return 0; }
  TF = csvopen("scheduled-tasks.csv", "task,enabled,state,last_run_utc,last_result,next_run_utc,missed_runs,action,trigger,run_as,run_level,author,registered,hidden,note"); if (!TF) { ITaskService_Release(s); cj("FAILED", "cannot write"); return 0; }
  h = ITaskService_Connect(s, e, e, e, e); if (SUCCEEDED(h)) { BSTR b = OL.str(L"\\"); h = ITaskService_GetFolder(s, b, &r); OL.strfree(b); } if (SUCCEEDED(h) && r) { task_folder(r, 0); ITaskFolder_Release(r); } ITaskService_Release(s); int n = NTP;
  HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) { task_reg(k, "", 0, 1); task_reg(k, "", 0, 0); RegCloseKey(k); }
  fclose(TF); TF = NULL; if (FAILED(h)) cj(NREG ? "PARTIAL" : "FAILED", "the Task Scheduler did not answer (0x%08lx); %d tasks from the registry", (unsigned long)h, NREG); else cj(n ? "OK" : "EMPTY", "scheduled-tasks.csv, %d tasks, %d marked hidden, %d with a difference between the Task Scheduler and the registry", n, NHID, NREG);
  return n; }

/* ---------------------------------------------------------------- steps of the 64-bit helper (livemem.c) */
static void live_helper(const char *id, const char *what, const char *cmd, int limit) {
  char oc[PM], c[3 * PM], d[600] = "", st[16] = ""; DWORD rc = 1; snprintf(oc, sizeof oc, "%s\\live\\%s.console.txt", WORK, cmd); snprintf(c, sizeof c, "\"%s\" %s \"%s\\live\"", HELPER, cmd, WORK); int r = run(c, oc, NULL, limit, &rc);
  FILE *f = fopen_u(oc, L"rb"); char l[1024]; while (f && fgets(l, sizeof l, f)) if (!strncmp(l, "summary=", 8)) { char *q = strchr(l, '|'); if (!q) continue; *q = 0; snprintf(st, sizeof st, "%s", l + 8); snprintf(d, sizeof d, "%s", q + 1); d[strcspn(d, "\r\n")] = 0; } if (f) fclose(f);
  if (r < 0) item(id, what, "FAILED", "cannot start c0f-ntfs"); else if (r) item(id, what, "PARTIAL", "stopped at the time limit or by the operator; the rows written until then are kept"); else if (!st[0]) { snprintf(d, sizeof d, "the helper program ended without a result, exit %lu", (unsigned long)rc); item(id, what, "FAILED", d); } else item(id, what, st, d); }
#pragma GCC diagnostic pop
