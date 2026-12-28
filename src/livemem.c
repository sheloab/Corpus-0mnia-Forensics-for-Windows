/* livemem.c - live state that needs a program of the same bit width as Windows (c0f.exe itself is 32-bit). Read-only: nothing is written to
 * another process and no driver is loaded. Commands of c0f-ntfs:
 *   memscan <folder>   injected-code.csv (executable private memory, program images outside the module list, threads that start outside a
 *                      program file) and code-patches.csv (code of important system libraries that differs from the file on disk)
 *   handles <folder>   handles.csv (open handles with their target) and named-pipes.csv
 *   kernel  <folder>   kernel-modules.csv and kernel-state.csv
 * The last output line is "summary=<status>|<text>". */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "livemem.h"

typedef LONG (WINAPI *qsi_t)(int, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *qob_t)(HANDLE, int, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *qth_t)(HANDLE, int, PVOID, ULONG, PULONG);
typedef DWORD (WINAPI *gmf_t)(HANDLE, LPVOID, LPWSTR, DWORD);
typedef struct { USHORT len, max; PWSTR buf; } ustr;
static qsi_t QSI; static qob_t QOB; static qth_t QTH; static gmf_t GMF;

static FILE *out_open(const char *dir, const char *name, const char *head) {
  char p[2048]; wchar_t w[2100] = L"\\\\?\\"; if (snprintf(p, sizeof p, "%s\\%s", dir, name) >= (int)sizeof p) return NULL;
  int pre = p[0] && p[1] == ':' ? 4 : 0;                             /* long output paths */
  if (!MultiByteToWideChar(CP_UTF8, 0, p, -1, w + pre, 2048)) return NULL;
  FILE *f = _wfopen(w, L"wb"); if (f) fprintf(f, "%s\n", head);
  return f; }
static void csvw(FILE *f, const wchar_t *w, int len) {               /* len < 0: ends with a zero */
  static char u[140000]; if (len < 0) len = (int)wcslen(w);
  if (len > 34000) len = 34000;
  int n = len ? WideCharToMultiByte(CP_UTF8, 0, w, len, u, (int)sizeof u - 1, NULL, NULL) : 0; fputc('"', f);
  for (int i = 0; i < n; i++) { if (u[i] == '"') fputc('"', f); fputc((unsigned char)u[i] < 0x20 ? ' ' : u[i], f); }
  fputc('"', f); }
static void debug_priv(void) {                                      /* advapi32 is loaded at run time: the import table stays KERNEL32 + msvcrt */
  HMODULE a = LoadLibraryA("advapi32.dll"); if (!a) return;
  typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, PHANDLE); typedef BOOL (WINAPI *lpv_t)(LPCWSTR, LPCWSTR, PLUID); typedef BOOL (WINAPI *atp_t)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
  opt_t o = (opt_t)(void *)GetProcAddress(a, "OpenProcessToken"); lpv_t l = (lpv_t)(void *)GetProcAddress(a, "LookupPrivilegeValueW"); atp_t t = (atp_t)(void *)GetProcAddress(a, "AdjustTokenPrivileges"); HANDLE h; TOKEN_PRIVILEGES tp;
  if (!o || !l || !t || !o(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &h)) return;
  tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; if (l(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) t(h, FALSE, &tp, 0, NULL, NULL);
  CloseHandle(h); }

/* ---------------------------------------------------------------- process names */
typedef struct { DWORD pid; wchar_t name[64]; } pent;
static pent *PR; static int NPR;
static int procs_load(void) {
  HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32W e; int cap = 0; if (s == INVALID_HANDLE_VALUE) return 0;
  e.dwSize = sizeof e; if (Process32FirstW(s, &e)) do {
    if (NPR == cap) { int nc = cap ? cap * 2 : 512; pent *t = (pent *)realloc(PR, (size_t)nc * sizeof *t); if (!t) break; PR = t; cap = nc; }
    PR[NPR].pid = e.th32ProcessID; wcsncpy(PR[NPR].name, e.szExeFile, 63); PR[NPR].name[63] = 0; NPR++; } while (Process32NextW(s, &e));
  CloseHandle(s); return NPR; }
static const wchar_t *pname(DWORD pid) { for (int i = 0; i < NPR; i++) if (PR[i].pid == pid) return PR[i].name; return L""; }

/* ---------------------------------------------------------------- device path to drive letter */
static void dos_path(const wchar_t *dev, wchar_t *o, size_t n) {
  static wchar_t map[26][300]; static int init; if (!init) { init = 1; for (int i = 0; i < 26; i++) { wchar_t d[3] = { (wchar_t)(L'A' + i), L':', 0 }; if (!QueryDosDeviceW(d, map[i], 300)) map[i][0] = 0; } }
  for (int i = 0; i < 26; i++) { size_t l = wcslen(map[i]); if (l && !_wcsnicmp(dev, map[i], l) && dev[l] == L'\\') { _snwprintf(o, n, L"%lc:%ls", L'A' + i, dev + l); o[n - 1] = 0; return; } }
  _snwprintf(o, n, L"%ls", dev); o[n - 1] = 0; }
static int mapped_name(HANDLE h, void *a, wchar_t *o, size_t n) { wchar_t d[1100]; o[0] = 0; if (!GMF) return 0; DWORD k = GMF(h, a, d, 1099); if (!k) return 0; d[k < 1099 ? k : 1099] = 0; dos_path(d, o, n); return 1; }

/* ---------------------------------------------------------------- library file as it should look in memory */
typedef struct { wchar_t path[1100]; BYTE *img; DWORD size, stamp; uint64_t base; int bad, w64; } dimg;
static dimg DC[24]; static int NDC;
static DWORD rd32(const BYTE *p) { DWORD v; memcpy(&v, p, 4); return v; }
static WORD rd16(const BYTE *p) { WORD v; memcpy(&v, p, 2); return v; }
static uint64_t rd64(const BYTE *p) { uint64_t v; memcpy(&v, p, 8); return v; }
/* data directory i of a mapped image; 0 = none or outside the image */
static int ddir(const BYTE *im, DWORD size, int w64, int i, DWORD *rva, DWORD *len) {
  DWORD nt = rd32(im + 0x3c), o = nt + 24 + (w64 ? 112u : 96u) + (DWORD)i * 8; if (o + 8 > size || (DWORD)i >= rd32(im + nt + 24 + (w64 ? 108 : 92))) return 0;
  *rva = rd32(im + o); *len = rd32(im + o + 4); return *rva && *len && *rva < size && *len <= size - *rva; }
static void img_load(dimg *d) {
  d->bad = 1; HANDLE f = CreateFileW(d->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE) return;
  DWORD sz = GetFileSize(f, NULL), got = 0; BYTE *b = sz > 1024 && sz < (64u << 20) ? (BYTE *)malloc(sz) : NULL; int ok = b && ReadFile(f, b, sz, &got, NULL) && got == sz; CloseHandle(f);
  if (!ok || rd16(b) != 0x5a4d) { free(b); return; }
  DWORD nt = rd32(b + 0x3c); if (nt > sz - 264 || rd32(b + nt) != 0x4550) { free(b); return; }
  WORD ns = rd16(b + nt + 6), so = rd16(b + nt + 20), mg = rd16(b + nt + 24); d->stamp = rd32(b + nt + 8); d->w64 = mg == 0x20b; d->size = rd32(b + nt + 24 + 56); DWORD hs = rd32(b + nt + 24 + 60);
  if ((mg != 0x10b && mg != 0x20b) || d->size < 4096 || d->size > (128u << 20) || hs > sz || hs > d->size || (d->img = (BYTE *)calloc(1, d->size)) == NULL) { free(b); return; }
  memcpy(d->img, b, hs);
  if (nt + 264 > hs) { free(b); free(d->img); d->img = NULL; return; }
  for (WORD i = 0; i < ns; i++) { DWORD s = nt + 24 + so + i * 40u; if (s + 40 > hs) break;
    DWORD va = rd32(b + s + 12), rs = rd32(b + s + 16), ro = rd32(b + s + 20); if (va >= d->size || ro >= sz) continue;
    if (rs > sz - ro) rs = sz - ro;
    if (rs > d->size - va) rs = d->size - va;
    memcpy(d->img + va, b + ro, rs); }
  free(b);
  /* relocate to the address used in the process */
  uint64_t pref = d->w64 ? rd64(d->img + nt + 24 + 24) : rd32(d->img + nt + 24 + 28), delta = d->base - pref; DWORD r, l;
  if (delta && ddir(d->img, d->size, d->w64, 5, &r, &l)) for (DWORD o = 0; o + 8 <= l; ) { DWORD pg = rd32(d->img + r + o), bs = rd32(d->img + r + o + 4); if (bs < 8 || bs > l - o) break;
      for (DWORD k = 8; k + 2 <= bs; k += 2) { WORD e = rd16(d->img + r + o + k); uint64_t at = (uint64_t)pg + (e & 0xfff);
        if (e >> 12 == 3 && at + 4 <= d->size) { DWORD v = rd32(d->img + at) + (DWORD)delta; memcpy(d->img + at, &v, 4); } else if (e >> 12 == 10 && at + 8 <= d->size) { uint64_t v = rd64(d->img + at) + delta; memcpy(d->img + at, &v, 8); } }
      o += bs; }
  d->bad = 0; }
static dimg *img_get(const wchar_t *path, uint64_t base) {
  for (int i = 0; i < 24; i++) if (DC[i].path[0] && DC[i].base == base && !_wcsicmp(DC[i].path, path)) return &DC[i];
  dimg *d = &DC[NDC++ % 24]; free(d->img); memset(d, 0, sizeof *d); wcsncpy(d->path, path, 1099); d->base = base; img_load(d); return d; }
/* nearest exported function at or before an address */
static void near_export(const dimg *d, DWORD rva, char *o, size_t n) {
  DWORD r, l; o[0] = 0; if (!ddir(d->img, d->size, d->w64, 0, &r, &l) || l < 40) return;
  DWORD nf = rd32(d->img + r + 20), nn = rd32(d->img + r + 24), af = rd32(d->img + r + 28), an = rd32(d->img + r + 32), ao = rd32(d->img + r + 36), best = 0, bn = 0;
  if (nf > 65536 || nn > 65536 || (uint64_t)af + nf * 4ull > d->size || (uint64_t)an + nn * 4ull > d->size || (uint64_t)ao + nn * 2ull > d->size) return;
  for (DWORD i = 0; i < nn; i++) { WORD x = rd16(d->img + ao + i * 2); if (x >= nf) continue; DWORD fr = rd32(d->img + af + x * 4u); if (fr <= rva && fr >= best && fr) { best = fr; bn = rd32(d->img + an + i * 4); } }
  if (!bn || bn >= d->size) return;
  char nm[200]; size_t k = 0; while (k < sizeof nm - 1 && bn + k < d->size && d->img[bn + k] > 0x20 && d->img[bn + k] < 0x7f) { nm[k] = (char)d->img[bn + k]; k++; }
  nm[k] = 0; snprintf(o, n, "%s+0x%lx", nm, (unsigned long)(rva - best)); }

/* ---------------------------------------------------------------- memory scan */
static SIZE_T rmem(HANDLE h, uint64_t a, void *b, SIZE_T n) { SIZE_T g = 0; if (!ReadProcessMemory(h, (LPCVOID)(uintptr_t)a, b, n, &g)) return 0; return g; }
static const char *prot(DWORD p) { switch (p & 0xff) { case 1: return "---"; case 2: return "r--"; case 4: return "rw-"; case 8: return "rw-(copy)"; case 0x10: return "--x"; case 0x20: return "r-x"; case 0x40: return "rwx"; case 0x80: return "rwx(copy)"; default: return "?"; } }
static int looks_pe(HANDLE h, uint64_t a, SIZE_T region) { BYTE b[64]; DWORD s = 0; if (rmem(h, a, b, 64) != 64 || rd16(b) != 0x5a4d) return 0; DWORD n = rd32(b + 0x3c); return n >= 64 && n < 0x10000 && n + 4 <= region && rmem(h, a + n, &s, 4) == 4 && s == 0x4550; }
static FILE *IC, *CP; static int NIC, NPE, NUNL, NTH, NPATCH, NNORM, NCMP;
static void ic_row(DWORD pid, DWORD tid, HANDLE h, uint64_t a, uint64_t size, DWORD p, const char *kind, const wchar_t *file) {
  BYTE b[32]; SIZE_T n = (p & (PAGE_GUARD | PAGE_NOACCESS)) ? 0 : rmem(h, a, b, sizeof b); fprintf(IC, "%lu,", (unsigned long)pid); csvw(IC, pname(pid), -1); fputc(',', IC); if (tid) fprintf(IC, "%lu", (unsigned long)tid);
  fprintf(IC, ",%s,0x%llx,%llu,%s,", kind, (unsigned long long)a, (unsigned long long)size, prot(p)); csvw(IC, file, -1); fputc(',', IC);
  for (SIZE_T i = 0; i < n; i++) fprintf(IC, "%02x", b[i]);
  fputc('\n', IC); NIC++; }
/* user32.dll of 32-bit programs: Windows writes the ntdll.dll address of DefWindowProc and DefDlgProc into the export table, which is in the code section there.
   Normal only when every changed entry is a forwarder in the file and now points into ntdll.dll; anything else stays a finding */
static int eat_normal(HANDLE h, uint64_t base, const dimg *d, DWORD from, DWORD to) {
  DWORD r, l; if (d->w64 || !ddir(d->img, d->size, d->w64, 0, &r, &l) || l < 40) return 0;
  DWORD nf = rd32(d->img + r + 20), af = rd32(d->img + r + 28); if (nf > 65536 || (uint64_t)af + nf * 4ull > d->size || from < af || to > af + nf * 4 || to <= from) return 0;
  for (DWORD i = (from - af) / 4; i <= (to - 1 - af) / 4; i++) { DWORD v = 0, f = rd32(d->img + af + i * 4); wchar_t fn[1100] = L""; if (f < r || f >= r + l) return 0;
    if (rmem(h, base + af + i * 4, &v, 4) != 4) return 0;
    mapped_name(h, (PVOID)(uintptr_t)(DWORD)((DWORD)base + v), fn, 1100); const wchar_t *b = wcsrchr(fn, L'\\'); if (!b || _wcsicmp(b + 1, L"ntdll.dll")) return 0; }
  return 1; }
/* section "fothk" of Windows 11 libraries: jump slots of 16 bytes that Windows points into ntdll.dll when the program starts.
   Normal only when nothing but the jump distance changed and every changed slot leads into read-only code of the ntdll.dll image */
static int thunk_normal(HANDLE h, uint64_t base, const dimg *d, DWORD from, DWORD to) {
  DWORD nt = rd32(d->img + 0x3c), va = 0, vs = 0; WORD ns = rd16(d->img + nt + 6), so = rd16(d->img + nt + 20);
  for (WORD i = 0; i < ns && !va; i++) { DWORD s = nt + 24 + so + i * 40u; if (s + 40 > d->size) return 0; if (!memcmp(d->img + s, "fothk\0\0\0", 8)) { vs = rd32(d->img + s + 8); va = rd32(d->img + s + 12); } }
  if (!va || va >= d->size || vs > d->size - va || from < va || to > va + vs || to <= from) return 0;
  for (DWORD o = from & ~15u; o < to; o += 16) { BYTE m[16]; const BYTE *f = d->img + o; if (o < va || o + 16 > va + vs || rmem(h, base + o, m, 16) != 16) return 0;
    if (!memcmp(m, f, 16)) continue;
    if (f[0] != 0xe9 || m[0] != 0xe9 || memcmp(m + 5, f + 5, 11)) return 0;
    uint64_t t = base + o + 5 + (uint64_t)(int64_t)(int32_t)rd32(m + 1); MEMORY_BASIC_INFORMATION mi; wchar_t fn[1100] = L"";
    if (VirtualQueryEx(h, (LPCVOID)(uintptr_t)t, &mi, sizeof mi) != sizeof mi || mi.State != MEM_COMMIT || mi.Type != MEM_IMAGE || mi.Protect != PAGE_EXECUTE_READ) return 0;
    mapped_name(h, (void *)(uintptr_t)t, fn, 1100); const wchar_t *b = wcsrchr(fn, L'\\'); if (!b || _wcsicmp(b + 1, L"ntdll.dll")) return 0; }
  return 1; }
static void patch_row(DWORD pid, HANDLE h, uint64_t base, const wchar_t *path, const dimg *d, DWORD from, DWORD to) {
  BYTE a[16]; char ex[260]; SIZE_T g = rmem(h, base + from, a, 16); near_export(d, from, ex, sizeof ex); fprintf(CP, "%lu,", (unsigned long)pid); csvw(CP, pname(pid), -1); fputc(',', CP); csvw(CP, path, -1); fprintf(CP, ",0x%lx,%lu,%s,", (unsigned long)from, (unsigned long)(to - from), ex);
  for (DWORD z = 0; z < 16 && from + z < d->size; z++) fprintf(CP, "%02x", d->img[from + z]);
  fputc(',', CP);
  for (SIZE_T z = 0; z < g; z++) fprintf(CP, "%02x", a[z]);
  int nm = eat_normal(h, base, d, from, to) ? 1 : thunk_normal(h, base, d, from, to) ? 2 : 0; fprintf(CP, ",%s\n", nm == 1 ? "normal: Windows itself links this forwarded export to ntdll.dll" : nm ? "normal: Windows 11 itself points this jump (section fothk) to ntdll.dll" : ""); if (nm) NNORM++; else NPATCH++; }
static void patch_check(DWORD pid, HANDLE h, uint64_t base, const wchar_t *path) {
  dimg *d = img_get(path, base); BYTE hd[1024]; if (d->bad) return;
  if (rmem(h, base, hd, sizeof hd) != sizeof hd) return;
  DWORD nt = rd32(hd + 0x3c); if (nt > sizeof hd - 96) return;
  if (rd32(hd + nt + 8) != d->stamp || rd32(hd + nt + 24 + 56) != d->size) { fprintf(CP, "%lu,", (unsigned long)pid); csvw(CP, pname(pid), -1); fputc(',', CP); csvw(CP, path, -1); fprintf(CP, ",,,,,,the file on disk is another version than the one in memory (update without restart): not compared\n"); return; }
  NCMP++; DWORD xr[3] = { 0 }, xl[3] = { 0 }; static const int xi[3] = { 1, 12, 13 }; for (int i = 0; i < 3; i++) if (!ddir(d->img, d->size, d->w64, xi[i], &xr[i], &xl[i])) xr[i] = xl[i] = 0;
  WORD ns = rd16(d->img + nt + 6), so = rd16(d->img + nt + 20); int rows = 0; BYTE m[4096];
  for (WORD i = 0; i < ns && rows < 100; i++) { DWORD s = nt + 24 + so + i * 40u; if (s + 40 > d->size) break;
    DWORD vs = rd32(d->img + s + 8), va = rd32(d->img + s + 12), rs = rd32(d->img + s + 16), ch = rd32(d->img + s + 36); if (!(ch & 0x20000000) || (ch & 0x80000000) || va >= d->size) continue;   /* code that nobody writes to */
    if (rs < vs) vs = rs;
    if (vs > d->size - va) vs = d->size - va;
    DWORD run0 = 0, run1 = 0;                                       /* current difference, end exclusive */
    for (DWORD o = 0; o <= vs && rows < 100; ) { DWORD n = vs - o < 4096 ? vs - o : 4096; SIZE_T g = n ? rmem(h, base + va + o, m, n) : 0;
      if (g == n && n && !memcmp(m, d->img + va + o, n)) g = 0;     /* page is equal */
      for (DWORD k = 0; k < g; k++) { DWORD rva = va + o + k; if (m[k] == d->img[rva]) continue;
        int skip = 0; for (int x = 0; x < 3; x++) if (xl[x] && rva >= xr[x] && rva < xr[x] + xl[x]) skip = 1;   /* import tables are filled by the loader */
        if (skip) continue;
        if (run1 && rva - run1 < 16) { run1 = rva + 1; continue; }
        if (run1) { patch_row(pid, h, base, path, d, run0, run1); rows++; if (rows >= 100) break; }
        run0 = rva; run1 = rva + 1; }
      if (!n) break;
      o += n; }
    if (run1 && rows < 100) { patch_row(pid, h, base, path, d, run0, run1); rows++; } } }
static int is_core(const wchar_t *p) { static const wchar_t *const n[] = { L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"user32.dll", L"ws2_32.dll", L"wininet.dll", L"winhttp.dll", L"amsi.dll" }; const wchar_t *b = wcsrchr(p, L'\\'); b = b ? b + 1 : p; for (size_t i = 0; i < sizeof n / sizeof n[0]; i++) if (!_wcsicmp(b, n[i])) return 1; return 0; }

static int scan_proc(DWORD pid) {                                   /* 0 = not readable */
  static uint64_t mb[8192]; int nm = 0; HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid); if (!h) return 0;
  HANDLE s = INVALID_HANDLE_VALUE; for (int t = 0; t < 10; t++) { s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid); if (s != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) break; Sleep(20); }
  if (s != INVALID_HANDLE_VALUE) { MODULEENTRY32W e; e.dwSize = sizeof e; if (Module32FirstW(s, &e)) do { if (nm < 8192) mb[nm++] = (uint64_t)(uintptr_t)e.modBaseAddr; } while (Module32NextW(s, &e)); CloseHandle(s); }
  uint64_t a = 0; int rows = 0, more = 0; wchar_t fn[1100]; MEMORY_BASIC_INFORMATION mi;
  while (VirtualQueryEx(h, (LPCVOID)(uintptr_t)a, &mi, sizeof mi) == sizeof mi) { uint64_t b = (uint64_t)(uintptr_t)mi.BaseAddress, nx = b + mi.RegionSize; if (nx <= a) break;
    if (mi.State == MEM_COMMIT) { int ex = (mi.Protect & 0xf0) != 0, first = mi.BaseAddress == mi.AllocationBase, rd = !(mi.Protect & (PAGE_GUARD | PAGE_NOACCESS)); const char *k = NULL; fn[0] = 0;
      if (mi.Type == MEM_PRIVATE) { int pe = rd && (first || ex) && looks_pe(h, b, mi.RegionSize); if (pe) { k = "program image in private memory"; NPE++; } else if (ex) k = "executable private memory"; }
      else if (mi.Type == MEM_MAPPED) { if (ex) { k = "executable mapped data file"; mapped_name(h, mi.BaseAddress, fn, 1100); } }
      else if (mi.Type == MEM_IMAGE && first) { mapped_name(h, mi.BaseAddress, fn, 1100); int in = 0; for (int i = 0; i < nm && !in; i++) in = mb[i] == b;
        if (nm && !in) { k = "program image not in the module list"; NUNL++; }
        if (fn[0] && is_core(fn)) patch_check(pid, h, b, fn); }
      if (k) { if (rows < 1000) { ic_row(pid, 0, h, b, mi.RegionSize, mi.Protect, k, fn); rows++; } else more++; } }
    a = nx; }
  if (more) { fprintf(IC, "%lu,", (unsigned long)pid); csvw(IC, pname(pid), -1); fprintf(IC, ",,%d more rows of this process are not listed,,,,,\n", more); }
  CloseHandle(h); return 1; }
static void scan_threads(void) {
  HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); THREADENTRY32 e; if (s == INVALID_HANDLE_VALUE || !QTH) { if (s != INVALID_HANDLE_VALUE) CloseHandle(s); return; }
  DWORD me = GetCurrentProcessId(), last = 0; HANDLE hp = NULL; e.dwSize = sizeof e;
  if (Thread32First(s, &e)) do { DWORD pid = e.th32OwnerProcessID; if (pid <= 4 || pid == me) continue;
    if (pid != last) { if (hp) CloseHandle(hp); hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid); last = pid; }
    if (!hp) continue;
    HANDLE t = OpenThread(THREAD_QUERY_INFORMATION, FALSE, e.th32ThreadID); if (!t) continue;
    PVOID st = NULL; LONG r = QTH(t, 9, &st, sizeof st, NULL); CloseHandle(t); if (r < 0 || !st) continue;
    MEMORY_BASIC_INFORMATION mi; if (VirtualQueryEx(hp, st, &mi, sizeof mi) != sizeof mi || (mi.State == MEM_COMMIT && mi.Type == MEM_IMAGE)) continue;
    ic_row(pid, e.th32ThreadID, hp, (uint64_t)(uintptr_t)st, mi.State == MEM_COMMIT ? mi.RegionSize : 0, mi.State == MEM_COMMIT ? mi.Protect : PAGE_NOACCESS, mi.State == MEM_COMMIT ? "thread starts outside a program file" : "thread start address is no longer in use", L""); NTH++; } while (Thread32Next(s, &e));
  if (hp) CloseHandle(hp);
  CloseHandle(s); }
static int cmd_memscan(const char *dir) {
  IC = out_open(dir, "injected-code.csv", "pid,process,thread_id,finding,address,size,protection,file,first_bytes"); CP = out_open(dir, "code-patches.csv", "pid,process,library,offset,length,near_function,bytes_on_disk,bytes_in_memory,note");
  if (!IC || !CP || !procs_load()) { printf("summary=FAILED|cannot write or no process list\n"); return 1; }
  int ok = 0, no = 0; DWORD me = GetCurrentProcessId(); for (int i = 0; i < NPR; i++) { if (PR[i].pid <= 4 || PR[i].pid == me) continue; if (scan_proc(PR[i].pid)) ok++; else no++; fflush(IC); fflush(CP); }
  scan_threads(); int bad = ferror(IC) || ferror(CP); if (fclose(IC)) bad = 1; if (fclose(CP)) bad = 1;
  printf("summary=%s|injected-code.csv %d rows (%d program images in private memory, %d images not in the module list, %d threads starting outside a program file); code-patches.csv %d changes (and %d normal ones made by Windows) in %d checked system libraries; %d processes read, %d not readable (normal for protected processes)\n", bad ? "PARTIAL" : ok ? "OK" : "EMPTY", NIC, NPE, NUNL, NTH, NPATCH, NNORM, NCMP, ok, no);
  return 0; }

/* ---------------------------------------------------------------- open handles
 * Asking a pipe for its kind or its name can block for ever, so both questions are asked in a second thread with a time limit. */
typedef struct { PVOID obj; ULONG_PTR pid, h; ULONG acc; USHORT trace, type; ULONG attr, res; } hent;
typedef struct { HANDLE go, done, h; LONG st; BYTE buf[70000] __attribute__((aligned(16))); } asker;
static DWORD WINAPI ask_thread(LPVOID p) { asker *a = (asker *)p; for (;;) { WaitForSingleObject(a->go, INFINITE); a->st = GetFileType(a->h) != FILE_TYPE_DISK ? 1 : QOB(a->h, 1, a->buf, sizeof a->buf, NULL) < 0 ? 2 : 0; SetEvent(a->done); } return 0; }
static asker *AK; static int BLOCKED;
static int ask_name(HANDLE h, wchar_t *o, size_t n) {                /* 1 = name, 0 = no name, 2 = not a disk file, -1 = blocked, -2 = not asked */
  o[0] = 0; if (BLOCKED >= 400) return -2;
  if (!AK) { AK = (asker *)VirtualAlloc(NULL, sizeof *AK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); if (!AK) return 0; AK->go = CreateEventW(NULL, FALSE, FALSE, NULL); AK->done = CreateEventW(NULL, FALSE, FALSE, NULL); HANDLE t = CreateThread(NULL, 65536, ask_thread, AK, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL); if (!t) { CloseHandle(AK->go); CloseHandle(AK->done); VirtualFree(AK, 0, MEM_RELEASE); AK = NULL; return -2; } CloseHandle(t); }
  AK->h = h; SetEvent(AK->go); if (WaitForSingleObject(AK->done, 500) != WAIT_OBJECT_0) { AK = NULL; BLOCKED++; return -1; }   /* the blocked thread keeps its own buffer and is left alone */
  if (AK->st == 1) return 2;
  ustr u; memcpy(&u, AK->buf, sizeof u); if (AK->st || !u.len || !u.buf) return 0;
  size_t c = u.len / 2; if (c > n - 1) c = n - 1;
  memcpy(o, u.buf, c * 2); o[c] = 0; return 1; }
static int cmd_handles(const char *dir) {
  if (!QSI || !QOB || !procs_load()) { printf("summary=FAILED|system functions not available\n"); return 1; }
  FILE *np = out_open(dir, "named-pipes.csv", "pipe"); int pipes = 0; WIN32_FIND_DATAW fd; HANDLE fh = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
  if (np && fh != INVALID_HANDLE_VALUE) do { csvw(np, fd.cFileName, -1); fputc('\n', np); pipes++; } while (FindNextFileW(fh, &fd));
  if (fh != INVALID_HANDLE_VALUE) FindClose(fh);
  if (np) fclose(np);
  ULONG cap = 8u << 20, got = 0; BYTE *b = NULL; LONG r = -1;
  for (int i = 0; i < 8; i++) { free(b); b = (BYTE *)malloc(cap); if (!b) break; r = QSI(64, b, cap, &got); if (r != (LONG)0xC0000004) break; cap = got > cap ? got + (4u << 20) : cap * 2; if (cap > (1u << 30)) break; }
  if (!b || r < 0) { free(b); printf("summary=FAILED|the handle table is not readable (0x%08lx); named-pipes.csv %d pipes\n", (unsigned long)r, pipes); return 1; }
  FILE *f = out_open(dir, "handles.csv", "pid,process,handle,type,access,target"); if (!f) { free(b); printf("summary=FAILED|cannot write\n"); return 1; }
  ULONG_PTR n; memcpy(&n, b, sizeof n); ULONG_PTR fit = (cap - 2 * sizeof n) / sizeof(hent); if (n > fit) n = fit;
  static wchar_t tn[512][64]; static wchar_t nm[34000], dn[34000] __attribute__((aligned(16))); static BYTE tb[8192] __attribute__((aligned(16))); DWORD me = GetCurrentProcessId(), last = 0; HANDLE hp = NULL; int rows = 0, denied = 0, lim = 0;
  for (ULONG_PTR i = 0; i < n; i++) { hent e; memcpy(&e, b + 2 * sizeof n + i * sizeof e, sizeof e); DWORD pid = (DWORD)e.pid; if (pid <= 4 || pid == me) continue;
    if (pid != last) { if (hp) CloseHandle(hp); hp = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid); last = pid; if (!hp) denied++; }
    if (!hp) continue;
    HANDLE d = NULL; unsigned ti = e.type < 512 ? e.type : 511; if (!DuplicateHandle(hp, (HANDLE)e.h, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) d = NULL;
    if (d && !tn[ti][0]) { ustr u; if (QOB(d, 2, tb, sizeof tb, NULL) >= 0) { memcpy(&u, tb, sizeof u); size_t c = u.len / 2; if (c > 63) c = 63; if (u.buf) { memcpy(tn[ti], u.buf, c * 2); tn[ti][c] = 0; } } }
    const wchar_t *ty = tn[ti]; nm[0] = 0; int show = 0;
    if (d) {
      if (!wcscmp(ty, L"Process") || !wcscmp(ty, L"Thread")) { DWORD id = 0; HANDLE q = NULL; int pr = ty[0] == L'P';
        if (DuplicateHandle(hp, (HANDLE)e.h, GetCurrentProcess(), &q, pr ? PROCESS_QUERY_INFORMATION : THREAD_QUERY_INFORMATION, FALSE, 0) || DuplicateHandle(hp, (HANDLE)e.h, GetCurrentProcess(), &q, pr ? 0x1000 : 0x0800, FALSE, 0)) {
          if (pr) id = GetProcessId(q); else if (QTH) { struct { LONG x; PVOID teb; ULONG_PTR p, t; ULONG_PTR af; LONG a, c; } ti0; memset(&ti0, 0, sizeof ti0); if (QTH(q, 0, &ti0, sizeof ti0, NULL) >= 0) id = (DWORD)ti0.p; }
          CloseHandle(q); }
        if (id != pid) { if (id) _snwprintf(nm, 300, L"%ls %lu %ls", pr ? L"process" : L"thread of process", (unsigned long)id, pname(id)); else wcscpy(nm, L"(not readable)"); show = 1; } }
      else if (!wcscmp(ty, L"File")) { int k = ask_name(d, nm, 34000); if (k == -1) { wcscpy(nm, L"(no answer in time: probably a pipe in use)"); d = NULL; show = 1; } else if (k == -2) { wcscpy(nm, L"(not asked)"); show = 1; } else if (k == 1) { dos_path(nm, dn, 34000); wcscpy(nm, dn); show = 1; } }
      else if (wcscmp(ty, L"EtwRegistration") && wcscmp(ty, L"ALPC Port") && wcscmp(ty, L"Desktop") && wcscmp(ty, L"WindowStation")) { if (QOB(d, 1, dn, sizeof dn - 2, NULL) >= 0) { ustr u; memcpy(&u, dn, sizeof u); if (u.len && u.buf) { size_t c = u.len / 2; if (c > 33999) c = 33999; memmove(nm, u.buf, c * 2); nm[c] = 0; show = 1; } } }
      if (d) CloseHandle(d); }
    if (!show) continue;
    if (rows >= 1000000) { lim = 1; break; }
    fprintf(f, "%lu,", (unsigned long)pid); csvw(f, pname(pid), -1); fprintf(f, ",0x%llx,", (unsigned long long)e.h); csvw(f, ty, -1); fprintf(f, ",0x%08lx,", (unsigned long)e.acc); csvw(f, nm, -1); fputc('\n', f); rows++; }
  if (hp) CloseHandle(hp);
  int bad = ferror(f); if (fclose(f)) bad = 1;
  free(b); printf("summary=%s|handles.csv %d handles with a name or a target, of %llu in the system; named-pipes.csv %d pipes; %d processes not readable; %d names without an answer\n", bad || lim ? "PARTIAL" : rows ? "OK" : "EMPTY", rows, (unsigned long long)n, pipes, denied, BLOCKED); return 0; }

/* ---------------------------------------------------------------- kernel: loaded modules and trust state */
typedef struct { PVOID sect, mapped, base; ULONG size, flags; USHORT load, init, count, off; char path[256]; } kmod;
static int cmd_kernel(const char *dir) {
  FILE *f = out_open(dir, "kernel-modules.csv", "name,path,base_address,size,load_order,load_count"), *g = out_open(dir, "kernel-state.csv", "check,value,meaning"); ULONG cap = 1u << 20, got = 0; BYTE *b = NULL; LONG r = -1; int n = 0;
  if (!f || !g || !QSI) { printf("summary=FAILED|cannot write or system functions not available\n"); return 1; }
  for (int i = 0; i < 6; i++) { free(b); b = (BYTE *)malloc(cap); if (!b) break; r = QSI(11, b, cap, &got); if (r != (LONG)0xC0000004) break; cap = got > cap ? got + 65536 : cap * 2; }
  if (b && r >= 0) { ULONG c; memcpy(&c, b, 4); size_t o = sizeof(ULONG_PTR); for (ULONG i = 0; i < c && o + sizeof(kmod) <= cap; i++, o += sizeof(kmod)) { kmod m; memcpy(&m, b + o, sizeof m); m.path[255] = 0; const char *nm = m.off < 255 ? m.path + m.off : m.path;
      fprintf(f, "\"%s\",\"%s\",0x%llx,%lu,%u,%u\n", nm, m.path, (unsigned long long)(uintptr_t)m.base, (unsigned long)m.size, m.load, m.count); n++; } }
  free(b);
  ULONG ci[2] = { 8, 0 }; if (QSI(103, ci, sizeof ci, NULL) >= 0) { fprintf(g, "code_integrity_options,0x%lx,raw value\n", (unsigned long)ci[1]); fprintf(g, "driver_signature_enforcement,%s,%s\n", ci[1] & 1 ? "on" : "OFF", ci[1] & 1 ? "" : "unsigned drivers can load");
    fprintf(g, "test_signing,%s,%s\n", ci[1] & 2 ? "ON" : "off", ci[1] & 2 ? "test-signed drivers can load" : ""); fprintf(g, "memory_integrity_hvci,%s,kernel code protected by the hypervisor\n", ci[1] & 0x400 ? "on" : "off"); }
  else fprintf(g, "code_integrity,not available,this Windows version does not report it\n");
  BYTE kd[2] = { 0, 0 }; if (QSI(35, kd, sizeof kd, NULL) >= 0) fprintf(g, "kernel_debugger_enabled,%s,%s\n", kd[0] ? "YES" : "no", kd[0] ? "a debugger can change the kernel" : "");
  fprintf(g, "interrupt_and_system_call_tables,not read,these tables are in kernel memory: check them in the RAM image (for example Volatility 3: windows.ssdt and windows.driverirp)\n");
  int bad = ferror(f) || ferror(g); if (fclose(f)) bad = 1;
  if (fclose(g)) bad = 1;
  printf("summary=%s|kernel-modules.csv %d modules, kernel-state.csv; the interrupt and system call tables can only be checked in the RAM image\n", bad ? "PARTIAL" : n ? "OK" : "EMPTY", n); return 0; }

int livemem_cmd(const char *cmd, const char *dir) {
  HMODULE nt = GetModuleHandleA("ntdll.dll"), k = GetModuleHandleA("kernel32.dll"); QSI = (qsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation"); QOB = (qob_t)(void *)GetProcAddress(nt, "NtQueryObject"); QTH = (qth_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
  GMF = (gmf_t)(void *)GetProcAddress(k, "K32GetMappedFileNameW"); if (!GMF) { HMODULE p = LoadLibraryA("psapi.dll"); if (p) GMF = (gmf_t)(void *)GetProcAddress(p, "GetMappedFileNameW"); }
  debug_priv(); int rc = !strcmp(cmd, "memscan") ? cmd_memscan(dir) : !strcmp(cmd, "handles") ? cmd_handles(dir) : cmd_kernel(dir);
  fflush(stdout); ExitProcess((UINT)rc); }                          /* a blocked name thread must not hold the program */
