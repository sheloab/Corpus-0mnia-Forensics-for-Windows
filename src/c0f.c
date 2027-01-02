/* c0f.exe - C0F for Windows launcher and core.
 * Verifies the kit, shows the warning screen, collects, writes report/custody/hashes, builds the encrypted archive.
 * Archive name and password follow C0F Linux exactly:
 *   <HOST>_<IP>_<DD-Mon-YYYY>_<HH-MM-SS>-<5 digit fraction>_UTC<+hhmm>.7z, default password = short host name.
 * Inside the archive the folder has a short neutral name, C0F_<run ID>: it leaves room for long file paths after extracting.
 * Raw NTFS copies come from c0f-ntfs (separate program in the kit); live data comes from Windows APIs, never from cmd.exe.
 * SPDX-License-Identifier: MIT OR GPL-2.0-or-later */
#define WIN32_LEAN_AND_MEAN
#include <ctype.h>
#include <io.h>
#include <winsock2.h>     /* types only: no function of it is used, so the program does not need ws2_32.dll */
#include <ws2tcpip.h>
#include <windows.h>
#include <winsvc.h>
#include <sddl.h>
#include <aclapi.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include "hash.h"
#include "iphlp2.h"
#include "progress.h"

#define C0F_VERSION "0.4.3"
#define OFFICIAL_KEY "RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p"
#define PM 1040
#define ITEM_LIMIT_SEC 1800

/* ---------------------------------------------------------------- state */
static char KIT[PM], OUTBASE[PM], WORK[PM], NAME[PM], HOST[64], HOSTIP[64], DRV[4] = "C:";
static char PW[256], PW_SRC[32] = "short hostname", ARC[PM];
static char HOST_RAW[64]; static char KITDETAIL[4096], KITTMP[PM];
static char HELPER[PM], Z7[PM], MINISIGN[PM];
static int OPT_NORAM, RAM_OK, NOADMIN;
static char RAMTOOL[PM];
static volatile uint64_t NOW_POS = (uint64_t)-1;   /* bytes of the current file that are hashed: for the progress line; -1 = not known */
static char IMG_ON[64];   /* in image mode: the name of this computer */
static int img_user(PSID sid, char *o, size_t n); static int img_get(const char *sub, const char *name, char *o, size_t n, uint64_t *num); static int img_dw(const char *sub, const char *name, DWORD *out); static int img_nvalues(const char *sub);
static int IMG;   /* --image E: collects from another drive (a mounted disk image) instead of this computer */
static int OPT_YES, OPT_DRY, OPT_KEEPWORK, OPT_NOARC, IS64;
static int OPT_UNATT, OPT_VERIFY, OPT_CTRDATA, OPT_DBFOR, OPT_TEMP = 1;
static int N_OK, N_EMPTY, N_NOTFOUND, N_FAIL, N_PART, N_SKIPITEM;
static FILE *ITEMS, *FAILS, *LOGF;
static char HTMLNAME[512];
static char CASE_ID[96], INCIDENT[480], COLLECTOR[240], OPT_CASE_S[512], OPT_INC_S[512], OPT_COL_S[512];
static char TS_START_UTC[40], TS_END_UTC[40], TS_START_LOCAL[48], TS_END_LOCAL[48];
static char OSNAME[256] = "Windows", OSVER[64], ARCH[16], KITSTATE[400] = "not checked"; static int KITOK = 1;
static uint64_t EST_RAW;

/* ---------------------------------------------------------------- text helpers */
static void w2u(const wchar_t *w, char *u, int n) { if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, u, n, NULL, NULL)) u[0] = 0; }
static void u2w(const char *u, wchar_t *w, int n) { if (!MultiByteToWideChar(CP_UTF8, 0, u, -1, w, n)) w[0] = 0; }
/* file paths of 240 or more characters get the \\?\ prefix (made absolute first): the 260-character MAX_PATH limit then does not apply.
   Short paths are converted exactly as before. */
static void u2wp(const char *u, wchar_t *w, int n) {
  if (strlen(u) < 240 || !strncmp(u, "\\\\?\\", 4)) { u2w(u, w, n); return; }
  wchar_t t[PM], f[PM]; u2w(u, t, PM); DWORD k = GetFullPathNameW(t, PM, f, NULL);
  if (!k || k >= PM) { u2w(u, w, n); return; }
  if (f[0] == L'\\' && f[1] == L'\\') _snwprintf(w, n, L"\\\\?\\UNC\\%ls", f + 2); else _snwprintf(w, n, L"\\\\?\\%ls", f);
}
static char EARLYLOG[16384];
#include "support.inc"
#include "diag.inc"
static LONG WINAPI crash_filter(EXCEPTION_POINTERS *e) {
  /* last resort: say what happened and where the data is; the working folder is left as it is */
  fprintf(stderr, "\n[C0F] UNEXPECTED ERROR 0x%08lX. Everything collected so far is kept in the output folder; see c0f-run.log and the support log.\n", (unsigned long)e->ExceptionRecord->ExceptionCode);
  FILE *lf[2] = { LOGF, SUPF }; for (int i = 0; i < 2; i++) if (lf[i]) { fprintf(lf[i], "[C0F] UNEXPECTED ERROR 0x%08lX at %p in step \"%s\"; run stopped here, collected data kept\n", (unsigned long)e->ExceptionRecord->ExceptionCode, e->ExceptionRecord->ExceptionAddress, STEP); fflush(lf[i]); }
  if (ITEMS) fflush(ITEMS);
  if (FAILS) fflush(FAILS);
  con_restore();
  return EXCEPTION_EXECUTE_HANDLER;
}
static void utc_now(char *o, size_t n) { SYSTEMTIME st; GetSystemTime(&st); snprintf(o, n, "%04d-%02d-%02dT%02d:%02d:%02dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond); }
static long tz_bias_min(void) { TIME_ZONE_INFORMATION tz; DWORD r = GetTimeZoneInformation(&tz); return -(tz.Bias + (r == TIME_ZONE_ID_DAYLIGHT ? tz.DaylightBias : 0)); }
static void local_now(char *o, size_t n) {
  SYSTEMTIME st; GetLocalTime(&st); long b = tz_bias_min(); char sg = b < 0 ? '-' : '+'; if (b < 0) b = -b;
  snprintf(o, n, "%04d-%02d-%02d %02d:%02d:%02d %c%02ld%02ld", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, sg, b / 60, b % 60);
}
static void human(uint64_t b, char *o, size_t n) {
  if (b >= (1ULL << 30)) snprintf(o, n, "%.2f GB", (double)b / (1ULL << 30)); else if (b >= (1ULL << 20)) snprintf(o, n, "%.1f MB", (double)b / (1ULL << 20)); else snprintf(o, n, "%llu bytes", (unsigned long long)b);
}

/* ---------------------------------------------------------------- files, hashing, csv */
static int file_hash(const char *path, char sha[65], char md5[33], uint64_t *size) {
  wchar_t w[PM]; u2wp(path, w, PM);
  HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (h == INVALID_HANDLE_VALUE) return -1;
  dualhash d; dual_init(&d); static unsigned char buf[1 << 20]; DWORD got; uint64_t tot = 0; NOW_POS = 0;
  while (ReadFile(h, buf, sizeof buf, &got, NULL) && got) { dual_update(&d, buf, got); tot += got; NOW_POS = tot; }
  NOW_POS = (uint64_t)-1; CloseHandle(h); dual_final(&d, sha, md5); if (size) *size = tot; return 0;
}
static FILE *fopen_u(const char *path, const wchar_t *mode) { wchar_t w[PM]; u2wp(path, w, PM); return _wfopen(w, mode); }
static void csvq(FILE *f, const char *s) { fputc('"', f); for (; *s; s++) { if (*s == '"') fputc('"', f); fputc(*s, f); } fputc('"', f); }
static int dir_make(const char *p) { /* also creates missing parent folders */
  wchar_t w[PM]; u2wp(p, w, PM);
  for (wchar_t *c = w + 3; *c; c++) if (*c == L'\\') { *c = 0; CreateDirectoryW(w, NULL); *c = L'\\'; }
  return CreateDirectoryW(w, NULL) || GetLastError() == ERROR_ALREADY_EXISTS; }
static int exists(const char *p) { wchar_t w[PM]; u2wp(p, w, PM); return GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES; }
static void rmtree(const char *dir) {
  wchar_t pat[PM], wd[PM]; char sub[PM], nm[PM]; WIN32_FIND_DATAW fd; u2wp(dir, wd, PM); _snwprintf(pat, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(pat, &fd);
  if (h != INVALID_HANDLE_VALUE) {
    do {
      if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
      w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm); wchar_t ws[PM]; u2wp(sub, ws, PM);
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) rmtree(sub); RemoveDirectoryW(ws); }
      else { SetFileAttributesW(ws, FILE_ATTRIBUTE_NORMAL); DeleteFileW(ws); }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
  }
  RemoveDirectoryW(wd);
}
static void discard_work(void) { static LONG once; if (InterlockedExchange(&once, 1)) return; if (ITEMS) fclose(ITEMS); if (FAILS) fclose(FAILS); if (ERRS) fclose(ERRS); if (LOGF) fclose(LOGF); ITEMS = FAILS = ERRS = LOGF = NULL; if (SUPF) { wchar_t w[PM]; fclose(SUPF); SUPF = NULL; u2wp(SUPPATH, w, PM); DeleteFileW(w); } rmtree(WORK); }

/* items.csv: id,item,status,detail; failures.csv gets everything that is not OK / EMPTY / NOT_FOUND */
static uint64_t tree_size(const char *dir) {
  wchar_t pat[PM], wd[PM]; WIN32_FIND_DATAW fd; uint64_t t = 0; u2wp(dir, wd, PM); _snwprintf(pat, PM, L"%ls\\*", wd); HANDLE h = FindFirstFileW(pat, &fd); if (h == INVALID_HANDLE_VALUE) return 0;
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { char nm[PM], sub[2 * PM]; if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm); if (strlen(sub) < PM) t += tree_size(sub); }
    else t += ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow; } while (FindNextFileW(h, &fd));
  FindClose(h); return t; }
static uint64_t ITEM_BYTES, OUT_BYTES0;                             /* ITEM_BYTES: set by the raw copy; otherwise the growth of the result folders */
static uint64_t out_bytes(void) { static const char *sub[] = { "live", "parsed", "raw\\mft", "raw\\usn", "raw\\memory" }; char d[PM + 32]; uint64_t t = 0; for (size_t i = 0; i < sizeof sub / sizeof sub[0]; i++) { snprintf(d, sizeof d, "%s\\%s", WORK, sub[i]); t += tree_size(d); } return t; }
static int IN_RAW;                                                 /* 1 = the results of the one-pass raw copy are being written */
static void item(const char *id, const char *what, const char *status, const char *detail) {
  char sd[1400]; if (STOP && (!strcmp(status, "FAILED") || !strcmp(status, "TIMEOUT") || !strcmp(status, "PARTIAL"))) { status = "PARTIAL"; snprintf(sd, sizeof sd, "%s; stopped by the operator (Ctrl+C)", detail); detail = sd; }
  fprintf(ITEMS, "%s,", id); csvq(ITEMS, what); fprintf(ITEMS, ",%s,", status); csvq(ITEMS, detail); fprintf(ITEMS, "\n"); fflush(ITEMS);
  int err = 0;
  if (!strcmp(status, "OK")) N_OK++; else if (!strcmp(status, "EMPTY")) N_EMPTY++; else if (!strcmp(status, "NOT_FOUND")) N_NOTFOUND++; else if (!strcmp(status, "SKIPPED")) { N_SKIPITEM++; }   /* files above --max-file-mb: listed per file in failures.csv, not a failure */
  else {
    if (!strcmp(status, "PARTIAL")) N_PART++; else N_FAIL++;
    fprintf(FAILS, "%s,", id); csvq(FAILS, what); fprintf(FAILS, ",%s,", status); csvq(FAILS, detail); fprintf(FAILS, "\n"); fflush(FAILS); err = 1;
  }
  say("%-12s %-10s %s", id, status, what);
  { DWORD now = GetTickCount(); char dur[24], sz[32]; uint64_t tot = IN_RAW ? 0 : out_bytes(), add = IN_RAW ? ITEM_BYTES : tot > OUT_BYTES0 ? tot - OUT_BYTES0 : 0; if (!IN_RAW) OUT_BYTES0 = tot; hms_(now - ITEM_T0, dur, sizeof dur); human(add, sz, sizeof sz);
    if (IN_RAW) logf_("RESULT %s status=%s size=%s detail=%s", id, status, sz, detail); else logf_("RESULT %s status=%s duration=%s size=%s detail=%s", id, status, dur, sz, detail);
    if (err) err_row(id, what, detail);
    ITEM_T0 = now; }
}

/* ---------------------------------------------------------------- free space floor: never fill the disk of the examined system
 * SPACE_FLOOR is set once (5 % of the output volume, at least 1 GB). Large steps do not start below it, and a running helper program is stopped
 * when the free space falls below it. Small results (live state, logs, reports) are always written. */
static uint64_t SPACE_FLOOR; static wchar_t SPACE_PATH[PM]; static int LOWSPACE, RUN_GUARD;
static uint64_t space_free(void) { ULARGE_INTEGER fr, tot, tf; if (!SPACE_PATH[0] || !GetDiskFreeSpaceExW(SPACE_PATH, &fr, &tot, &tf)) return (uint64_t)-1; return fr.QuadPart; }
static int space_low(uint64_t extra) {                              /* 1 = extra more bytes would bring the free space below the floor */
  if (!SPACE_FLOOR) return 0;
  uint64_t f = space_free(); if (f == (uint64_t)-1 || (f >= extra && f - extra >= SPACE_FLOOR)) return 0;
  if (!LOWSPACE) { char a[32], b[32]; human(f, a, 32); human(SPACE_FLOOR, b, 32); say("WARNING: low disk space on the output drive (%s free, floor %s): large items are skipped from now on, the rest is still collected", a, b); }
  LOWSPACE = 1; return 1; }
static int no_space(const char *id, const char *what, uint64_t extra) { if (!space_low(extra)) return 0; item(id, what, "SKIPPED", "NO_SPACE: not enough free space on the output drive (floor reached)"); return 1; }

/* ---------------------------------------------------------------- run a program with output to a file and a time limit */
static int RUN_CONSOLE;                                            /* 1 = the child shares this console (WinPmem needs one); default: hidden */
/* the command line for the logs, without the archive password */
static void ctx_cmd(const char *c) { char *q; snprintf(CTX_IN, sizeof CTX_IN, "%s", c); CTX_OUT[0] = 0; if (strstr(c, Z7) && (q = strstr(CTX_IN, "\"-p")) != NULL) { const char *e = strchr(strstr(c, "\"-p") + 3, '"'); snprintf(q, sizeof CTX_IN - (size_t)(q - CTX_IN), "\"-p<password>\"%s", e ? e + 1 : ""); } }
static int run(const char *cmdline, const char *outfile, const char *cwd, int limit_sec, DWORD *rc) {
  ctx_cmd(cmdline); if (PROG) { PROG->path[0] = 0; PROG->size_lo = PROG->size_hi = -1; }
  wchar_t cmd[4 * PM], of[PM], cw[PM]; u2w(cmdline, cmd, 4 * PM);
  SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE ho = INVALID_HANDLE_VALUE;
  if (outfile) { u2w(outfile, of, PM); ho = CreateFileW(of, FILE_APPEND_DATA, FILE_SHARE_READ, &sa, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL); }
  STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si; PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
  HANDLE hn = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
  if (ho != INVALID_HANDLE_VALUE) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = ho; si.hStdError = ho; si.hStdInput = hn; }
  if (cwd) u2w(cwd, cw, PM);
  BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, RUN_CONSOLE ? CREATE_NEW_PROCESS_GROUP : CREATE_NO_WINDOW, NULL, cwd ? cw : NULL, &si, &pi);
  if (ho != INVALID_HANDLE_VALUE) CloseHandle(ho);
  if (hn != INVALID_HANDLE_VALUE) CloseHandle(hn);
  if (!ok) { DWORD e = GetLastError(); snprintf(CTX_OUT, sizeof CTX_OUT, "the helper program did not start, Windows error %lu", (unsigned long)e); logf_("cannot start a helper program, Windows error %lu: %s", (unsigned long)e, CTX_IN); return -1; }
  lock_out(); CHILD = pi.hProcess; unlock_out(); logf_("HELPER %s", CTX_IN);
  DWORD rt0 = GetTickCount();
  int res = 0; DWORD limit = (DWORD)limit_sec * 1000;               /* four times a second: operator stop, time limit, free space (guarded runs) */
  while (WaitForSingleObject(pi.hProcess, 250) == WAIT_TIMEOUT) { int low = RUN_GUARD && !STOP && space_low(0);
    if (STOP || low || GetTickCount() - rt0 >= limit) { TerminateProcess(pi.hProcess, 99); WaitForSingleObject(pi.hProcess, 5000); res = low ? 2 : 1; break; } }   /* 1 = time limit or operator stop, 2 = free space floor */
  DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code); if (rc) *rc = code; lock_out(); CHILD = NULL; unlock_out(); snprintf(CTX_OUT, sizeof CTX_OUT, "helper %s, exit code %lu, %lu.%01lu s", res == 1 ? (STOP ? "stopped by the operator" : "time limit") : res == 2 ? "free space floor" : "finished", (unsigned long)code, (unsigned long)((GetTickCount() - rt0) / 1000), (unsigned long)((GetTickCount() - rt0) % 1000 / 100)); logf_("HELPER END %s", CTX_OUT); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return res;
}

/* ---------------------------------------------------------------- system facts */
typedef LONG (WINAPI *rtlgetver_t)(OSVERSIONINFOW *);
static void os_detect(void) {
  OSVERSIONINFOW v; memset(&v, 0, sizeof v); v.dwOSVersionInfoSize = sizeof v;
  HMODULE nt = GetModuleHandleA("ntdll.dll"); rtlgetver_t f = nt ? (rtlgetver_t)(void *)GetProcAddress(nt, "RtlGetVersion") : NULL;
  if (!f || f(&v) != 0) { memset(&v, 0, sizeof v); v.dwOSVersionInfoSize = sizeof v; }
  snprintf(OSVER, sizeof OSVER, "%lu.%lu.%lu", (unsigned long)v.dwMajorVersion, (unsigned long)v.dwMinorVersion, (unsigned long)v.dwBuildNumber);
  HKEY k; if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
    DWORD sz = sizeof OSNAME, ty; if (RegQueryValueExA(k, "ProductName", NULL, &ty, (LPBYTE)OSNAME, &sz) != ERROR_SUCCESS) strcpy(OSNAME, "Windows"); OSNAME[sizeof OSNAME - 1] = 0;
    /* Windows 11 still stores "Windows 10" as its name: the build number decides (22000 and later). Servers have their own names. */
    if (v.dwBuildNumber >= 22000 && !strncmp(OSNAME, "Windows 10", 10)) OSNAME[9] = '1';
    RegCloseKey(k);
  }
  typedef void (WINAPI *gnsi_t)(SYSTEM_INFO *); SYSTEM_INFO si; memset(&si, 0, sizeof si);
  gnsi_t g = (gnsi_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetNativeSystemInfo"); if (g) g(&si); else GetSystemInfo(&si);
  switch (si.wProcessorArchitecture) { case 9: strcpy(ARCH, "x86_64"); IS64 = 1; break; case 0: strcpy(ARCH, "x86"); break; case 12: strcpy(ARCH, "arm64"); IS64 = 1; break; default: strcpy(ARCH, "other"); }
}
static void host_identity(void) {
  wchar_t w[256]; DWORD n = 256; char u[256], h[64]; int i, j = 0;
  if (GetComputerNameExW(ComputerNameDnsHostname, w, &n)) w2u(w, u, sizeof u); else u[0] = 0;
  { int r = 0; for (i = 0; u[i] && u[i] != '.' && r < 63; i++) HOST_RAW[r++] = u[i]; HOST_RAW[r] = 0; }   /* the real short name: it is the archive password */
  for (i = 0; u[i] && u[i] != '.' && j < 40; i++) { unsigned char c = (unsigned char)u[i];
    if (c & 0x80) { if ((c & 0xC0) != 0x80) h[j++] = '-'; continue; }                               /* one '-' per non-ASCII character, not per byte */
    h[j++] = ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '_' || c == '-') ? (char)c : '-'; }
  h[j] = 0;
  { static const char *rsv[] = { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9" };
    for (size_t q = 0; q < sizeof rsv / sizeof rsv[0]; q++) if (!_stricmp(h, rsv[q])) { char t[64]; snprintf(t, sizeof t, "host-%s", h); snprintf(h, sizeof h, "%s", t); break; } }   /* Windows device names cannot be folder names */
  if (!h[0] || !_stricmp(h, "localhost")) {
    HKEY k; char g[80] = "unknown"; DWORD sz = sizeof g, ty;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) { if (RegQueryValueExA(k, "MachineGuid", NULL, &ty, (LPBYTE)g, &sz) != ERROR_SUCCESS) strcpy(g, "unknown"); RegCloseKey(k); }
    g[8] = 0; snprintf(h, sizeof h, "host-%s", g); if (!HOST_RAW[0]) snprintf(HOST_RAW, sizeof HOST_RAW, "%s", h);
  }
  snprintf(HOST, sizeof HOST, "%s", h);
  strcpy(HOSTIP, "noip");                         /* IPv4 of the adapter that has a default gateway, else the first adapter with an address */
  HMODULE m = LoadLibraryA("iphlpapi.dll");
  if (m) {
    typedef DWORD (WINAPI *gai_t)(PIP_ADAPTER_INFO, PULONG); gai_t gai = (gai_t)(void *)GetProcAddress(m, "GetAdaptersInfo"); ULONG len = 0;
    if (gai && gai(NULL, &len) == ERROR_BUFFER_OVERFLOW) {
      PIP_ADAPTER_INFO b = (PIP_ADAPTER_INFO)malloc(len), a; char first[16] = "";
      if (b && gai(b, &len) == NO_ERROR) for (a = b; a; a = a->Next) {
        const char *ip = a->IpAddressList.IpAddress.String; if (!strcmp(ip, "0.0.0.0") || !ip[0]) continue;
        if (!first[0]) snprintf(first, sizeof first, "%s", ip);
        if (a->GatewayList.IpAddress.String[0] && strcmp(a->GatewayList.IpAddress.String, "0.0.0.0")) { snprintf(HOSTIP, sizeof HOSTIP, "%s", ip); first[0] = 0; break; }
      }
      if (first[0]) snprintf(HOSTIP, sizeof HOSTIP, "%s", first);
      free(b);
    }
    FreeLibrary(m);
  }
}
static void make_name(void) {
  static const char *mon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
  SYSTEMTIME st; GetLocalTime(&st); FILETIME ft; GetSystemTimeAsFileTime(&ft);
  uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime; unsigned frac = (unsigned)((t % 10000000ULL) / 100); /* first 5 digits of the 7-digit fraction */
  long b = tz_bias_min(); char sg = b < 0 ? '-' : '+'; if (b < 0) b = -b; char ip[64]; snprintf(ip, sizeof ip, "%s", HOSTIP);
  snprintf(NAME, sizeof NAME, "%s_%s_%02d-%s-%04d_%02d-%02d-%02d-%05u_UTC%c%02ld%02ld", HOST, ip, st.wDay, mon[(st.wMonth - 1) % 12], st.wYear, st.wHour, st.wMinute, st.wSecond, frac, sg, b / 60, b % 60);
}

/* ---------------------------------------------------------------- kit layout and verification */
static void kit_paths(void) {
  wchar_t w[PM]; GetModuleFileNameW(NULL, w, PM); char u[PM]; w2u(w, u, sizeof u); char *s = strrchr(u, '\\'); if (s) *s = 0; snprintf(KIT, sizeof KIT, "%s", u);
  snprintf(HELPER, sizeof HELPER, "%s\\bin\\c0f-ntfs-%s.exe", KIT, IS64 ? "x86_64" : "i686");
  snprintf(Z7, sizeof Z7, "%s\\bin\\%s\\7za.exe", KIT, IS64 ? "x64" : "x86");
  snprintf(MINISIGN, sizeof MINISIGN, "%s\\minisign\\x86_64\\minisign.exe", KIT);
}
static int verify_kit(void) {
  char cmd[4 * PM], out[PM], sums[PM], sig[PM], pub[PM]; DWORD rc = 1;
  snprintf(sums, sizeof sums, "%s\\SHA256SUMS", KIT); snprintf(sig, sizeof sig, "%s\\SHA256SUMS.minisig", KIT); snprintf(pub, sizeof pub, "%s\\c0f-minisign.pub", KIT);
  { char t[PM]; GetTempPathA(PM, t); snprintf(out, sizeof out, "%sc0f-minisign-check-%lu.txt", t, (unsigned long)GetCurrentProcessId()); snprintf(KITTMP, sizeof KITTMP, "%s", out); }
  if (!exists(sums)) { snprintf(KITSTATE, sizeof KITSTATE, "FAILED: SHA256SUMS missing"); return 0; }
  int sigok = 0, official = 0, mscannot = 0;
  if (IS64 && exists(MINISIGN) && exists(sig)) {
    snprintf(cmd, sizeof cmd, "\"%s\" -Vm \"%s\" -x \"%s\" -P %s", MINISIGN, sums, sig, OFFICIAL_KEY);
    int rr = run(cmd, out, NULL, 60, &rc); if (rr < 0) rc = 0xFFFFFFFFUL;
    /* the program could not even start (missing runtime DLL, bad image): this says nothing about the signature */
    if (rr < 0 || (rr == 0 && (rc == 0xC0000135UL || rc == 0xC000007BUL || rc == 0xC0000139UL || rc == 0xC0000142UL))) mscannot = 1;
    if (rr == 0 && rc == 0) { sigok = 1; official = 1; }
    else if (mscannot) { /* do not try the second key with a program that cannot run */ }
    else if (exists(pub)) {
      snprintf(cmd, sizeof cmd, "\"%s\" -Vm \"%s\" -x \"%s\" -p \"%s\"", MINISIGN, sums, sig, pub);
      if (run(cmd, out, NULL, 60, &rc) == 0 && rc == 0) sigok = 1;
    }
  }
  /* every file in SHA256SUMS must exist and match */
  FILE *f = fopen_u(sums, L"rb"); int bad = 0, nfile = 0; char line[PM + 80];
  if (!f) { snprintf(KITSTATE, sizeof KITSTATE, "FAILED: cannot read SHA256SUMS"); return 0; }
  while (fgets(line, sizeof line, f)) {
    char *e = line + strlen(line); while (e > line && (e[-1] == '\n' || e[-1] == '\r')) *--e = 0;
    if (strlen(line) < 67 || line[64] != ' ') continue;
    char hex[65]; memcpy(hex, line, 64); hex[64] = 0; const char *rel = line + 66; if (*rel == '*') rel++;
    char path[PM], sha[65], md5[33]; snprintf(path, sizeof path, "%s\\%s", KIT, rel); for (char *p = path; *p; p++) if (*p == '/') *p = '\\';
    nfile++; if (file_hash(path, sha, md5, NULL) != 0 || _stricmp(sha, hex) != 0) { bad++; say("kit file does not match: %s", rel); { size_t kl = strlen(KITDETAIL); if (kl + 400 < sizeof KITDETAIL) snprintf(KITDETAIL + kl, sizeof KITDETAIL - kl, "  %s\r\n", rel); } }
  }
  fclose(f);
  if (bad) { snprintf(KITSTATE, sizeof KITSTATE, "COMPROMISED: %d of %d kit file(s) missing or changed", bad, nfile); return 0; }
  if (official) { snprintf(KITSTATE, sizeof KITSTATE, "VERIFIED: official C0F release key, %d files match", nfile); return 1; }
  if (sigok) { snprintf(KITSTATE, sizeof KITSTATE, "VERIFIED but NOT the official C0F release key (own build); %d files match", nfile); return 1; }
  if (mscannot) { snprintf(KITSTATE, sizeof KITSTATE, "file hashes match (%d files); signature NOT checked: minisign.exe cannot start on this Windows (exit 0x%08lX; Windows 7, 8.1 and Server 2012 R2 need the Universal C Runtime update KB2999226): check the signature on your workstation", nfile, (unsigned long)rc); return 1; }
  if (!IS64) { snprintf(KITSTATE, sizeof KITSTATE, "file hashes match (%d files); signature NOT checked (no minisign for 32-bit Windows): check it on your workstation", nfile); return 1; }
  snprintf(KITSTATE, sizeof KITSTATE, "SIGNATURE NOT VALID: hashes match (%d files) but SHA256SUMS is not signed by a key I can check", nfile); return 0;
}

/* ---------------------------------------------------------------- raw copy lists (live directory walk with the redirection off) */
typedef struct { FILE *f; int n; uint64_t sum; int skip; } lst;
#include "dbloc.inc"
#include "cat.inc"
/* ---------------------------------------------------------------- live data, written as CSV */
static FILE *csvopen(const char *name, const char *header) { char p[PM]; snprintf(p, sizeof p, "%s\\live\\%s", WORK, name); FILE *f = fopen_u(p, L"wb"); if (f) fprintf(f, "%s\n", header); return f; }
#include "live3.inc"
static void live_system(void) {
  FILE *f = csvopen("system.csv", "key,value"); if (!f) { item("LIVE-SYS", "system facts", "FAILED", "cannot write"); return; }
  char b[PM], t[64]; wchar_t w[256]; DWORD n = 256; MEMORYSTATUSEX ms; ms.dwLength = sizeof ms; SYSTEM_INFO si; GetSystemInfo(&si);
  fprintf(f, "os_name,"); csvq(f, OSNAME); fprintf(f, "\nos_version,%s\narchitecture,%s\n", OSVER, ARCH); fprintf(f, "hostname,"); csvq(f, HOST); fprintf(f, "\n");
  if (GetComputerNameExW(ComputerNameDnsFullyQualified, w, &n)) { w2u(w, b, sizeof b); fprintf(f, "fqdn,"); csvq(f, b); fprintf(f, "\n"); }
  n = 256; if (GetUserNameW(w, &n)) { w2u(w, b, sizeof b); fprintf(f, "run_as_user,"); csvq(f, b); fprintf(f, "\n"); }
  utc_now(t, sizeof t); fprintf(f, "utc_now,%s\n", t); local_now(t, sizeof t); fprintf(f, "local_now,%s\n", t);
  typedef ULONGLONG (WINAPI *gt64_t)(void); gt64_t g = (gt64_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount64");
  { unsigned long long up = g ? (unsigned long long)g() : (unsigned long long)GetTickCount(); fprintf(f, "uptime_seconds,%llu\n", up / 1000); sys_facts(f, up); }
  fprintf(f, "logical_processors,%lu\n", (unsigned long)si.dwNumberOfProcessors);
  if (GlobalMemoryStatusEx(&ms)) fprintf(f, "physical_memory_bytes,%llu\n", (unsigned long long)ms.ullTotalPhys);
  fprintf(f, "system_drive,%s\n", DRV); fclose(f); item("LIVE-SYS", "system facts (OS, host, time, time zone, last boot, hardware, PowerShell)", "OK", "system.csv");
}
/* The service control manager is asked over RPC with no time limit. On one Windows 11 machine a call never returned right
   after the RAM driver was unloaded and the whole collection stood still. So the work runs in a helper thread: if it does not
   answer in 120 s it is retried once (only while nothing has been written yet), otherwise it is reported as TIMEOUT and the
   rest of the collection continues. SVC_CLAIM makes sure only one side reports the item. */
static volatile LONG SVC_OPENED, SVC_CLAIM;
static void svc_report(const char *st, const char *d) { if (InterlockedCompareExchange(&SVC_CLAIM, 1, 0) == 0) item("LIVE-SVC", "services (all, with start type)", st, d); }
static DWORD WINAPI svc_thread(LPVOID a) {
  (void)a; SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE); if (!m) { svc_report("FAILED", "OpenSCManager failed"); return 0; }
  DWORD need = 0, cnt = 0, resume = 0; EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL, NULL, 0, &need, &cnt, &resume, NULL);
  BYTE *b = (BYTE *)malloc(need + 65536); int n = 0; resume = 0; FILE *f = NULL;
  if (b && EnumServicesStatusExW(m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL, b, need + 65536, &need, &cnt, &resume, NULL)) {
    SVC_OPENED = 1; f = csvopen("services.csv", "name,display_name,type,state,pid,start_type,binary_path,account");
    if (!f) { free(b); CloseServiceHandle(m); svc_report("FAILED", "cannot write"); return 0; }
    ENUM_SERVICE_STATUS_PROCESSW *e = (ENUM_SERVICE_STATUS_PROCESSW *)b; static const char *stn[] = { "", "stopped", "start_pending", "stop_pending", "running", "continue_pending", "pause_pending", "paused" };
    static const char *stt[] = { "boot", "system", "auto", "demand", "disabled" }; char u[PM], u2[PM];
    for (DWORD i = 0; i < cnt; i++, n++) {
      w2u(e[i].lpServiceName, u, sizeof u); csvq(f, u); fputc(',', f); w2u(e[i].lpDisplayName, u, sizeof u); csvq(f, u);
      DWORD st = e[i].ServiceStatusProcess.dwCurrentState; fprintf(f, ",0x%lx,%s,%lu,", (unsigned long)e[i].ServiceStatusProcess.dwServiceType, st < 8 ? stn[st] : "?", (unsigned long)e[i].ServiceStatusProcess.dwProcessId);
      const char *start = "?"; u[0] = 0; u2[0] = 0; SC_HANDLE s = OpenServiceW(m, e[i].lpServiceName, SERVICE_QUERY_CONFIG);
      if (s) { DWORD sz = 0; QueryServiceConfigW(s, NULL, 0, &sz); QUERY_SERVICE_CONFIGW *c = (QUERY_SERVICE_CONFIGW *)malloc(sz + 1);
        if (c && QueryServiceConfigW(s, c, sz, &sz)) { start = c->dwStartType < 5 ? stt[c->dwStartType] : "?"; if (c->lpBinaryPathName) w2u(c->lpBinaryPathName, u, sizeof u); if (c->lpServiceStartName) w2u(c->lpServiceStartName, u2, sizeof u2); }
        free(c); CloseServiceHandle(s); }
      fprintf(f, "%s,", start); csvq(f, u); fputc(',', f); csvq(f, u2); fputc('\n', f);
    }
  }
  free(b); CloseServiceHandle(m); if (f) fclose(f); char d[64]; snprintf(d, sizeof d, "services.csv, %d entries", n); svc_report(n ? "OK" : "FAILED", n ? d : "enumeration failed");
  return 0;
}
static void live_services(void) {
  for (int attempt = 0; attempt < 2; attempt++) {
    SVC_OPENED = 0; SVC_CLAIM = 0; HANDLE h = CreateThread(NULL, 0, svc_thread, NULL, 0, NULL);
    if (!h) { svc_thread(NULL); return; }
    DWORD w = WaitForSingleObject(h, 120000); CloseHandle(h);
    if (w == WAIT_OBJECT_0) return;
    if (SVC_OPENED) break;
  }
  svc_report("TIMEOUT", "the service control manager did not answer within 120 s (a Windows call without a time limit); the rest of the collection continued");
}
static void ip4(DWORD a, char *o) { snprintf(o, 20, "%u.%u.%u.%u", (unsigned)(a & 255), (unsigned)((a >> 8) & 255), (unsigned)((a >> 16) & 255), (unsigned)(a >> 24)); }
/* IPv6 address in the short form of RFC 5952; a link-local address gets its interface number (%n) */
static void ip6(const BYTE *a, DWORD scope, char *o, size_t cap) {
  unsigned w[8]; int bs = -1, bl = 1; for (int i = 0; i < 8; i++) w[i] = ((unsigned)a[2 * i] << 8) | a[2 * i + 1];
  for (int i = 0; i < 8; ) { int j = i; while (j < 8 && !w[j]) j++; if (j - i > bl) { bs = i; bl = j - i; } i = j > i ? j : i + 1; }
  size_t n = 0; o[0] = 0;
  for (int i = 0; i < 8 && n + 8 < cap; i++) { if (i == bs) { n += (size_t)snprintf(o + n, cap - n, "::"); i += bl - 1; continue; } n += (size_t)snprintf(o + n, cap - n, "%s%x", (i && i != bs + (bs >= 0 ? bl : 0)) ? ":" : "", w[i]); }
  if (scope && n + 12 < cap) snprintf(o + n, cap - n, "%%%lu", (unsigned long)scope);
}
typedef struct { BYTE la[16]; DWORD lscope, lport; BYTE ra[16]; DWORD rscope, rport, state, pid; } tcp6row;   /* MIB_TCP6ROW_OWNER_PID */
typedef struct { BYTE la[16]; DWORD lscope, lport, pid; } udp6row;                                            /* MIB_UDP6ROW_OWNER_PID */
#define PORT16(p) ((unsigned)((((p) & 255) << 8) | (((p) >> 8) & 255)))
/* the table can grow between the size question and the read: ask again */
static void *net_table(DWORD (WINAPI *fn)(PVOID, PDWORD, BOOL, ULONG, int, ULONG), ULONG af, int cls, DWORD *err) {
  DWORD sz = 0; *err = fn(NULL, &sz, TRUE, af, cls, 0); if (*err != ERROR_INSUFFICIENT_BUFFER && *err != NO_ERROR) return NULL;
  for (int k = 0; k < 5; k++) { sz += 8192; void *t = calloc(1, sz); if (!t) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; } *err = fn(t, &sz, TRUE, af, cls, 0); if (*err == NO_ERROR) return t; free(t); if (*err != ERROR_INSUFFICIENT_BUFFER) return NULL; }
  return NULL;
}
static void live_network(void) {
  HMODULE m = LoadLibraryA("iphlpapi.dll"); if (!m) { item("LIVE-NET", "network connections", "FAILED", "iphlpapi missing"); return; }
  typedef DWORD (WINAPI *get_t)(PVOID, PDWORD, BOOL, ULONG, int, ULONG); get_t gt = (get_t)(void *)GetProcAddress(m, "GetExtendedTcpTable"), gu = (get_t)(void *)GetProcAddress(m, "GetExtendedUdpTable");
  static const char *tst[] = { "", "closed", "listen", "syn_sent", "syn_rcvd", "established", "fin_wait1", "fin_wait2", "close_wait", "closing", "last_ack", "time_wait", "delete_tcb" };
  int n = 0, n6 = 0, nu6 = 0; char a[24], b[24], a6[64], b6[64]; DWORD e6 = 0, eu6 = 0;
  FILE *f = csvopen("tcp.csv", "local_address,local_port,remote_address,remote_port,state,pid,process,path"); pids_load();
  if (f && gt) { DWORD sz = 0; gt(NULL, &sz, TRUE, 2, 5, 0); MIB_TCPTABLE_OWNER_PID *t = (MIB_TCPTABLE_OWNER_PID *)malloc(sz + 4096);
    if (t && gt(t, &sz, TRUE, 2, 5, 0) == NO_ERROR) for (DWORD i = 0; i < t->dwNumEntries; i++, n++) { MIB_TCPROW_OWNER_PID *r = &t->table[i]; ip4(r->dwLocalAddr, a); ip4(r->dwRemoteAddr, b);
      fprintf(f, "%s,%u,%s,%u,%s,%lu", a, (unsigned)(((r->dwLocalPort & 255) << 8) | ((r->dwLocalPort >> 8) & 255)), b, (unsigned)(((r->dwRemotePort & 255) << 8) | ((r->dwRemotePort >> 8) & 255)), r->dwState < 13 ? tst[r->dwState] : "?", (unsigned long)r->dwOwningPid); pid_cols(f, r->dwOwningPid); fputc('\n', f); }
    free(t); }
  if (f && gt) { DWORD *t = (DWORD *)net_table(gt, 23, 5, &e6);   /* 23 = AF_INET6 */
    if (t) { tcp6row *r = (tcp6row *)(t + 1); for (DWORD i = 0; i < t[0]; i++, r++, n6++) { ip6(r->la, r->lscope, a6, sizeof a6); ip6(r->ra, r->rscope, b6, sizeof b6);
      fprintf(f, "%s,%u,%s,%u,%s,%lu", a6, PORT16(r->lport), b6, PORT16(r->rport), r->state < 13 ? tst[r->state] : "?", (unsigned long)r->pid); pid_cols(f, r->pid); fputc('\n', f); } free(t); } }
  if (f) fclose(f);
  FILE *g = csvopen("udp.csv", "local_address,local_port,pid,process,path"); int nu = 0;
  if (g && gu) { DWORD sz = 0; gu(NULL, &sz, TRUE, 2, 1, 0); MIB_UDPTABLE_OWNER_PID *t = (MIB_UDPTABLE_OWNER_PID *)malloc(sz + 4096);
    if (t && gu(t, &sz, TRUE, 2, 1, 0) == NO_ERROR) for (DWORD i = 0; i < t->dwNumEntries; i++, nu++) { MIB_UDPROW_OWNER_PID *r = &t->table[i]; ip4(r->dwLocalAddr, a);
      fprintf(g, "%s,%u,%lu", a, (unsigned)(((r->dwLocalPort & 255) << 8) | ((r->dwLocalPort >> 8) & 255)), (unsigned long)r->dwOwningPid); pid_cols(g, r->dwOwningPid); fputc('\n', g); }
    free(t); }
  if (g && gu) { DWORD *t = (DWORD *)net_table(gu, 23, 1, &eu6);
    if (t) { udp6row *r = (udp6row *)(t + 1); for (DWORD i = 0; i < t[0]; i++, r++, nu6++) { ip6(r->la, r->lscope, a6, sizeof a6); fprintf(g, "%s,%u,%lu", a6, PORT16(r->lport), (unsigned long)r->pid); pid_cols(g, r->pid); fputc('\n', g); } free(t); } }
  if (g) fclose(g);
  pids_free(); FreeLibrary(m); char d[200]; snprintf(d, sizeof d, "tcp.csv %d rows IPv4 + %d IPv6, udp.csv %d rows IPv4 + %d IPv6", n, n6, nu, nu6);
  if (e6 || eu6) snprintf(d + strlen(d), sizeof d - strlen(d), "; IPv6 table not readable (Windows error tcp %lu, udp %lu)", (unsigned long)e6, (unsigned long)eu6);
  item("LIVE-NET", "network connections with owning process (IPv4 and IPv6)", (n + nu + n6 + nu6) ? "OK" : "EMPTY", d);
}
#include "evtx.inc"
#include "prefetch.inc"
#include "live2.inc"
#include "smb.inc"
#include "hive.inc"
#include "image.inc"
#include "bkeys.inc"
#include "analysis.inc"
#include "sha1.inc"
#include "visib.inc"
#include "drives.inc"
#include "secprod.inc"
#include "state.inc"
#include "accounts.inc"
#include "report.inc"
/* ---------------------------------------------------------------- hashes.csv and tools-used.csv over everything collected */
static int tree_count(const char *dir) {
  wchar_t pat[PM], wd[PM]; WIN32_FIND_DATAW fd; int n = 0; u2wp(dir, wd, PM); _snwprintf(pat, PM, L"%ls\\*", wd); HANDLE h = FindFirstFileW(pat, &fd); if (h == INVALID_HANDLE_VALUE) return 0;
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { char nm[PM], sub[2 * PM]; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm); if (strlen(sub) < PM) n += tree_count(sub); } else n++; } while (FindNextFileW(h, &fd));
  FindClose(h); return n; }
static FILE *HASHF; static int NHASH; static char WORKROOT[PM]; static char HASHES_SHA[65];
static void hash_tree(const char *dir) {
  wchar_t pat[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM], sha[65], md5[33]; u2wp(dir, wd, PM); _snwprintf(pat, PM, L"%ls\\*", wd);
  HANDLE h = FindFirstFileW(pat, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
    w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { hash_tree(sub); continue; }
    if (!_stricmp(nm, "hashes.csv")) continue;
    uint64_t sz = 0; SYSTEMTIME st; FileTimeToSystemTime(&fd.ftLastWriteTime, &st); now_file(sub, ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
    if (file_hash(sub, sha, md5, &sz) == 0) { csvq(HASHF, sub + strlen(WORKROOT) + 1); fprintf(HASHF, ",%llu,%s,%s,%04d-%02d-%02dT%02d:%02d:%02dZ\n", (unsigned long long)sz, sha, md5, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond); NHASH++; }
    else logf_("ERROR C0F-E014 HASHING | file: %s | output: cannot read the file (Windows error %lu): it is missing in hashes.csv", sub, (unsigned long)GetLastError());
    HASH_DONE++; HASH_BYTES += sz;
  } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static void tools_used(void) {
  char p[PM], sha[65], md5[33]; uint64_t sz; snprintf(p, sizeof p, "%s\\tools-used.csv", WORK); FILE *f = fopen_u(p, L"wb"); if (!f) return; fprintf(f, "tool,class,size,sha256,md5,path\n");
  wchar_t w[PM]; GetModuleFileNameW(NULL, w, PM); char self[PM]; w2u(w, self, sizeof self);
  const char *nm[] = { "c0f.exe", "c0f-ntfs", "7za.exe", "minisign.exe", "winpmem" }; const char *pa[] = { self, HELPER, Z7, MINISIGN, RAMTOOL };
  for (int i = 0; i < 5; i++) if (file_hash(pa[i], sha, md5, &sz) == 0) { fprintf(f, "%s,KIT,%llu,%s,%s,", nm[i], (unsigned long long)sz, sha, md5); csvq(f, pa[i]); fputc('\n', f); }
  fclose(f);
}

/* ---------------------------------------------------------------- report and custody */
static char TIMES[900];
static void write_texts(const char *report, const char *custody, const char *arcsha, uint64_t arcsize, int arc_ok) {
  FILE *f = fopen_u(report, L"wb"); FILE *c = fopen_u(custody, L"wb"); FILE *o[2] = { f, c };
  for (int i = 0; i < 2; i++) { FILE *x = o[i]; if (!x) continue;
    fprintf(x, "C0F for Windows %s - %s\n===================================================\n", C0F_VERSION, i == 0 ? "collection report" : "chain of custody summary");
    fprintf(x, "Host            : %s (%s)\nSystem          : %s, version %s, %s\nStarted (UTC)   : %s   local: %s\nFinished (UTC)  : %s   local: %s\n", HOST, HOSTIP, OSNAME, OSVER, ARCH, TS_START_UTC, TS_START_LOCAL, TS_END_UTC, TS_END_LOCAL);
    if (IMG) fprintf(x, "Source          : a disk image or disk of this host, mounted as drive %s on the computer %s; no live data\n", DRV, IMG_ON);
    fprintf(x, "Case ID         : %s\nIncident name   : %s\nCollector name  : %s\n", CASE_ID, INCIDENT, COLLECTOR);
    fprintf(x, "Run ID          : %s   (the same in both logs and in the folder name)\nFolder          : C0F_%s\n", RUNID, RUNID);
    fprintf(x, "Kit             : %s\n", KITSTATE); if (NOADMIN) fprintf(x, "ADMIN WARNING   : not run as administrator; raw disk, RAM and some system data could not be collected. Analysis of this result may be incomplete.\n"); if (!KITOK) fprintf(x, "KIT WARNING     : the kit check did not pass; the collection ran anyway. Verify the kit and treat this result with care.\n");
    fprintf(x, "Items           : collected %d, empty %d, not found %d, skipped %d, failed/timeout %d, partial %d\n", N_OK, N_EMPTY, N_NOTFOUND, N_SKIPITEM, N_FAIL, N_PART);
    fprintf(x, "Files hashed    : %d (hashes.csv: SHA-256 + MD5 + size + last write)\n", NHASH);
    if (HASHES_SHA[0]) fprintf(x, "                  hashes.csv sha256 : %s\n", HASHES_SHA);
    if (arcsha) { fprintf(x, "Archive         : %s\n  size          : %llu bytes\n  SHA-256       : %s (checked after writing: %s)\n", ARC, (unsigned long long)arcsize, arcsha, arc_ok ? "archive test passed" : "ARCHIVE TEST FAILED");
      fprintf(x, "  password      : %s%s%s\n", PW_SRC, !strcmp(PW_SRC, "short hostname") ? " = " : "", !strcmp(PW_SRC, "short hostname") ? PW : ""); }
    if (TIMES[0]) fprintf(x, "Time used%s\n%s", arcsha ? "" : " (hashing and the archive follow: see the report beside the archive)", TIMES);
    fprintf(x, "Files           : items.csv, failures.csv, errors.csv (cause and fix), c0f-run.log (times), tools-used.csv, hashes.csv, raw\\ (copies from the volume), live\\ (API data)\n");
    fprintf(x, IMG ? "Note            : only files of drive %s were read; C0F writes nothing to it. Mount an image read-only: Windows itself can change a disk that is mounted for writing. Authorized use only.\n" : "Note            : raw copies are read from the volume while Windows runs; the system keeps changing. Authorized use only.\n", DRV);
    fclose(x); }
}

/* ---------------------------------------------------------------- main */
/* ---------------------------------------------------------------- case ID, incident name, collector name */
static int case_ok(const char *c) { size_t n = strlen(c); if (!n || n > 64) return 0; for (; *c; c++) if (!isalnum((unsigned char)*c) && *c != '.' && *c != '_' && *c != '-') return 0; return 1; }
static void clean_text(char *t, int maxchars) {                      /* free text: drop control characters, keep at most maxchars characters (UTF-8 safe) */
  char *o = t; int chars = 0; for (const unsigned char *q = (const unsigned char *)t; *q; q++) { if (*q < 0x20 || *q == 0x7f) continue;
    if ((*q & 0xC0) != 0x80) { if (chars >= maxchars) break; chars++; } *o++ = (char)*q; } *o = 0; }
static void read_line_u(char *out, size_t n) {
  out[0] = 0; HANDLE in = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0;
  if (GetConsoleMode(in, &mode)) { wchar_t w[512]; DWORD got = 0; if (ReadConsoleW(in, w, 511, &got, NULL)) { w[got] = 0; w2u(w, out, (int)n); }
    if (!got) for (int i = 0; i < 20 && !CTRLC; i++) Sleep(25);     /* Ctrl+C arrives on another thread, a moment later */
    if (CTRLC && !COLLECTING) { cancel_msg(); if (KITTMP[0]) DeleteFileA(KITTMP); exit(1); } }
  else if (!fgets(out, (int)n, stdin)) out[0] = 0;
  size_t l = strlen(out); while (l && (out[l - 1] == '\n' || out[l - 1] == '\r')) out[--l] = 0; }
static void apply_case_fields(void) {
  SYSTEMTIME t; GetLocalTime(&t); char st1[32], st2[48];
  snprintf(st1, sizeof st1, "%04d%02d%02d-%02d%02d%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
  snprintf(st2, sizeof st2, "%04d-%02d-%02d %02d:%02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
  snprintf(CASE_ID, sizeof CASE_ID, "%s", OPT_CASE_S); snprintf(INCIDENT, sizeof INCIDENT, "%s", OPT_INC_S); snprintf(COLLECTOR, sizeof COLLECTOR, "%s", OPT_COL_S);
  if (!CASE_ID[0]) snprintf(CASE_ID, sizeof CASE_ID, "%s", st1);
  clean_text(INCIDENT, 120); if (!INCIDENT[0]) snprintf(INCIDENT, sizeof INCIDENT, "C0F for Windows on %s", st2);
  clean_text(COLLECTOR, 64); if (!COLLECTOR[0]) snprintf(COLLECTOR, sizeof COLLECTOR, "anonymous");
}

#include "v032.inc"
static void usage(void) {
  printf("C0F for Windows %s - live-response evidence collector\n\n"
         "usage:\n"
         "  c0f.exe                    start it and answer the questions (Enter takes the default shown)\n"
         "  c0f.exe --unattended       no questions: the answers are read from c0f.conf in the kit folder\n"
         "  c0f.exe --unattended FILE  the same with your own answers file (template: c0f.conf.template)\n\n"
         "  --debug                    more detail in both logs\n"
         "  support log                C0F_<run ID>.support.log next to the archive: send this one when something goes wrong\n"
         "                             (no host name, address, user, case or collector in it)\n"
         "  during the collection      Ctrl+C asks whether to stop; what was collected so far is kept\n\n"
         "collect from a disk image or a disk of another Windows computer\n"
         "  c0f.exe --image E:         E: is the drive letter of its mounted Windows partition (mount it read-only). Files, $MFT, USN\n"
         "                             journal, registry and event logs; no live data. Can be used together with --unattended\n\n"
         "verify the kit only (nothing is collected)\n"
         "  c0f.exe --verify           check the signature and every file of the kit, write kit_verify_report.log\n"
         "                             (host, IP, date, time), then exit\n\n"
         "programs built into the kit\n"
         "  --parse-evtx LOG CSV       convert one copied .evtx file to CSV and exit\n"
         "  --parse-pf FILE CSV        convert one copied Prefetch (.pf) file to CSV and exit\n\n"
         "other\n"
         "  --version, --help\n", C0F_VERSION);
}

/* facts that explain most problems later: system, rights, space, security products, chosen answers (no passwords) */
static const char *cpu_name(void) { static char o[160]; HKEY k; if (!o[0]) { strcpy(o, "unknown"); if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &k) == ERROR_SUCCESS) { char t[120]; if (reg_text(k, L"ProcessorNameString", t, sizeof t)) { SYSTEM_INFO si; typedef void (WINAPI *gnsi_t)(SYSTEM_INFO *); gnsi_t g = (gnsi_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetNativeSystemInfo"); if (g) g(&si); else GetSystemInfo(&si); char *q = t; while (*q == ' ') q++; snprintf(o, sizeof o, "%s, %lu logical processors", q, (unsigned long)si.dwNumberOfProcessors); } RegCloseKey(k); } } return o; }
static void log_priv(const char *fmt, ...) { char b[2600], t[40]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap); lock_out(); stamp(t, sizeof t); log_one(t, b, 1); unlock_out(); }   /* c0f-run.log only */
static void log_runinfo(void) {
  MEMORYSTATUSEX ms; memset(&ms, 0, sizeof ms); ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms); char a[32], b[32], c[32]; human(ms.ullTotalPhys, a, 32); human(space_free(), b, 32); human(SPACE_FLOOR, c, 32); char un[256] = ""; wchar_t w[256]; DWORD n = 256; if (GetUserNameW(w, &n)) w2u(w, un, sizeof un);
  logf_("RUNINFO c0f=%s os=%s version=%s arch=%s (%s-bit) admin=%s ram=%s cpu=%s output_free=%s floor=%s kit=%s", C0F_VERSION, OSNAME, OSVER, ARCH, IS64 ? "64" : "32", NOADMIN ? "NO" : "yes", a, cpu_name(), b, c, KITSTATE);
  log_priv("RUNINFO host=%s ip=%s user=%s output=%s", HOST, HOSTIP, un, OUTBASE);
  logf_("RUNINFO answers: image=%s unattended=%d debug=%d ram_dump=%d container_data=%d database_forensics=%d", IMG ? DRV : "no", OPT_UNATT, OPT_DEBUG, RAM_OK, OPT_CTRDATA, OPT_DBFOR);
  sec_detect();
}

/* what the support log must never show: set before the first line is written to it */
static void scrub_init(void) {
  char t[PM], u[256] = ""; wchar_t w[256]; DWORD n = 256;
  scrub_add(OUTBASE, "<output>", 0);
  if (GetUserNameW(w, &n)) { w2u(w, u, sizeof u); user_tag(u, t, sizeof t); }
  scrub_add(HOST_RAW, "<host>", 1); scrub_add(HOST, "<host>", 1); if (IMG) scrub_add(IMG_ON, "<this computer>", 1); else if (strcmp(HOSTIP, "127.0.0.1")) scrub_add(HOSTIP, "<ip>", 1);
  n = 256; if (GetComputerNameExW(ComputerNameNetBIOS, w, &n)) { w2u(w, u, sizeof u); scrub_add(u, "<host>", 1); }
  n = 256; if (GetComputerNameExW(ComputerNameDnsDomain, w, &n)) { w2u(w, u, sizeof u); scrub_add(u, "<domain>", 1); }
  static const wchar_t *const ev[] = { L"USERDOMAIN", L"USERDNSDOMAIN" }; for (int i = 0; i < 2; i++) { n = GetEnvironmentVariableW(ev[i], w, 256); if (n && n < 256) { w2u(w, u, sizeof u); if (_stricmp(u, "WORKGROUP") && _stricmp(u, "NT AUTHORITY")) scrub_add(u, "<domain>", 1); } }
  scrub_add(CASE_ID, "<case>", 1); if (OPT_INC_S[0]) scrub_add(INCIDENT, "<incident>", 1); if (OPT_COL_S[0] && strcmp(COLLECTOR, "anonymous")) scrub_add(COLLECTOR, "<collector>", 1);
  scrub_add(NAME, "<archive name>", 0);
  const char *const du[3] = { DB_MS_USER, DB_MY_USER, DB_PG_USER }; for (int i = 0; i < 3; i++) if (du[i][0] && !common_user(du[i])) scrub_add(du[i], "<db user>", 1);
}
/* the shared block for the current file of c0f-ntfs.exe (progress.h) */
static void prog_make(void) {
  wchar_t n[80]; _snwprintf(n, 80, L"Local\\C0F-%hs-%lu", RUNID, (unsigned long)GetCurrentProcessId()); HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(c0f_prog), n); if (!m) return;
  c0f_prog *p = (c0f_prog *)MapViewOfFile(m, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof *p); if (!p) { CloseHandle(m); return; }
  memset(p, 0, sizeof *p); p->size_lo = p->size_hi = -1; p->magic = C0F_PROG_MAGIC; SetEnvironmentVariableW(C0F_PROG_ENV, n); PROG = p; }   /* the handle stays open until the program ends */
/* the end of a run: times on the screen, in the support log and in the text reports */
static void finish_times(void) {
  stage(-1, 0); char t1[40]; utc_now(t1, sizeof t1); time_table(TIMES, sizeof TIMES, TS_START_UTC, t1);
  printf("\n TIME USED\n%s", TIMES); fflush(stdout); char b[900]; snprintf(b, sizeof b, "%s", TIMES); logf_("TIME USED"); for (char *l = strtok(b, "\n"); l; l = strtok(NULL, "\n")) logf_(" %s", l); }
static void support_end(const char *result) { logf_("RUN END %s", result); if (SUPF) { fclose(SUPF); SUPF = NULL; } printf(" Support log      : %s   (send this one when something went wrong: no host name, address, user, case or collector in it)\n", SUPPATH); }

int wmain(int argc, wchar_t **wa) {
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);   /* no "There is no disk in the drive" window: an empty card reader must not stop the collection; helper programs inherit this */
  int i; char outopt[PM] = "", imgarg[PM] = "";
  for (i = 1; i < argc; i++) { char a[PM]; w2u(wa[i], a, sizeof a);
    if (!strcmp(a, "--unattended")) { OPT_UNATT = 1; if (i + 1 < argc) { char nx[PM]; w2u(wa[i + 1], nx, sizeof nx); if (strncmp(nx, "--", 2) != 0) { snprintf(CONFFILE, sizeof CONFFILE, "%s", nx); i++; } } }
    else if (!strcmp(a, "--verify") || !strcmp(a, "--self-test")) OPT_VERIFY = 1;
    else if (!strcmp(a, "--debug")) OPT_DEBUG = 1;
    else if (!strcmp(a, "--image")) { IMG = 1; if (i + 1 < argc) w2u(wa[++i], imgarg, sizeof imgarg); }
    else if (!strcmp(a, "--version")) { printf("C0F for Windows %s\n", C0F_VERSION); return 0; }
    else if (!strcmp(a, "--parse-evtx") && i + 2 < argc) {                              /* convert ONE .evtx file to CSV, nothing else */
      char src[PM], dst[PM]; w2u(wa[i + 1], src, sizeof src); w2u(wa[i + 2], dst, sizeof dst); FILE *o = fopen_u(dst, L"wb"); if (!o) { fprintf(stderr, "cannot write %s\n", dst); return 3; }
      fprintf(o, "%s\n", EV_HEAD); evstat st; memset(&st, 0, sizeof st); evtx_one(src, o, NULL, "", &st); fclose(o);
      printf("events=%llu chunks=%llu damaged_records=%llu damaged_chunks=%llu\n", (unsigned long long)st.events, (unsigned long long)st.chunks, (unsigned long long)st.bad_records, (unsigned long long)st.bad_chunks); return (st.bad_records || st.bad_chunks) ? 1 : 0; }
    else if (!strcmp(a, "--parse-pf") && i + 2 < argc) {                                  /* convert ONE Prefetch file to CSV, nothing else */
      char src[PM], dst[PM]; w2u(wa[i + 1], src, sizeof src); w2u(wa[i + 2], dst, sizeof dst); FILE *o = fopen_u(dst, L"wb"); if (!o) { fprintf(stderr, "cannot write %s\n", dst); return 3; }
      fprintf(o, "file,exe_name,prefetch_hash,version,run_count,compressed,last_run_1,last_run_2,last_run_3,last_run_4,last_run_5,last_run_6,last_run_7,last_run_8,volumes,files_loaded_count,files_loaded\n");
      const char *bn = strrchr(src, '\\'); int okk = pf_one(src, bn ? bn + 1 : src, o); fclose(o); printf("parsed=%d\n", okk); return okk ? 0 : 1; }
    else if (!strcmp(a, "--help") || !strcmp(a, "-h")) { usage(); return 0; } else { fprintf(stderr, "unknown option: %s (try --help). Every choice is a question now; for no questions use --unattended.\n", a); return 2; } }
  OPT_YES = OPT_UNATT;
  /* the 32-bit launcher must see the real System32, not the redirected one */
  typedef BOOL (WINAPI *dis_t)(PVOID *); dis_t dis = (dis_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Wow64DisableWow64FsRedirection"); PVOID old = NULL; if (dis) dis(&old);
  SetUnhandledExceptionFilter(crash_filter); diag_init();
  os_detect(); host_identity(); if (IMG && !image_init(imgarg)) return 2;
  kit_paths(); make_name(); runid_make(); prog_make();
  ON_CLOSE = discard_work;                                           /* window closed at the start question: leave nothing behind */
  if (!IMG) { wchar_t sd[PM]; char u[PM]; if (GetSystemDirectoryW(sd, PM)) { w2u(sd, u, sizeof u); DRV[0] = u[0]; DRV[1] = ':'; DRV[2] = 0; } }
  if (OPT_UNATT) { if (!CONFFILE[0]) snprintf(CONFFILE, sizeof CONFFILE, "%s\\c0f.conf", KIT); if (!read_conf()) return 2; }
  if (OPT_UNATT) db_env_take();

  printf("\n  Corpus-0mnia Forensics\n  Windows live-response evidence collector\n  C0F %s  |  kit: %s  |  arch: %s\n\n", C0F_VERSION, KIT, ARCH); fflush(stdout);
  /* the kit is verified FIRST, before any question and before anything is written */
  if (!exists(HELPER) || !exists(Z7)) say("WARNING: kit incomplete (need %s and %s). Collection continues; the raw-disk or archive steps will be listed as failed.", HELPER, Z7);
  say("Verifying kit integrity (signature + SHA-256 of every file) ..."); int kok = verify_kit(); say("KIT INTEGRITY: %s", KITSTATE);
  KITOK = kok;
  if (OPT_VERIFY) return do_verify_mode();
  /* evidence first: a failed kit check is shown, logged and written into the report, but never stops the collection */
  if (!kok) { say("WARNING: THE KIT CHECK FAILED (%s).", KITSTATE);
    say("The integrity of the C0F tools may be compromised, changed or tampered with. This can affect the integrity of the data collected with them.");
    say("Download the kit again from the official C0F repository and verify it (docs\\VERIFY.md): https://github.com/sheloab/Corpus-0mnia-Forensics-for-Windows/releases");
    say("C0F continues anyway: evidence first. The report records this status."); }
  say_id("Host %s (%s), %s, version %s, %s", HOST, HOSTIP, OSNAME, OSVER, ARCH); if (IMG) say_id("DISK IMAGE: the Windows on drive %s is examined. No live data of this computer (%s) is collected.", DRV, IMG_ON);
  /* administrator: opening the raw volume read-only is the real test */
  { wchar_t v[16]; _snwprintf(v, 16, L"\\\\.\\%hs", DRV); HANDLE h = CreateFileW(v, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { NOADMIN = 1; say("WARNING: C0F is NOT running with administrator rights (cannot open the raw volume %s, error %lu).", DRV, (unsigned long)GetLastError());
      say("For full capabilities C0F needs an elevated (Administrator) prompt: the raw disk copy (MFT, USN journal), the RAM image and some system data cannot be collected without it.");
      say("Collection continues, but some data will be missing and the result may be incomplete: forensic analysis based on it can become non-deterministic. Items that could not be collected are listed as failed."); } else CloseHandle(h); }
  /* the questions (interactive run only) */
  step("Looking for databases on this system"); db_discover(); step(NULL); if (CTRLC) { cancel_msg(); return 1; }
                                                     /* before the questions: decides whether the database question appears */
  if (!OPT_UNATT && !OPT_DRY) { if (!_isatty(_fileno(stdin))) printf("[C0F] No terminal to answer questions: the defaults are used. For a run without questions use: c0f.exe --unattended\n"); ask_all(); }
  snprintf(outopt, sizeof outopt, "%s", OUT_ANSWER);
  snprintf(OUTBASE, sizeof OUTBASE, "%s", outopt[0] ? outopt : KIT); if (!outopt[0]) { char t[PM]; snprintf(t, sizeof t, "%s\\%s", KIT, HOST); snprintf(OUTBASE, sizeof OUTBASE, "%s", t); }
  { wchar_t wr[PM], wf[PM]; u2w(OUTBASE, wr, PM); if (GetFullPathNameW(wr, PM, wf, NULL)) w2u(wf, OUTBASE, sizeof OUTBASE); }
  if (IMG && toupper((unsigned char)OUTBASE[0]) == DRV[0] && OUTBASE[1] == ':') { fprintf(stderr, "[C0F] ERROR: the output folder %s is on the examined drive. Choose a folder on another drive.\n", OUTBASE); return 2; }
  /* the archive password is the real short host name (a double quote would break the 7-Zip command line: then the cleaned name is used) */
  snprintf(PW, sizeof PW, "%s", HOST_RAW); strcpy(PW_SRC, "short hostname");
  if (!PW[0] || strchr(PW, '"')) { snprintf(PW, sizeof PW, "%s", HOST); say("WARNING: the host name is empty or contains a double quote: the cleaned host name is the archive password (shown at the end)."); }
  dir_make(OUTBASE);
  if (KITTMP[0]) { char t[PM]; snprintf(t, sizeof t, "%s\\minisign-check.txt", OUTBASE); CopyFileA(KITTMP, t, FALSE); DeleteFileA(KITTMP); }
  apply_case_fields(); say_id("Case ID: %s | Incident: %s | Collector: %s", CASE_ID, INCIDENT, COLLECTOR);

  /* working folders */
  snprintf(WORK, sizeof WORK, "%s\\C0F_%s", OUTBASE, RUNID); snprintf(WORKROOT, sizeof WORKROOT, "%s", WORK); char p[PM];
  dir_make(WORK); snprintf(p, sizeof p, "%s\\raw", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\live", WORK); dir_make(p);
  snprintf(p, sizeof p, "%s\\c0f-run.log", WORK); LOGF = fopen_u(p, L"ab"); snprintf(SUPPATH, sizeof SUPPATH, "%s\\C0F_%s.support.log", OUTBASE, RUNID); SUPF = fopen_u(SUPPATH, L"ab"); scrub_init();
  if (SUPF) fprintf(SUPF, "C0F for Windows %s - support log, run %s\nThis file is not encrypted. It holds no host name, address, user name, case or collector: <user1>, <output>, <id> ... stand for them.\nc0f-run.log inside the archive (same run ID) has the real names. No password is in either log.\n\n", C0F_VERSION, RUNID);
  log_early(); logf_("RUN ID %s", RUNID); if (!SUPF) say("WARNING: the support log cannot be written: %s", SUPPATH);
  snprintf(p, sizeof p, "%s\\items.csv", WORK); ITEMS = fopen_u(p, L"wb"); snprintf(p, sizeof p, "%s\\failures.csv", WORK); FAILS = fopen_u(p, L"wb"); snprintf(p, sizeof p, "%s\\errors.csv", WORK); ERRS = fopen_u(p, L"wb"); if (ERRS) fprintf(ERRS, "time_utc,item,what,error,likely_cause,how_to_fix,code,step,input\n");
  if (!ITEMS || !FAILS) { fprintf(stderr, "cannot write to %s\n", WORK); return 3; } fprintf(ITEMS, "id,item,status,detail\n"); fprintf(FAILS, "id,item,status,detail\n");

  /* build the raw lists first (from the catalog): sizes feed the space estimate on the warning screen */
  char b[PM]; step("Making the list of files to copy"); cat_build();
  { char o[PM], out[PM], cmd[4 * PM]; snprintf(o, sizeof o, "%s\\raw\\info.txt", WORK); snprintf(cmd, sizeof cmd, "\"%s\" info %s", HELPER, DRV); DWORD rc; run(cmd, o, NULL, 120, &rc);
    FILE *f = fopen_u(o, L"rb"); char line[512]; while (f && fgets(line, sizeof line, f)) { unsigned long long v; if (sscanf(line, "mft_size=%llu", &v) == 1) EST_RAW += v; } if (f) fclose(f); (void)out; }
  snprintf(RAMTOOL, sizeof RAMTOOL, "%s\\bin\\winpmem-%s.exe", KIT, IS64 ? "x86_64" : "i686"); RAM_OK = !OPT_NORAM && exists(RAMTOOL);
  if (RAM_OK) { MEMORYSTATUSEX ms; memset(&ms, 0, sizeof ms); ms.dwLength = sizeof ms; if (GlobalMemoryStatusEx(&ms)) EST_RAW += ms.ullTotalPhys; }
  step(NULL); EST_RAW += 64ULL << 20;                                            /* USN journal: size not known before reading, 64 MB assumed */

  /* space: work folder + archive (worst case: not compressed) must fit, and free space must stay above the hard floor (5 % of the volume, at least 1 GB) */
  ULARGE_INTEGER fr, tot, tf; wchar_t wo[PM]; u2w(OUTBASE, wo, PM); fr.QuadPart = tot.QuadPart = 0; GetDiskFreeSpaceExW(wo, &fr, &tot, &tf);
  uint64_t need = OPT_NOARC ? EST_RAW : EST_RAW * 2, floor_ = tot.QuadPart / 20; if (floor_ < (1ULL << 30)) floor_ = 1ULL << 30; SPACE_FLOOR = floor_; wcscpy(SPACE_PATH, wo); int space_ok = fr.QuadPart >= need + floor_;
  char s1[32], s2[32], s3[32], s4[32]; human(EST_RAW, s1, 32); human(need, s2, 32); human(fr.QuadPart, s3, 32); human(floor_, s4, 32);
  printf("\n==============================================================================\n  READ THIS BEFORE YOU CONTINUE\n==============================================================================\n");
  if (IMG) printf("  This program collects evidence from the Windows system on drive %s (host %s): registry hives, event logs,\n  $MFT, USN journal, Prefetch and other files. It collects no live data and nothing of this computer.\n  It writes only to the output folder. Do not unmount the image before the collection has finished.\n", DRV, HOST);
  else printf("  This program collects evidence from THIS running Windows system: registry hives, event logs,\n  $MFT, USN journal, Prefetch, tasks, processes, services and network state.\n  Unless you answered N to the memory dump question it also takes a RAM image: a signed kernel driver is loaded for a few minutes.\n"
         "  It writes to the output folder and the system keeps changing while it runs.\n");
  printf("  The result contains password hashes and personal data: authorized use only.\n\n"
         "  Output folder : %s\n  Space needed  : about %s of collected data%s = %s\n  Free space    : %s   (hard floor kept free: %s)  -> %s\n"
         "  Archive       : %s.7z (7-Zip AES-256, file names encrypted)\n  Password      : %s\n==============================================================================\n\n",
         OUTBASE, s1, OPT_NOARC ? " (no archive is made)" : " + the same again for the archive", s2, s3, s4, space_ok ? "OK" : "NOT ENOUGH SPACE", NAME, "the short host name");
  if (!space_ok) say("WARNING: probably not enough free space on the output disk. Collection continues, but large items are skipped or stopped when the free space reaches the floor. Run C0F again and choose an output folder on external media with more space.");
  if (OPT_DRY) { printf("Dry run: nothing collected.\n"); discard_work(); return 0; }
  if (!OPT_YES && !ask_start()) { discard_work(); return 1; }
  if (CTRLC) { cancel_msg(); discard_work(); return 1; }
  if (InterlockedExchange(&CANCEL, 1)) Sleep(INFINITE);               /* the handler is leaving */
  COLLECTING = 1; ITEM_T0 = GetTickCount(); RUN_T0 = uptime_ms();   /* the timer starts at YES */
  utc_now(TS_START_UTC, sizeof TS_START_UTC); local_now(TS_START_LOCAL, sizeof TS_START_LOCAL); say("Collection started %s", TS_START_UTC); log_runinfo(); SG_STATE[SG_MEM] = 2;
  /* order of volatility: live state first, then the files on disk */
  MEMORYSTATUSEX mr; memset(&mr, 0, sizeof mr); mr.dwLength = sizeof mr; GlobalMemoryStatusEx(&mr);
  if (RAM_OK && no_space("MEM-RAM", "RAM image (WinPmem)", mr.ullTotalPhys + (mr.ullTotalPhys >> 3))) { }
  else if (RAM_OK) { stage(SG_MEM, 0); char od[PM], oc[PM], cmd[4 * PM], det[200]; DWORD rc = 1; snprintf(od, sizeof od, "%s\\raw\\memory", WORK); dir_make(od); snprintf(oc, sizeof oc, "%s\\raw\\memory\\winpmem-console.txt", WORK);
    char img[PM]; snprintf(img, sizeof img, "%s\\physmem.raw", od); snprintf(cmd, sizeof cmd, "\"%s\" \"%s\"", RAMTOOL, img); say("RAM image (first, memory changes the fastest) ...");
    step("RAM image"); watch_file(img, mr.ullTotalPhys); RUN_CONSOLE = 1; int r = run(cmd, oc, NULL, 7200, &rc); if (r == 1) { int st = STOP; STOP = 0; DWORD r9; snprintf(cmd, sizeof cmd, "\"%s\" -u", RAMTOOL); int ru = run(cmd, oc, NULL, 60, &r9); STOP = st; say("Memory driver unloaded after the early stop: %s", ru == 0 ? "done" : "NOT confirmed, see raw\\memory\\winpmem-console.txt"); } RUN_CONSOLE = 0; step(NULL); uint64_t isz = 0; { wchar_t wi[PM]; WIN32_FILE_ATTRIBUTE_DATA ad; u2w(img, wi, PM); if (GetFileAttributesExW(wi, GetFileExInfoStandard, &ad)) isz = ((uint64_t)ad.nFileSizeHigh << 32) | ad.nFileSizeLow; }
    MEMORYSTATUSEX ms; memset(&ms, 0, sizeof ms); ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms);
    snprintf(det, sizeof det, "physmem.raw %llu bytes (installed %llu); WinPmem exit code %lu (this tool reports non-zero even after a complete image, so the verdict uses the image size); an image smaller than the installed RAM means the dump stopped early", (unsigned long long)isz, (unsigned long long)ms.ullTotalPhys, (unsigned long)rc);
    item("MEM-RAM", "RAM image (WinPmem)", r < 0 ? "FAILED" : r == 1 ? "TIMEOUT" : (isz >= ms.ullTotalPhys - (ms.ullTotalPhys >> 4)) ? "OK" : isz ? "PARTIAL" : "FAILED", det); }
  else item("MEM-RAM", "RAM image (WinPmem)", "SKIPPED", IMG ? "disk image: there is no memory to read" : OPT_NORAM ? "answer N: the memory dump was skipped by the operator" : "winpmem is not in this kit");
  stage(SG_LIVE, IMG ? 30 : 29);   /* the number of DO lines of the live state */
#define DO(id, text, call) do { if (STOP) item(id, text, "SKIPPED", "stopped by the operator (Ctrl+C) before this step"); else if (IMG && img_skip(id)) item(id, text, "SKIPPED", img_skip(id)); else { step(text); call; step(NULL); } SG_DONE++; } while (0)
  if (IMG) DO("IMG-FACTS", "Facts of the examined Windows", image_facts());
  DO("LIVE-SYS", "System facts", live_system()); DO("LIVE-SEC", "Security products", live_security()); DO("LIVE-PROC", "Processes (with hashes)", live_processes()); DO("LIVE-NET", "Network connections", live_network()); DO("LIVE-AUDIT", "Audit policy", live_audit()); DO("LIVE-SMB", "SMB sessions, open files, shares, permissions", live_smb());
  DO("LIVE-EVT", "Newest events", live_events()); DO("LIVE-MOD", "Loaded modules", live_modules()); DO("LIVE-INJ", "Injected code and changed libraries in memory", live_helper("LIVE-INJ", "injected code, hidden program images and changed system libraries in memory", "memscan", 1800));
  DO("LIVE-HND", "Open handles", live_helper("LIVE-HND", "open handles of every process, named pipes", "handles", 900)); DO("LIVE-KRN", "Kernel modules", live_helper("LIVE-KRN", "loaded kernel modules and kernel trust state", "kernel", 120)); DO("LIVE-NET2", "Adapters, routes, DNS cache, logon sessions", live_network2()); DO("LIVE-SVC", "Services and drivers", live_services()); DO("LIVE-DRV", "Drives", live_drives()); DO("LIVE-ACC", "Accounts and groups", live_accounts());
  DO("LIVE-REG", "Live registry", live_registry()); DO("LIVE-PROG", "Installed programs", live_programs());
  DO("LIVE-TASK", "Scheduled tasks", com_item("LIVE-TASK", "scheduled tasks as a table, with a check against the registry", q_tasks, 300)); DO("LIVE-WMI", "WMI event subscriptions", com_item("LIVE-WMI", "WMI event subscriptions (filters, consumers, bindings)", q_wmisubs, 180));
  DO("LIVE-FIX", "Installed updates", com_item("LIVE-FIX", "installed Windows updates (hotfixes)", q_hotfix, 300)); DO("LIVE-BDE", "BitLocker", com_item("LIVE-BDE", "BitLocker status of every volume", q_bitlocker, 120)); DO("LIVE-HW", "Hardware", com_item("LIVE-HW", "computer maker, model, serial number, BIOS, processor, memory modules", q_hardware, 120)); DO("LIVE-VOL", "Volume health", com_item("LIVE-VOL", "health of volumes and disks", q_volumes, 120));
  DO("LIVE-DEF", "Defender status", com_item("LIVE-DEF", "Microsoft Defender status, detections, threats; registered antivirus products", q_defender, 180); sec_registered()); DO("LIVE-RP", "Restore points", com_item("LIVE-RP", "system restore points and shadow copies", q_restore, 180));
  DO("LIVE-ENV", "Environment", live_env()); DO("LIVE-TIME", "Time evidence", live_time()); DO("LIVE-CTR", "Containers", live_containers()); DO("LIVE-DB", "Database live queries", live_db());
  write_catalog(); write_os_profile();
  stage(SG_RAW, 0); DO("RAW-FILES", "Raw file copy", cat_collect());
  RUN_GUARD = 1;
  if (STOP) { item("RAW-MFT", "$MFT copy, mft.csv, bodyfile", "SKIPPED", "stopped by the operator (Ctrl+C) before this step"); item("RAW-USN", "USN change journal", "SKIPPED", "stopped by the operator (Ctrl+C) before this step"); }
  else { char od[PM], cmd[4 * PM], oc[PM], det[160]; DWORD rc = 1; int r;
    if (!no_space("RAW-MFT", "$MFT copy, mft.csv, bodyfile", 0)) {
    snprintf(od, sizeof od, "%s\\raw\\mft", WORK); dir_make(od); snprintf(oc, sizeof oc, "%s\\raw\\mft.console.txt", WORK); snprintf(cmd, sizeof cmd, "\"%s\" mft %s \"%s\"", HELPER, DRV, od); step("NTFS file table ($MFT) and file list"); r = run(cmd, oc, NULL, ITEM_LIMIT_SEC, &rc); step(NULL);
    snprintf(det, sizeof det, "raw$MFT + mft.csv + bodyfile (parsed from the copy); c0f-ntfs exit %lu", (unsigned long)rc); item("RAW-MFT", "$MFT copy, mft.csv, bodyfile", r < 0 ? "FAILED" : r == 2 ? "PARTIAL" : r == 1 ? "TIMEOUT" : rc == 0 ? "OK" : rc == 1 ? "PARTIAL" : "FAILED", r == 2 ? "NO_SPACE: stopped at the free space floor, the copy is incomplete" : det); }
    if (!no_space("RAW-USN", "USN change journal", 0)) {
    snprintf(od, sizeof od, "%s\\raw\\usn", WORK); dir_make(od); snprintf(b, sizeof b, "%s\\%c_UsnJrnl.J", od, DRV[0]); snprintf(oc, sizeof oc, "%s\\raw\\usn.console.txt", WORK); snprintf(cmd, sizeof cmd, "\"%s\" usn %s \"%s\"", HELPER, DRV, b); step("USN change journal"); watch_file(b, 0); r = run(cmd, oc, NULL, ITEM_LIMIT_SEC, &rc); step(NULL);
    int nj = 0; if (!r && rc == 1) { char t[1024]; FILE *f = fopen_u(oc, L"rb"); if (f) { size_t n = fread(t, 1, sizeof t - 1, f); t[n] = 0; nj = strstr(t, "not found: ") != NULL; fclose(f); } }   /* the volume has no journal: not an error of the copier */
    if (nj) snprintf(det, sizeof det, "this volume has no USN change journal (never created, or deleted)");
    else snprintf(det, sizeof det, "$Extend\\$UsnJrnl:$J; c0f-ntfs exit %lu", (unsigned long)rc);
    item("RAW-USN", "USN change journal", r < 0 ? "FAILED" : r == 2 ? "PARTIAL" : r == 1 ? "TIMEOUT" : rc == 0 ? "OK" : nj ? "NOT_FOUND" : "FAILED", r == 2 ? "NO_SPACE: stopped at the free space floor, the copy is incomplete" : det); } }
  RUN_GUARD = 0;
  stage(SG_ANA, 10);
  DO("PARSE-EVTX", "Reading the event logs", parse_evtx_all()); DO("PARSE-PF", "Reading Prefetch", parse_prefetch_all()); DO("PARSE-REG", "Reading the registry hives", parse_registry_all()); DO("PARSE-DRV", "Drives connected in the past", parse_drives()); DO("PARSE-BKEYS", "Browser keys", parse_browser_keys());
  DO("PARSE-ACC", "Accounts table", parse_accounts());
  /* after the $MFT copy: reading files can change their access time, and the copy keeps the times from before */
  DO("PARSE-RECYCLE", "Reading the Recycle Bin records", parse_recycle()); DO("PARSE-SIGN", "Checking digital signatures", live_signatures()); DO("PARSE-UFILES", "User files: hashes and download source", user_files());
  DO("PARSE-ANTIFOR", "Anti-forensics checks", analyze_all());
  int stopped = STOP; if (stopped) say("The collection was stopped by the operator (Ctrl+C). The report and the archive of what was collected are made now."); STOP = 0;   /* a second Ctrl+C asks again */
  if (LOWSPACE) say("WARNING: low disk space: some large items were skipped or are incomplete (see items.csv, NO_SPACE). Run C0F again with an output folder that has more space.");
  utc_now(TS_END_UTC, sizeof TS_END_UTC); local_now(TS_END_LOCAL, sizeof TS_END_LOCAL);
  say("Collection finished. Collected %d, empty %d, not found %d, skipped %d, failed %d, partial %d", N_OK, N_EMPTY, N_NOTFOUND, N_SKIPITEM, N_FAIL, N_PART);
  stage(SG_REP, 0); step("Writing the HTML report"); write_report(); step(NULL);
  if (N_ERRS) say("%d error(s): errors.csv lists the likely cause and the fix of each one", N_ERRS);
  fclose(ITEMS); fclose(FAILS); ITEMS = FAILS = NULL; if (ERRS) { fclose(ERRS); ERRS = NULL; } stage(SG_HASH, 0);
  { char t1[40], tb[900]; utc_now(t1, sizeof t1); time_table(tb, sizeof tb, TS_START_UTC, t1); snprintf(TIMES, sizeof TIMES, "%s", tb); logf_("TIME USED until now (the rest is in the support log and in the report beside the archive)"); for (char *l = strtok(tb, "\n"); l; l = strtok(NULL, "\n")) logf_(" %s", l); }
  logf_("c0f-run.log is closed here: hashes and archive follow in the support log"); if (LOGF) { fclose(LOGF); LOGF = NULL; } LOG_CLOSED = 1; tools_used(); step("Hashing every collected file"); HASH_DONE = 0; HASH_TOT = tree_count(WORK);
  snprintf(p, sizeof p, "%s\\hashes.csv", WORK); HASHF = fopen_u(p, L"wb"); if (!HASHF) printf("[C0F] WARNING: cannot write hashes.csv (disk full?)\n"); else { fprintf(HASHF, "file,size,sha256,md5,last_write_utc\n"); hash_tree(WORK); fclose(HASHF); HASHF = NULL; } if (exists(p)) { char m5[33]; uint64_t z; if (file_hash(p, HASHES_SHA, m5, &z) != 0) HASHES_SHA[0] = 0; }
  char rep[PM], cus[PM]; snprintf(rep, sizeof rep, "%s\\report.txt", WORK); snprintf(cus, sizeof cus, "%s\\custody.txt", WORK); write_texts(rep, cus, NULL, 0, 0); HASH_TOT = 0; step(NULL); logf_("RESULT HASHING %d files hashed", NHASH);

  if (OPT_NOARC) { finish_times(); support_end("no archive requested"); printf("\nNo archive requested. Working folder (NOT encrypted): %s\n", WORK); return 0; }
  stage(SG_ARC, 0); say("Creating encrypted archive (7-Zip AES-256, file names encrypted) ...");
  snprintf(ARC, sizeof ARC, "%s\\%s.7z", OUTBASE, NAME); char cmd[4 * PM], split[16] = "";
  { wchar_t root[PM], fsn[64] = L""; wcscpy(root, wo); wchar_t *c = wcschr(root, L'\\'); if (c && root[1] == L':') { root[3] = 0; GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fsn, 64); if (!_wcsicmp(fsn, L"FAT") || !_wcsicmp(fsn, L"FAT32")) strcpy(split, "-v3900m "); } }
  snprintf(cmd, sizeof cmd, "\"%s\" a -t7z -mx=5 -mhe=on -bd %s\"-p%s\" \"%s\" \"C0F_%s\"", Z7, split, PW, ARC, RUNID); DWORD rc = 1; char zlog[PM]; snprintf(zlog, sizeof zlog, "%s\\7za-create.txt", OUTBASE);
  int arc_low = space_low(0); RUN_GUARD = 1; step("Creating the encrypted archive"); watch_read(ARC, HASH_BYTES); int zr = arc_low ? 2 : run(cmd, zlog, OUTBASE, 6 * 3600, &rc); RUN_GUARD = 0; step(NULL); int arc_ok = 0; char sha[65] = "", md5[33] = ""; uint64_t asz = 0; char first[PM + 8];
  snprintf(first, sizeof first, "%s%s", ARC, split[0] ? ".001" : "");          /* FAT target: 7-Zip writes NAME.7z.001, .002, ... */
  if (zr == 0 && rc == 0) { snprintf(cmd, sizeof cmd, "\"%s\" t -bd \"-p%s\" \"%s\"", Z7, PW, first); snprintf(zlog, sizeof zlog, "%s\\7za-test.txt", OUTBASE); step("Testing the archive"); watch_read(first, split[0] ? 0 : file_size_u(first)); if (run(cmd, zlog, OUTBASE, 6 * 3600, &rc) == 0 && rc == 0) arc_ok = 1; step(NULL); }
  if (zr == 2) {                                                     /* stopped at the floor: remove the partial archive, keep the working folder */
    if (!arc_low) { wchar_t wa[PM + 8]; char pp[PM + 16]; if (!split[0]) { u2wp(ARC, wa, PM); DeleteFileW(wa); snprintf(pp, sizeof pp, "%s.tmp", ARC); u2wp(pp, wa, PM); DeleteFileW(wa); } else for (int part = 1; part < 1000; part++) { snprintf(pp, sizeof pp, "%s.%03d", ARC, part); if (!exists(pp)) break; u2wp(pp, wa, PM); DeleteFileW(wa); } }
    logf_("ERROR C0F-E001 ARCHIVE | not created: NO_SPACE, the free space reached the floor; the working folder is kept"); finish_times();
    printf("\n==============================================================================\n [C0F] COLLECTION FINISHED - status: PARTIAL (archive not created: NO_SPACE)\n Evidence archive : NOT CREATED (free disk space reached the floor; a partial archive is removed)\n Working folder   : %s   (kept, NOT encrypted: protect it)\n Report (readable): %s\n Collected: %d   Empty: %d   Not found / not applicable: %d   Skipped: %d   Failed/timeout: %d   Partial: %d\n==============================================================================\n", WORK, rep, N_OK, N_EMPTY, N_NOTFOUND, N_SKIPITEM, N_FAIL, N_PART);
    support_end("archive NOT created (no space)"); return 6; }
  if (!arc_ok) { err_row("ARCHIVE", "encrypted archive (7-Zip)", "the archive was not created or its test failed"); finish_times(); support_end("ARCHIVE FAILED"); fprintf(stderr, "ARCHIVE FAILED (7za exit %lu). The working folder is kept, NOT encrypted: %s\n", (unsigned long)rc, WORK); return 6; }
  char repo[PM], cuso[PM], shaf[PM]; snprintf(repo, sizeof repo, "%s\\%s.report.txt", OUTBASE, NAME); snprintf(cuso, sizeof cuso, "%s\\%s.custody.txt", OUTBASE, NAME); snprintf(shaf, sizeof shaf, "%s\\%s.sha256", OUTBASE, NAME);
  FILE *sf = fopen_u(shaf, L"wb"); char shalist[PM] = ""; step("Hashing the archive");
  if (!split[0]) { now_file(ARC, file_size_u(ARC)); file_hash(ARC, sha, md5, &asz); if (sf) fprintf(sf, "%s  %s.7z\n", sha, NAME); }
  else for (int part = 1; part < 1000; part++) { char pp[PM + 8], h1[65], h2[33]; uint64_t sz1 = 0; snprintf(pp, sizeof pp, "%s.%03d", ARC, part); now_file(pp, file_size_u(pp)); if (file_hash(pp, h1, h2, &sz1) != 0) break;
    asz += sz1; if (part == 1) snprintf(sha, sizeof sha, "%s", h1); if (sf) fprintf(sf, "%s  %s.7z.%03d\n", h1, NAME, part); snprintf(shalist, sizeof shalist, "%d part(s), SHA-256 of each in the .sha256 file", part); }
  now_file(NULL, 0); step(NULL); if (sf) fclose(sf);
  if (shalist[0]) say("FAT target: %s", shalist);
  logf_("ARCHIVE created and tested, %llu bytes, sha256 %s", (unsigned long long)asz, sha);
  if (!OPT_KEEPWORK) { step("Removing the working folder"); rmtree(WORK); step(NULL); }
  finish_times(); write_texts(repo, cuso, sha, asz, arc_ok);
  { char hs[32]; human(asz, hs, 32); printf("\n==============================================================================\n [C0F] COLLECTION FINISHED - status: %s\n", stopped ? "STOPPED BY THE OPERATOR (what was collected is in the archive)" : N_FAIL ? "WITH FAILURES (see failures.csv inside the archive)" : LOWSPACE ? "PARTIAL (low disk space: large items not run)" : N_PART ? "PARTIAL" : "COMPLETE");
    printf(" Output folder    : %s\n%s%s%s%s%s Evidence archive : %s   size: %s\n SHA-256          : %s\n Report (readable): %s\n Custody summary  : %s\n", OUTBASE, HTMLNAME[0] ? " HTML report      : inside the archive, after extracting: C0F_" : "", HTMLNAME[0] ? RUNID : "", HTMLNAME[0] ? "\\" : "", HTMLNAME, HTMLNAME[0] ? "\n" : "", ARC, hs, sha, repo, cuso);
    if (!strcmp(PW_SRC, "short hostname")) printf(" Archive password : the short hostname of %s: %s\n", IMG ? "the examined system" : "this system", PW); else printf(" Archive password : set by %s\n", PW_SRC);
    printf(" Collected: %d   Empty: %d   Not found / not applicable: %d   Failed/timeout: %d   Partial: %d\n", N_OK, N_EMPTY, N_NOTFOUND, N_FAIL, N_PART); }
  { char r[200]; snprintf(r, sizeof r, "%s | OK %d, empty %d, not found %d, skipped %d, failed %d, partial %d", stopped ? "stopped by the operator" : N_FAIL ? "with failures" : LOWSPACE || N_PART ? "partial" : "complete", N_OK, N_EMPTY, N_NOTFOUND, N_SKIPITEM, N_FAIL, N_PART); support_end(r); } printf("==============================================================================\n"); fflush(stdout);
  COLLECTING = 0; return N_FAIL || LOWSPACE || stopped ? 1 : 0;
}
