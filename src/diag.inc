/* diag.inc - console handling, live progress, run log with timestamps, error causes, safe stop (Ctrl+C)
 * One background thread shows what C0F is doing: a line that is refreshed every second on a console, and a "still working" line in
 * c0f-run.log every 30 seconds. It never needs a key press. The console QuickEdit mode (a mouse click freezes the program) is off while C0F runs. */
#ifndef ENABLE_QUICK_EDIT_MODE
#define ENABLE_QUICK_EDIT_MODE 0x0040
#endif
#ifndef ENABLE_EXTENDED_FLAGS
#define ENABLE_EXTENDED_FLAGS 0x0080
#endif
static CRITICAL_SECTION OUT_CS; static int DIAG_ON;
static HANDLE CON_OUT = INVALID_HANDLE_VALUE, CON_IN = INVALID_HANDLE_VALUE; static WORD CON_ATTR = 7; static DWORD CON_IN_MODE; static int CON_IN_SET;
static char STEP[160]; static volatile LONG STEP_ON, ASKING; static DWORD STEP_T0, ITEM_T0, LAST_BEAT; static int LIVE_LEN;
static char WATCH[PM]; static uint64_t WATCH_TOTAL; static int WATCH_LIST; static int WATCH_FILES; static uint64_t LIST_POS, LIST_BYTES; static int LIST_DONE, LIST_BAD;
static volatile LONG STOP, CTRLC, COLLECTING; static HANDLE HEART;
static int OPT_DEBUG; static FILE *DBGF; static char DBGPATH[PM];
static void human(uint64_t b, char *o, size_t n);
static FILE *fopen_u(const char *path, const wchar_t *mode);
static void csvq(FILE *f, const char *s);

static void stamp(char *o, size_t n) { SYSTEMTIME s; GetSystemTime(&s); snprintf(o, n, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond, s.wMilliseconds); }
static void lock_out(void) { if (DIAG_ON) EnterCriticalSection(&OUT_CS); }
static void unlock_out(void) { if (DIAG_ON) LeaveCriticalSection(&OUT_CS); }
static void live_clear(void) { if (LIVE_LEN) { printf("\r%*s\r", LIVE_LEN, ""); LIVE_LEN = 0; } }
/* log file only (never on the screen); every line has a UTC time */
static void log_raw(const char *b) {
  char t[40]; stamp(t, sizeof t);
  if (LOGF) { fprintf(LOGF, "%s %s\n", t, b); fflush(LOGF); }
  else { size_t l = strlen(EARLYLOG); if (l + 1 < sizeof EARLYLOG) snprintf(EARLYLOG + l, sizeof EARLYLOG - l, "%s %s\n", t, b); }   /* kept until the log file exists */
  if (DBGF) { fprintf(DBGF, "%s %s\n", t, b); fflush(DBGF); }
}
static void logf_(const char *fmt, ...) { char b[2600]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap); lock_out(); log_raw(b); unlock_out(); }
static void dbg(const char *fmt, ...) { if (!OPT_DEBUG) return; char b[2600]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap); char c[2620]; snprintf(c, sizeof c, "DEBUG %s", b); lock_out(); log_raw(c); unlock_out(); }
static void say(const char *fmt, ...) {
  char b[2048], l[2064]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  lock_out(); live_clear(); printf("[C0F] %s\n", b); fflush(stdout); snprintf(l, sizeof l, "[C0F] %s", b); log_raw(l); unlock_out();
}

/* bold colour text: works on every console since Windows 2003 (attributes, no escape codes); plain text when the output is not a console */
#define C_GREEN (FOREGROUND_GREEN | FOREGROUND_INTENSITY)
#define C_RED (FOREGROUND_RED | FOREGROUND_INTENSITY)
#define C_YELLOW (FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY)
static void cprint(WORD colour, const char *s) {
  fflush(stdout); if (CON_OUT != INVALID_HANDLE_VALUE) SetConsoleTextAttribute(CON_OUT, (WORD)((CON_ATTR & 0xF0) | colour));
  printf("%s", s); fflush(stdout); if (CON_OUT != INVALID_HANDLE_VALUE) SetConsoleTextAttribute(CON_OUT, CON_ATTR);
}

static void con_restore(void) { if (CON_IN_SET) { SetConsoleMode(CON_IN, CON_IN_MODE | ENABLE_EXTENDED_FLAGS); CON_IN_SET = 0; } if (CON_OUT != INVALID_HANDLE_VALUE) SetConsoleTextAttribute(CON_OUT, CON_ATTR); }

static void hms_(DWORD ms, char *o, size_t n) { DWORD s = ms / 1000; if (s >= 3600) snprintf(o, n, "%luh%02lum%02lus", (unsigned long)(s / 3600), (unsigned long)(s / 60 % 60), (unsigned long)(s % 60)); else snprintf(o, n, "%lum%02lus", (unsigned long)(s / 60), (unsigned long)(s % 60)); }
static uint64_t file_size_u(const char *p) { WIN32_FILE_ATTRIBUTE_DATA ad; wchar_t w[PM]; u2wp(p, w, PM); if (!GetFileAttributesExW(w, GetFileExInfoStandard, &ad)) return 0; return ((uint64_t)ad.nFileSizeHigh << 32) | ad.nFileSizeLow; }
/* the raw copy writes one line per file: count the lines that were added since the last look */
static void list_tail(void) {
  wchar_t w[PM]; u2wp(WATCH, w, PM); HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return;
  static char buf[65536]; DWORD got; LARGE_INTEGER li; int loops = 0;
  for (;;) { li.QuadPart = (LONGLONG)LIST_POS; if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN) || !ReadFile(h, buf, sizeof buf - 1, &got, NULL) || !got) break; buf[got] = 0;
    char *s = buf, *e; int any = 0; while ((e = memchr(s, '\n', (size_t)(buf + got - s))) != NULL) { *e = 0; any = 1; LIST_POS += (uint64_t)(e - s) + 1;
      char *k; if ((k = strstr(s, ",OK,")) != NULL) { LIST_DONE++; LIST_BYTES += _strtoui64(k + 4, NULL, 10); } else if (strstr(s, ",FAIL,")) { LIST_DONE++; LIST_BAD++; } else if (strstr(s, ",NOT_FOUND,")) LIST_DONE++;
      s = e + 1; }
    if (!any) { if (got == sizeof buf - 1) LIST_POS += got; else break; }
    if (++loops > 64) break; }
  CloseHandle(h);
}
static void progress_text(char *o, size_t n) {
  char el[24]; hms_(GetTickCount() - STEP_T0, el, sizeof el); o[0] = 0;
  if (WATCH_LIST) { list_tail(); char b[32]; human(LIST_BYTES, b, sizeof b); snprintf(o, n, "%s: %d/%d files, %s, %s%s", STEP, LIST_DONE, WATCH_FILES, b, el, LIST_DONE ? "" : " (reading the file table first)"); if (LIST_BAD) { size_t l = strlen(o); snprintf(o + l, n - l, ", %d failed", LIST_BAD); } }
  else if (WATCH[0]) { char b[32], t[32]; uint64_t z = file_size_u(WATCH); human(z, b, sizeof b); human(WATCH_TOTAL, t, sizeof t); if (WATCH_TOTAL) snprintf(o, n, "%s: %s of about %s (%d%%), %s", STEP, b, t, (int)(z >= WATCH_TOTAL ? 100 : z * 100 / WATCH_TOTAL), el); else snprintf(o, n, "%s: %s written, %s", STEP, b, el); }
  else snprintf(o, n, "%s ... %s", STEP, el);
}
static DWORD WINAPI heart(LPVOID x) {
  (void)x; for (;;) { Sleep(1000); if (!STEP_ON) continue; EnterCriticalSection(&OUT_CS);
    if (STEP_ON) { DWORD now = GetTickCount(); char p[400]; int beat = now - LAST_BEAT >= 30000, show = CON_OUT != INVALID_HANDLE_VALUE && !ASKING && now - STEP_T0 >= 2000;
      if (beat || show) { progress_text(p, sizeof p);
        if (beat) { char b[440]; snprintf(b, sizeof b, "still working: %s", p); log_raw(b); LAST_BEAT = now; if (CON_OUT == INVALID_HANDLE_VALUE) { printf("[C0F] %s\n", b); fflush(stdout); } }
        if (show) { CONSOLE_SCREEN_BUFFER_INFO ci; int wd = 79; if (GetConsoleScreenBufferInfo(CON_OUT, &ci)) wd = ci.dwSize.X - 1; if (wd > 200) wd = 200; if (wd < 20) wd = 20;
          char l[420]; snprintf(l, sizeof l, "  ... %s", p); if ((int)strlen(l) > wd) l[wd] = 0; int len = (int)strlen(l); printf("\r%s%*s", l, LIVE_LEN > len ? LIVE_LEN - len : 0, ""); if (LIVE_LEN > len) printf("\r%s", l); LIVE_LEN = len; fflush(stdout); } } }
    LeaveCriticalSection(&OUT_CS); }
  return 0;
}
/* names the running step; NULL = nothing is running */
static void step(const char *name) {
  lock_out(); live_clear(); WATCH[0] = 0; WATCH_LIST = 0; WATCH_TOTAL = 0;
  if (name) { snprintf(STEP, sizeof STEP, "%s", name); STEP_T0 = LAST_BEAT = GetTickCount(); char b[200]; snprintf(b, sizeof b, "START %s", name); log_raw(b); }
  STEP_ON = name != NULL; unlock_out();
}
static void watch_file(const char *p, uint64_t total) { lock_out(); snprintf(WATCH, sizeof WATCH, "%s", p); WATCH_TOTAL = total; WATCH_LIST = 0; unlock_out(); }
static void watch_list(const char *p, int files) { lock_out(); snprintf(WATCH, sizeof WATCH, "%s", p); WATCH_FILES = files; WATCH_LIST = 1; LIST_POS = LIST_BYTES = 0; LIST_DONE = LIST_BAD = 0; unlock_out(); }

/* ---- error text -> likely cause and how to fix it. The first match wins; the table is plain knowledge, the error text itself is always kept */
typedef struct { const char *pat, *cause, *fix; } why_t;
static const why_t WHY[] = {
  { "NO_SPACE", "the output drive reached the free space floor", "choose an output folder on a larger external drive and run C0F again" },
  { "disk full", "the output drive is full or was removed", "check the output drive; use one with more free space" },
  { "stopped by the operator", "Ctrl+C was pressed and confirmed", "run C0F again to collect the rest" },
  { "path too long", "the output folder plus the original path is longer than Windows allows", "choose a short output folder such as D:\\C0F" },
  { "list line longer", "the original path is extremely long", "copy this one file by hand; a short output folder does not help here" },
  { "EFS", "the file is encrypted with Windows EFS and cannot be read from the raw disk", "collect it while its owner is logged in, or get the owner's EFS certificate" },
  { "its place on the disk is not recorded in the MFT yet", "Windows wrote this file in the last moments before the copy and had not saved its new place on the disk yet; C0F waited and read again", "normal on a running system; copy this file again a minute later if it matters" },
  { "read error at offset", "bad disk sector, failing disk, BitLocker-locked volume, or the file changed while it was read", "check the disk health and the System log (events 7, 51, 153); then run C0F again" },
  { "reused records", "the file was deleted or replaced while it was copied", "normal on a running system; compare with a volume shadow copy" },
  { "cannot start", "the helper program was blocked or removed, usually by antivirus / EDR / AppLocker", "check the security product log, allow the C0F folder, verify the kit with --verify, run again" },
  { "netapi32 missing", "a Windows system library could not be loaded", "check the system files (sfc /scannow) on a copy, not on the evidence system" },
  { "cannot write", "the output folder is not writable, or a security product blocked the write", "choose another output folder; check controlled folder access in Windows Security" },
  { "error 5", "access denied: no administrator rights, or a security product blocked it", "start C0F with 'Run as administrator'; check the antivirus / EDR log" },
  { "error 32", "another program holds the file open", "normal for live files; the raw disk copy does not have this limit" },
  { "error 1722", "the Windows service behind this query is not running", "check that the 'Server' (LanmanServer) and 'RPC' services run" },
  { "error 2114", "the 'Server' service (SMB server) is not running", "nothing to fix: this system shares nothing" },
  { "WinPmem", "the memory driver did not load or stopped early (Secure Boot / HVCI, antivirus / EDR, or not enough space)", "read raw\\memory\\winpmem-console.txt; allow the driver in the security product, or take the memory from the hypervisor" },
  { "parsed, 0 not readable (unknown version or damaged); ", "Windows wrote these files in the last moments before the copy; their content was still only in memory", "normal on a running system; copy C:\\Windows\\Prefetch again a minute later if this program matters" },
  { "damaged", "the source file has damaged parts (unclean shutdown, or tampering)", "look at the raw file with a second tool; compare with a shadow copy" },
  { "not exported (all accounts", "the owner of this browser profile was not logged on during the collection, so Windows does not open the key", "run C0F while that user is logged on; the encrypted passwords and cookies are collected and marked NOT decrypted" },
  { "DPAPI", "Windows opens these keys only for the account that owns them", "expected for other accounts; not a C0F error" },
  { "time limit", "the step took longer than its safety limit", "run again when the system is less busy; look at the 'still working' lines in c0f-run.log" },
  { "c0f-ntfs exit 2", "the raw volume could not be opened", "start C0F as administrator; check BitLocker and the security product log" },
  { "c0f-ntfs exit 3", "the NTFS file table could not be read completely", "check the disk (chkdsk without /f), then run again" },
  { "login failed", "wrong database user or password, or the login is not allowed", "check the login with the DBA and run again" },
};
static const why_t *why(const char *e) { for (size_t i = 0; i < sizeof WHY / sizeof WHY[0]; i++) if (strstr(e, WHY[i].pat)) return &WHY[i]; return NULL; }
/* errors.csv: one row per error, with the likely cause and the fix */
static FILE *ERRS; static int N_ERRS;
static void err_row(const char *id, const char *what, const char *error) {
  const why_t *y = why(error); char t[40]; stamp(t, sizeof t); if (!ERRS) return; N_ERRS++;
  fprintf(ERRS, "%s,%s,", t, id); csvq(ERRS, what); fputc(',', ERRS); csvq(ERRS, error); fputc(',', ERRS); csvq(ERRS, y ? y->cause : "not in the list of known causes: read the error text and the lines before it in c0f-run.log"); fputc(',', ERRS); csvq(ERRS, y ? y->fix : "run again with --debug and look at c0f-debug.log"); fputc('\n', ERRS); fflush(ERRS);
}

/* ---- Ctrl+C. Before the collection: leave cleanly. During the collection: ask, then stop safely (driver unloaded, report and archive of what was collected). */
static void prompt_yes_no(const char *a, const char *yes, const char *b, const char *no, const char *c) { printf("%s", a); cprint(C_GREEN, yes); printf("%s", b); cprint(C_RED, no); printf("%s", c); fflush(stdout); }
static void (*ON_CLOSE)(void);
/* leaving before the collection: whoever comes first (the question, or the Ctrl+C handler when the question does not wake up) does it once */
static volatile LONG CANCEL;
static void cancel_msg(void) { if (InterlockedExchange(&CANCEL, 1)) Sleep(INFINITE); printf("\n[C0F] Cancelled: nothing collected.\n"); fflush(stdout); }
static BOOL WINAPI on_ctrl(DWORD ev) {
  if (ev != CTRL_C_EVENT && ev != CTRL_BREAK_EVENT) { STOP = 1; logf_("the console was closed or Windows is shutting down (event %lu): stopping", (unsigned long)ev); con_restore(); if (HEART && COLLECTING) Sleep(4000); if (!COLLECTING && WORK[0] && ON_CLOSE) ON_CLOSE(); return FALSE; }
  if (!COLLECTING) { CTRLC = 1; Sleep(900); if (COLLECTING) { CTRLC = 0; return TRUE; } if (!InterlockedExchange(&CANCEL, 1)) { printf("\n[C0F] Cancelled: nothing collected.\n"); fflush(stdout); if (WORK[0] && ON_CLOSE) ON_CLOSE(); con_restore(); ExitProcess(1); } return TRUE; }
  if (STOP || InterlockedExchange(&ASKING, 1)) return TRUE;           /* already asking or stopping */
  if (CON_IN == INVALID_HANDLE_VALUE || OPT_UNATT) { STOP = 1; ASKING = 0; say("Ctrl+C: stopping safely, what was collected is kept ..."); return TRUE; }
  FlushConsoleInputBuffer(CON_IN);
  for (;;) { lock_out(); live_clear(); prompt_yes_no("\n[C0F] Stop the collection? What was collected so far is kept. (collection goes on while you decide)\n      Type ", "YES", " to stop or ", "NO", " to continue: "); unlock_out();
    wchar_t w[64]; DWORD got = 0; char a[128] = ""; if (!ReadConsoleW(CON_IN, w, 63, &got, NULL) || !got) { Sleep(200); if (!COLLECTING) break; continue; } w[got] = 0; w2u(w, a, sizeof a);
    char *s = a; while (*s == ' ') s++; size_t l = strlen(s); while (l && (unsigned char)s[l - 1] <= ' ') s[--l] = 0;
    if (!_stricmp(s, "yes")) { STOP = 1; say("Stopping safely: finishing the current step, then the report and the archive of what was collected ..."); break; }
    if (!_stricmp(s, "no")) { say("Collection continues."); break; }
    printf("      Please type YES or NO.\n"); }
  ASKING = 0; return TRUE;
}
static void diag_init(void) {
  InitializeCriticalSection(&OUT_CS); DIAG_ON = 1; ITEM_T0 = GetTickCount(); DWORD m; HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE); CONSOLE_SCREEN_BUFFER_INFO ci;
  if (GetConsoleMode(h, &m)) { CON_OUT = h; if (GetConsoleScreenBufferInfo(h, &ci)) CON_ATTR = ci.wAttributes; }
  h = GetStdHandle(STD_INPUT_HANDLE); if (GetConsoleMode(h, &m)) { CON_IN = h; CON_IN_MODE = m; if (SetConsoleMode(h, (m | ENABLE_EXTENDED_FLAGS) & ~(DWORD)ENABLE_QUICK_EDIT_MODE)) CON_IN_SET = 1; }
  atexit(con_restore); SetConsoleCtrlHandler(NULL, FALSE); SetConsoleCtrlHandler(on_ctrl, TRUE);   /* "ignore Ctrl+C" can be inherited from the starting program: switch it off */
  HEART = CreateThread(NULL, 0, heart, NULL, 0, NULL);
}
/* the start question. 1 = start, 0 = leave (NO, X, Ctrl+X, Ctrl+C or no more input) */
static int ask_start(void) {
  HANDLE in = GetStdHandle(STD_INPUT_HANDLE); DWORD mode; int con = GetConsoleMode(in, &mode);
  for (;;) { char a[256] = ""; if (CTRLC) { cancel_msg(); return 0; }
    prompt_yes_no("Type ", "YES", " to start or ", "NO", " to exit/quit (Ctrl+C or X also exits): ");
    if (con) { wchar_t w[256]; DWORD got = 0; BOOL ok = ReadConsoleW(in, w, 255, &got, NULL); if (!ok || !got) { for (int i = 0; i < 20 && !CTRLC; i++) Sleep(25); cancel_msg(); return 0; } w[got] = 0; w2u(w, a, sizeof a); }
    else if (!fgets(a, sizeof a, stdin)) { printf("\n[C0F] No answer (no keyboard). Nothing collected. For a run without questions use: c0f.exe --unattended\n"); return 0; }
    char *s = a; while (*s == ' ' || *s == '\t') s++; if (*s == 0x18) { printf("[C0F] Exit: nothing collected.\n"); return 0; }
    size_t l = strlen(s); while (l && (unsigned char)s[l - 1] <= ' ') s[--l] = 0;
    if (!_stricmp(s, "yes")) return 1;
    if (!_stricmp(s, "no") || !_stricmp(s, "x")) { printf("[C0F] Exit: nothing collected.\n"); return 0; }
    printf("Please type "); cprint(C_GREEN, "YES"); printf(" or "); cprint(C_RED, "NO"); printf(".\n"); }
}
