/* diag.inc - console handling, live progress, run log with timestamps, error causes, safe stop (Ctrl+C)
 * One background thread shows what C0F is doing: a bar with the stage, the time and the current file, refreshed every second on a console, and the
 * same as PROGRESS / NOW lines in both logs every 30 seconds. When nothing moves for two minutes it says so. It never needs a key press. The console QuickEdit mode (a mouse click freezes the program) is off while C0F runs. */
#ifndef ENABLE_QUICK_EDIT_MODE
#define ENABLE_QUICK_EDIT_MODE 0x0040
#endif
#ifndef ENABLE_EXTENDED_FLAGS
#define ENABLE_EXTENDED_FLAGS 0x0080
#endif
static CRITICAL_SECTION OUT_CS; static int DIAG_ON;
static HANDLE CON_OUT = INVALID_HANDLE_VALUE, CON_IN = INVALID_HANDLE_VALUE; static WORD CON_ATTR = 7; static DWORD CON_IN_MODE; static int CON_IN_SET;
static char STEP[160]; static volatile LONG STEP_ON, ASKING; static DWORD STEP_T0, ITEM_T0, LAST_BEAT; static int LIVE_N;   /* lines of the live display */
static char WATCH[PM]; static uint64_t WATCH_TOTAL; static int WATCH_LIST; static int WATCH_FILES, WATCH_READ; static uint64_t HASH_BYTES; static uint64_t LIST_POS, LIST_BYTES; static int LIST_DONE, LIST_BAD;
static volatile LONG STOP, CTRLC, COLLECTING; static HANDLE HEART;
static int OPT_DEBUG;
/* the current file: set by this program, or read from the block that c0f-ntfs.exe shares */
static char NOWF[PM]; static uint64_t NOW_SZ; static c0f_prog *PROG; static HANDLE CHILD;
static int HASH_TOT, HASH_DONE;                                     /* files to hash, files hashed */
/* what the last step asked and got back: written into both logs when an item is not OK */
static char CTX_IN[700], CTX_OUT[200];
/* the stages of a run and their times */
enum { SG_MEM, SG_LIVE, SG_RAW, SG_ANA, SG_REP, SG_HASH, SG_ARC, SG_N };
static const char *const SG_NAME[SG_N] = { "Memory dump", "Live state", "Raw files", "Analysis", "Report", "Hashing", "Archive + test" };
static int STG = -1, SG_DONE, SG_TOTAL, SG_STATE[SG_N];             /* state: 0 = not run, 1 = run */
static uint64_t RUN_T0, SG_T0, SG_MS[SG_N];
static void human(uint64_t b, char *o, size_t n);
static FILE *fopen_u(const char *path, const wchar_t *mode);
static void csvq(FILE *f, const char *s);

static void stamp(char *o, size_t n) { SYSTEMTIME s; GetSystemTime(&s); snprintf(o, n, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond, s.wMilliseconds); }
static void lock_out(void) { if (DIAG_ON) EnterCriticalSection(&OUT_CS); }
static void unlock_out(void) { if (DIAG_ON) LeaveCriticalSection(&OUT_CS); }
/* the live display is one to three lines; the cursor stays at the end of the last one */
static void live_clear(void) {
  if (!LIVE_N) return;
  CONSOLE_SCREEN_BUFFER_INFO ci; fflush(stdout);
  if (CON_OUT != INVALID_HANDLE_VALUE && GetConsoleScreenBufferInfo(CON_OUT, &ci)) { int y = ci.dwCursorPosition.Y - (LIVE_N - 1); if (y < 0) y = 0; DWORD w;
    for (int i = y; i <= ci.dwCursorPosition.Y; i++) { COORD r = { 0, (SHORT)i }; FillConsoleOutputCharacterA(CON_OUT, ' ', (DWORD)ci.dwSize.X, r, &w); }
    COORD c = { 0, (SHORT)y }; SetConsoleCursorPosition(CON_OUT, c); }
  LIVE_N = 0; }
/* log file only (never on the screen); every line has a UTC time */
static int LOG_CLOSED;                                              /* c0f-run.log is closed before the hashes: the support log goes on until the end */
static void log_one(const char *t, const char *b, int priv) {       /* priv = names the system or a person: only for c0f-run.log */
  if (LOGF) { fprintf(LOGF, "%s %s\n", t, b); fflush(LOGF); }
  else if (!LOG_CLOSED) { size_t l = strlen(EARLYLOG); if (l + 1 < sizeof EARLYLOG) snprintf(EARLYLOG + l, sizeof EARLYLOG - l, "%s%s %s\n", priv ? "\1" : "", t, b); }   /* kept until the log files exist */
  if (SUPF && !priv) { static char o[6000]; scrub(b, o, sizeof o); fprintf(SUPF, "%s %s\n", t, o); fflush(SUPF); }
}
static void log_raw(const char *b) { char t[40]; stamp(t, sizeof t); log_one(t, b, 0); }
static void sup_note(const char *b) { char t[40]; stamp(t, sizeof t); if (LOGF) { fprintf(LOGF, "%s %s\n", t, b); fflush(LOGF); } }
/* the lines from before the log files existed */
static void log_early(void) {
  char *s = EARLYLOG; while (*s) { char *e = strchr(s, '\n'); if (e) *e = 0; int priv = *s == 1; if (priv) s++;
    if (LOGF) fprintf(LOGF, "%s\n", s);
    if (SUPF && !priv) { static char o[6000]; scrub(s, o, sizeof o); fprintf(SUPF, "%s\n", o); }
    if (!e) break;
    s = e + 1; }
  if (LOGF) fflush(LOGF);
  if (SUPF) fflush(SUPF);
  EARLYLOG[0] = 0; }
static void logf_(const char *fmt, ...) { char b[2600]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap); lock_out(); log_raw(b); unlock_out(); }
static void dbg(const char *fmt, ...) { if (!OPT_DEBUG) return; char b[2600]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap); char c[2620]; snprintf(c, sizeof c, "DEBUG %s", b); lock_out(); log_raw(c); unlock_out(); }
static void say(const char *fmt, ...) {
  char b[2048], l[2064]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  lock_out(); live_clear(); printf("[C0F] %s\n", b); fflush(stdout); snprintf(l, sizeof l, "[C0F] %s", b); log_raw(l); unlock_out();
}
static void say_id(const char *fmt, ...) {                          /* screen and c0f-run.log; never the support log */
  char b[2048], l[2064], t[40]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
  lock_out(); live_clear(); printf("[C0F] %s\n", b); fflush(stdout); snprintf(l, sizeof l, "[C0F] %s", b); stamp(t, sizeof t); log_one(t, l, 1); unlock_out();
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
/* milliseconds since the start of Windows: a changed clock does not change it */
static uint64_t uptime_ms(void) {
  typedef ULONGLONG (WINAPI *t64_t)(void); static t64_t f; static int got; static DWORD last; static uint64_t high;
  if (!got) { got = 1; f = (t64_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount64"); }
  if (f) return f();
  DWORD t = GetTickCount(); if (t < last) high += 1ULL << 32; last = t; return high + t; }                       /* Windows 2003 / XP: the counter starts again after 49 days */
static void hms64(uint64_t ms, char *o, size_t n) { hms_((DWORD)(ms > 0xFFFFFFFFULL ? 0xFFFFFFFFULL : ms), o, n); }
/* the file that is being read; path NULL = none */
static void now_file(const char *path, uint64_t size) { lock_out(); if (path) snprintf(NOWF, sizeof NOWF, "%s", path); else NOWF[0] = 0; NOW_SZ = size; unlock_out(); }
/* 1 = the current file is known. done = (uint64_t)-1 when only the name is known */
static int now_get(char *p, size_t n, uint64_t *size, uint64_t *done) {
  *size = 0; *done = (uint64_t)-1;
  if (PROG && CHILD && PROG->magic == C0F_PROG_MAGIC) { char t[C0F_PROG_PATH];
    for (int k = 0; k < 4; k++) { LONG a = PROG->seq; if (a & 1) { Sleep(0); continue; } memcpy(t, PROG->path, sizeof t); t[sizeof t - 1] = 0;
      uint64_t z = ((uint64_t)(DWORD)PROG->size_hi << 32) | (DWORD)PROG->size_lo, d = ((uint64_t)(DWORD)PROG->done_hi << 32) | (DWORD)PROG->done_lo;
      if (PROG->seq != a) continue;
      if (!t[0]) break;
      snprintf(p, n, "%s", t); *size = z == (uint64_t)-1 ? 0 : z; *done = z == (uint64_t)-1 ? (uint64_t)-1 : d; return 1; } }
  if (NOWF[0]) { snprintf(p, n, "%s", NOWF); *size = NOW_SZ; *done = NOW_SZ ? NOW_POS : (uint64_t)-1; return 1; }
  if (WATCH[0] && WATCH_READ) { snprintf(p, n, "%s", WATCH); return 1; }
  if (WATCH[0] && !WATCH_LIST) { snprintf(p, n, "%s", WATCH); *done = file_size_u(WATCH); *size = WATCH_TOTAL; return 1; }
  return 0; }
static void bar10(int pct, char *o) { int k = pct < 0 ? 0 : pct > 100 ? 10 : pct / 10; o[0] = '['; for (int i = 0; i < 10; i++) o[1 + i] = pct < 0 ? '.' : i < k ? '#' : '-'; o[11] = ']'; o[12] = 0; }
/* the bar line and the line below it (current file, or the name of the step) */
static void progress_text(char *l1, size_t n1, char *l2, size_t n2) {
  uint64_t up = uptime_ms(), sz, dn; char st[24], tot[24], bar[16], what[120], p[PM]; int pct = -1; hms_(GetTickCount() - STEP_T0, st, sizeof st); what[0] = 0;
  int have = now_get(p, sizeof p, &sz, &dn);
  if (WATCH_LIST) { list_tail(); pct = WATCH_FILES ? (int)((uint64_t)LIST_DONE * 100 / (unsigned)WATCH_FILES) : -1; snprintf(what, sizeof what, "%d/%d files %d%%", LIST_DONE, WATCH_FILES, pct < 0 ? 0 : pct > 100 ? 100 : pct); if (LIST_BAD) { size_t l = strlen(what); snprintf(what + l, sizeof what - l, ", %d failed", LIST_BAD); } }
  else if (HASH_TOT) { pct = (int)((uint64_t)HASH_DONE * 100 / (unsigned)HASH_TOT); snprintf(what, sizeof what, "%d/%d files %d%%", HASH_DONE, HASH_TOT, pct > 100 ? 100 : pct); }
  else if (WATCH[0] && WATCH_READ) { char b[32], t[32]; IO_COUNTERS io; uint64_t z = CHILD && GetProcessIoCounters(CHILD, &io) ? io.ReadTransferCount : 0;   /* 7-Zip: what it has read, of all it has to read */
    if (z > WATCH_TOTAL) z = WATCH_TOTAL;
    pct = WATCH_TOTAL ? (int)(z * 100 / WATCH_TOTAL) : -1; human(z, b, sizeof b); human(WATCH_TOTAL, t, sizeof t); if (pct >= 0) snprintf(what, sizeof what, "%s of %s %d%%", b, t, pct); }
  else if (WATCH[0]) { char b[32], t[32]; uint64_t z = file_size_u(WATCH); human(z, b, sizeof b); human(WATCH_TOTAL, t, sizeof t); if (WATCH_TOTAL) { pct = (int)(z >= WATCH_TOTAL ? 100 : z * 100 / WATCH_TOTAL); snprintf(what, sizeof what, "%s of %s %d%%", b, t, pct); } else snprintf(what, sizeof what, "%s written", b); }
  else if (!SG_TOTAL && have && NOWF[0] && sz && dn != (uint64_t)-1) { char b[32], t[32]; human(dn, b, sizeof b); human(sz, t, sizeof t); pct = (int)(dn >= sz ? 100 : dn * 100 / sz); snprintf(what, sizeof what, "%s of %s %d%%", b, t, pct); }   /* one large file, for example the finished archive */
  else if (SG_TOTAL) { pct = SG_DONE * 100 / SG_TOTAL; snprintf(what, sizeof what, "%d/%d items %d%%", SG_DONE, SG_TOTAL, pct > 100 ? 100 : pct); if (N_FAIL) { size_t l = strlen(what); snprintf(what + l, sizeof what - l, ", %d failed", N_FAIL); } }
  if (STG >= 0) { bar10(pct, bar); hms64(up - RUN_T0, tot, sizeof tot); snprintf(l1, n1, "%s %d/%d %s%s%s | step %s | total %s", bar, STG + 1, SG_N, SG_NAME[STG], what[0] ? " | " : "", what, st, tot); }
  else snprintf(l1, n1, "%s ... %s%s%s", STEP, st, what[0] ? ", " : "", what);     /* before YES there is no stage and no total */
  l2[0] = 0; if (have) { char a[32], b[32]; if (sz && dn != (uint64_t)-1 && sz >= (16u << 20)) { human(dn, a, sizeof a); human(sz, b, sizeof b); snprintf(l2, n2, "%s   %s of %s", p, a, b); } else snprintf(l2, n2, "%s", p); } else if (STG >= 0) snprintf(l2, n2, "%s", STEP);
}
/* changes whenever there is work: bytes and processor time of the helper program, or of this program without the display thread */
static uint64_t activity(void) {
  FILETIME c, e, k, u; IO_COUNTERS io; uint64_t a = 0; HANDLE h = CHILD; if (!h) h = GetCurrentProcess();
#define FT64(f) (((uint64_t)(f).dwHighDateTime << 32) | (f).dwLowDateTime)
  if (GetProcessTimes(h, &c, &e, &k, &u)) a = FT64(k) + FT64(u);
  if (CHILD) { if (GetProcessIoCounters(h, &io)) a += io.ReadTransferCount + io.WriteTransferCount + io.OtherOperationCount; }
  else if (GetThreadTimes(GetCurrentThread(), &c, &e, &k, &u)) a -= FT64(k) + FT64(u);
#undef FT64
  return a; }
#define STALL_MS 120000
/* a line for the console: plain characters only, never wider than the window; the end of a long path matters most */
static void fit(char *s, int wd, int from) {
  for (char *q = s; *q; q++) if ((unsigned char)*q < 32 || (unsigned char)*q > 126) *q = '?';
  int l = (int)strlen(s); if (l <= wd) return;
  if (from > 0 && wd > from + 12) { int keep = wd - from - 3; memmove(s + from + 3, s + l - keep, (size_t)keep + 1); memcpy(s + from, "...", 3); } else s[wd] = 0; }
static DWORD WINAPI heart(LPVOID x) {
  uint64_t act = 0, act_t = 0; int stalled = 0; DWORD seen_t0 = 0;
  (void)x; for (;;) { Sleep(1000); if (!STEP_ON) { stalled = 0; continue; } EnterCriticalSection(&OUT_CS);
    if (STEP_ON) { DWORD now = GetTickCount(); uint64_t up = uptime_ms(), a = activity(); char p[400], q[PM + 80], m[PM + 200]; int beat = now - LAST_BEAT >= 30000, show = CON_OUT != INVALID_HANDLE_VALUE && !ASKING && now - STEP_T0 >= 2000;
      if (seen_t0 != STEP_T0 || a != act) { if (stalled && seen_t0 == STEP_T0) { char w[24]; hms64(up - act_t, w, sizeof w); snprintf(m, sizeof m, "RESUMED data is moving again after %s", w); log_raw(m); } stalled = 0; act = a; act_t = up; seen_t0 = STEP_T0; }
      int fresh = 0; if (!stalled && up - act_t >= STALL_MS && !ASKING) { stalled = fresh = 1; }
      if (beat || show || fresh) { progress_text(p, sizeof p, q, sizeof q); char w[24]; hms64(up - act_t, w, sizeof w);
        if (fresh) { snprintf(m, sizeof m, "WARNING no new data for %s: %s", w, q[0] ? q : STEP); log_raw(m); if (CON_OUT == INVALID_HANDLE_VALUE) { printf("[C0F] %s\n", m); fflush(stdout); } }
        if (beat) { snprintf(m, sizeof m, "PROGRESS %s", p); log_raw(m); if (q[0]) { snprintf(m, sizeof m, "NOW %s", q); log_raw(m); } LAST_BEAT = now; if (CON_OUT == INVALID_HANDLE_VALUE) { printf("[C0F] still working: %s%s%s\n", p, q[0] ? " | now: " : "", q); fflush(stdout); } }
        if (show) { CONSOLE_SCREEN_BUFFER_INFO ci; int wd = 79; if (GetConsoleScreenBufferInfo(CON_OUT, &ci)) wd = ci.dwSize.X - 1; if (wd > 200) wd = 200; if (wd < 20) wd = 20;
          char l1[420], l2[PM + 100], l3[80]; snprintf(l1, sizeof l1, "%s", p); 
          if ((int)strlen(l1) > wd) { char *s1 = strstr(l1, " | step "), *s2 = strstr(l1, " | total "); if (s1 && s2) memmove(s1, s2, strlen(s2) + 1); }   /* a narrow window: the total is more useful than the step time */
          fit(l1, wd, 0); snprintf(l2, sizeof l2, "  now: %s", q); fit(l2, wd, 14); snprintf(l3, sizeof l3, "  WARNING: no new data for %s", w); fit(l3, wd, 0);
          live_clear(); printf("%s", l1); LIVE_N = 1; if (q[0]) { printf("\n%s", l2); LIVE_N++; } if (stalled) { printf("\n%s", l3); LIVE_N++; } fflush(stdout); } } }
    LeaveCriticalSection(&OUT_CS); }
  return 0;
}
/* names the running step; NULL = nothing is running */
static void step(const char *name) {
  lock_out(); live_clear(); WATCH[0] = 0; WATCH_LIST = 0; WATCH_READ = 0; WATCH_TOTAL = 0; NOWF[0] = 0;
  if (name) { snprintf(STEP, sizeof STEP, "%s", name); STEP_T0 = LAST_BEAT = GetTickCount(); CTX_IN[0] = CTX_OUT[0] = 0; char b[200]; snprintf(b, sizeof b, "START %s", name); log_raw(b); }
  STEP_ON = name != NULL; unlock_out();
}
/* the next stage; total = number of items in it (0 = not counted by items). -1 = the run is over */
static void stage(int s, int total) {
  uint64_t up = uptime_ms(); if (STG >= 0) { char a[24], b[24]; SG_MS[STG] += up - SG_T0; hms64(SG_MS[STG], a, sizeof a); hms64(up - RUN_T0, b, sizeof b); say("%s finished in %s | total %s", SG_NAME[STG], a, b); }
  lock_out(); STG = s; SG_T0 = up; SG_DONE = 0; SG_TOTAL = total; if (s >= 0) SG_STATE[s] = 1; unlock_out();
  if (s >= 0) logf_("STAGE %d/%d %s", s + 1, SG_N, SG_NAME[s]); }
/* the table at the end; the running stage counts until now */
static void time_table(char *o, size_t n, const char *t0, const char *t1) {   /* called while a stage runs: that stage and the later ones follow */
  uint64_t up = uptime_ms(); size_t k = 0; char a[24]; o[0] = 0;
  for (int i = 0; i < SG_N; i++) { hms64(SG_MS[i], a, sizeof a); k = strlen(o); snprintf(o + k, n - k, " %-16s %s\n", SG_NAME[i], STG >= 0 && i >= STG ? "follows" : SG_STATE[i] == 1 ? a : SG_STATE[i] == 2 ? "skipped" : "not run"); }
  hms64(up - RUN_T0, a, sizeof a); k = strlen(o); snprintf(o + k, n - k, " %-16s %s   (from YES %s to %s)\n", STG >= 0 ? "TOTAL until now" : "TOTAL", a, t0, t1); }
static void watch_file(const char *p, uint64_t total) { lock_out(); snprintf(WATCH, sizeof WATCH, "%s", p); WATCH_TOTAL = total; WATCH_LIST = 0; unlock_out(); }
static void watch_read(const char *p, uint64_t total) { lock_out(); snprintf(WATCH, sizeof WATCH, "%s", p); WATCH_TOTAL = total; WATCH_LIST = 0; WATCH_READ = 1; unlock_out(); }
static void watch_list(const char *p, int files) { lock_out(); snprintf(WATCH, sizeof WATCH, "%s", p); WATCH_FILES = files; WATCH_LIST = 1; LIST_POS = LIST_BYTES = 0; LIST_DONE = LIST_BAD = 0; unlock_out(); }
static void watch_none(void) { lock_out(); WATCH[0] = 0; WATCH_LIST = 0; WATCH_TOTAL = 0; unlock_out(); }

/* ---- error text -> likely cause and how to fix it. The first match wins; the table is plain knowledge, the error text itself is always kept */
/* the number is the error code C0F-Exxx: it is part of the guide, never change or reuse a number; a new line gets the next free one */
typedef struct { int code; const char *pat, *cause, *fix; } why_t;
static const why_t WHY[] = {
  { 1, "NO_SPACE", "the output drive reached the free space floor", "choose an output folder on a larger external drive and run C0F again" },
  { 2, "disk full", "the output drive is full or was removed", "check the output drive; use one with more free space" },
  { 3, "stopped by the operator", "Ctrl+C was pressed and confirmed", "run C0F again to collect the rest" },
  { 4, "path too long", "the output folder plus the original path is longer than Windows allows", "choose a short output folder such as D:\\C0F" },
  { 5, "list line longer", "the original path is extremely long", "copy this one file by hand; a short output folder does not help here" },
  { 6, "EFS", "the file is encrypted with Windows EFS and cannot be read from the raw disk", "collect it while its owner is logged in, or get the owner's EFS certificate" },
  { 7, "its place on the disk is not recorded in the MFT yet", "Windows wrote this file in the last moments before the copy and had not saved its new place on the disk yet; C0F waited and read again", "normal on a running system; copy this file again a minute later if it matters" },
  { 8, "read error at offset", "bad disk sector, failing disk, BitLocker-locked volume, or the file changed while it was read", "check the disk health and the System log (events 7, 51, 153); then run C0F again" },
  { 9, "reused records", "the file was deleted or replaced while it was copied", "normal on a running system; compare with a volume shadow copy" },
  { 10, "cannot start", "the helper program was blocked or removed, usually by antivirus / EDR / AppLocker", "check the security product log, allow the C0F folder, verify the kit with --verify, run again" },
  { 11, "netapi32 missing", "a Windows system library could not be loaded", "check the system files (sfc /scannow) on a copy, not on the evidence system" },
  { 12, "cannot write", "the output folder is not writable, or a security product blocked the write", "choose another output folder; check controlled folder access in Windows Security" },
  { 13, "error 5", "access denied: no administrator rights, or a security product blocked it", "start C0F with 'Run as administrator'; check the antivirus / EDR log" },
  { 14, "error 32", "another program holds the file open", "normal for live files; the raw disk copy does not have this limit" },
  { 15, "error 1722", "the Windows service behind this query is not running", "check that the 'Server' (LanmanServer) and 'RPC' services run" },
  { 16, "error 2114", "the 'Server' service (SMB server) is not running", "nothing to fix: this system shares nothing" },
  { 17, "WinPmem", "the memory driver did not load or stopped early (Secure Boot / HVCI, antivirus / EDR, or not enough space)", "read raw\\memory\\winpmem-console.txt; allow the driver in the security product, or take the memory from the hypervisor" },
  { 18, "parsed, 0 not readable (unknown version or damaged); ", "Windows wrote these files in the last moments before the copy; their content was still only in memory", "normal on a running system; copy C:\\Windows\\Prefetch again a minute later if this program matters" },
  { 19, "damaged", "the source file has damaged parts (unclean shutdown, or tampering)", "look at the raw file with a second tool; compare with a shadow copy" },
  { 20, "not exported (all accounts", "the owner of this browser profile was not logged on during the collection, so Windows does not open the key", "run C0F while that user is logged on; the encrypted passwords and cookies are collected and marked NOT decrypted" },
  { 21, "DPAPI", "Windows opens these keys only for the account that owns them", "expected for other accounts; not a C0F error" },
  { 22, "time limit", "the step took longer than its safety limit", "run again when the system is less busy; look at the PROGRESS and NOW lines in c0f-run.log" },
  { 23, "c0f-ntfs exit 2", "the raw volume could not be opened", "start C0F as administrator; check BitLocker and the security product log" },
  { 24, "c0f-ntfs exit 3", "the NTFS file table could not be read completely", "check the disk (chkdsk without /f), then run again" },
  { 30, "deleted or replaced during the run", "a program deleted this file before its turn came; C0F does not store the content of another file under its name", "normal on a running system; compare with a volume shadow copy if this file matters" },
  { 25, "login failed", "wrong database user or password, or the login is not allowed", "check the login with the DBA and run again" },
};
static const why_t *why(const char *e) { for (size_t i = 0; i < sizeof WHY / sizeof WHY[0]; i++) if (strstr(e, WHY[i].pat)) return &WHY[i]; return NULL; }
/* what an item asks Windows for, when it does not start a helper program */
static const char *const ITEM_IN[][2] = {
  { "IMG-FACTS", "the SYSTEM and SOFTWARE hives on the examined drive" }, { "LIVE-SYS", "Windows: computer name, version, memory, uptime" }, { "LIVE-SEC", "running programs, file system filter drivers, version information of their files" }, { "LIVE-PROC", "Windows: process list (toolhelp), image path, account, command line" }, { "LIVE-NET", "Windows: GetExtendedTcpTable, GetExtendedUdpTable" }, { "LIVE-AUDIT", "Windows: AuditQuerySystemPolicy" },
  { "LIVE-SMB", "Windows: NetServerGetInfo, NetShareEnum, NetSessionEnum, NetFileEnum" }, { "LIVE-MOD", "Windows: loader data of every process" }, { "LIVE-NET2", "Windows: adapters, ARP and route tables, shares, logon sessions; WMI: MSFT_DNSClientCache" }, { "LIVE-SVC", "Windows: service control manager" }, { "LIVE-DRV", "Windows: volume and disk properties" },
  { "LIVE-ACC", "Windows: NetUserEnum, NetLocalGroupEnum" }, { "LIVE-REG", "live registry" }, { "LIVE-PROG", "live registry: Uninstall keys" }, { "LIVE-TASK", "Task Scheduler (COM)" }, { "LIVE-WMI", "WMI: ROOT\\subscription" }, { "LIVE-FIX", "WMI: Win32_QuickFixEngineering" }, { "LIVE-BDE", "WMI: Win32_EncryptableVolume" }, { "LIVE-HW", "WMI: Win32_ComputerSystem, Win32_BIOS, Win32_Processor and others" }, { "LIVE-VOL", "WMI: MSFT_Volume, MSFT_PhysicalDisk" },
  { "LIVE-DEF", "WMI: Defender classes, SecurityCenter2" }, { "LIVE-RP", "WMI: SystemRestore, Win32_ShadowCopy" }, { "PARSE-EVTX", "the copied .evtx files in raw\\files" }, { "PARSE-PF", "the copied .pf files in raw\\files" }, { "PARSE-REG", "the copied registry hives in raw\\files" }, { "PARSE-DRV", "the copied registry hives and event logs" },
  { "PARSE-BKEYS", "the copied Local State files" }, { "PARSE-RECYCLE", "the copied $I files in raw\\files" }, { "PARSE-SIGN", "the programs named in the live data" }, { "PARSE-UFILES", "the folders Desktop, Downloads, Documents, Temp and Public, also when they were moved" }, { "PARSE-ACC", "live\\accounts.csv, the copied SAM hive and Security log" }, { "PARSE-ANTIFOR", "the parsed tables" }, { "REPORT-HTML", "report-viewer.html of the kit" } };
static const char *item_in(const char *id) { if (CTX_IN[0]) return CTX_IN; for (size_t i = 0; i < sizeof ITEM_IN / sizeof ITEM_IN[0]; i++) if (!strcmp(ITEM_IN[i][0], id)) return ITEM_IN[i][1]; return "see the START line before this one"; }
/* errors.csv: one row per error, with the code, the likely cause and the fix. Both logs get the same as a block. */
static FILE *ERRS; static int N_ERRS; static void sec_names(char *o, size_t n, int with_ver);
static void err_row(const char *id, const char *what, const char *error) {
  const why_t *y = why(error); char t[40], code[12]; stamp(t, sizeof t); snprintf(code, sizeof code, "C0F-E%03d", y ? y->code : 0); N_ERRS++;
  const char *cause = y ? y->cause : "not in the list of known causes: read the error text and the lines before it in the log", *fix = y ? y->fix : "run again with --debug and send the support log"; int file = !strcmp(id, "RAW-FILES");
  if (file) logf_("ERROR %s RAW-FILES | file: %s | output: %s", code, what, error);   /* one line per file: there can be many */
  else { char d[24], sp[900]; hms_(GetTickCount() - ITEM_T0, d, sizeof d); logf_("ERROR %s %s | %s", code, id, what); logf_("  part   : %s", STEP[0] ? STEP : "start"); logf_("  input  : %s", item_in(id)); logf_("  output : %s%s%s | %s", error, CTX_OUT[0] ? " | " : "", CTX_OUT, d); logf_("  cause  : %s", cause); logf_("  fix    : %s", fix);
    if (y && (y->code == 10 || y->code == 12 || y->code == 13 || y->code == 17)) { sec_names(sp, sizeof sp, 0); if (sp[0]) logf_("  check  : possible cause, not proven: a security product blocked it (found on this system: %s)", sp); } }
  if (!ERRS) return;
  fprintf(ERRS, "%s,%s,", t, id); csvq(ERRS, what); fputc(',', ERRS); csvq(ERRS, error); fputc(',', ERRS); csvq(ERRS, cause); fputc(',', ERRS); csvq(ERRS, fix); fprintf(ERRS, ",%s,", code); csvq(ERRS, STEP); fputc(',', ERRS); csvq(ERRS, file ? what : item_in(id)); fputc('\n', ERRS); fflush(ERRS);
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
