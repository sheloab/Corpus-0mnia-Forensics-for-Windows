/* v032.inc - C0F for Windows 0.3.2: questions, answers file (--unattended), kit verify report, time / container / database items.
 * Included by c0f.c after the helpers it uses. */

/* ---------------------------------------------------------------- answers (interactive or from c0f.conf)  */
static char CONFFILE[PM];
static char DB_MS_USER[128], DB_MS_PW[256], DB_MY_USER[128], DB_MY_PW[256], DB_PG_USER[128], DB_PG_PW[256];
static char OUT_ANSWER[PM];

static int yes_val(const char *v) { return !_stricmp(v, "y") || !_stricmp(v, "yes") || !strcmp(v, "1") || !_stricmp(v, "on") || !_stricmp(v, "true"); }
static int no_val(const char *v) { return !_stricmp(v, "n") || !_stricmp(v, "no") || !strcmp(v, "0") || !_stricmp(v, "off") || !_stricmp(v, "false"); }
/* a Y/N answer from the answers file: anything that is not clearly yes or no keeps the current value and says so */
static int yn_conf(const char *k, const char *v, int cur) { if (yes_val(v)) return 1; if (no_val(v)) return 0; fprintf(stderr, "[C0F] conf: %s needs Y or N (got '%s'): the default is kept\n", k, v); return cur; }
static void trim_s(char *s) { char *a = s; while (*a == ' ' || *a == '\t') a++; if (a != s) memmove(s, a, strlen(a) + 1); size_t n = strlen(s); while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) s[--n] = 0; }
/* the answers file: key=value per line, a line that starts with # is a comment; same keys as C0F for Linux */
static int read_conf(void) {
  FILE *f = fopen_u(CONFFILE, L"rb"); if (!f) { fprintf(stderr, "[C0F] ERROR: answers file not found: %s\n       Copy c0f.conf.template to c0f.conf, edit the answers, then run: c0f.exe --unattended\n", CONFFILE); return 0; }
  char line[2048]; int first = 1;
  while (fgets(line, sizeof line, f)) {
    char *l = line; if (first && (unsigned char)l[0] == 0xEF && (unsigned char)l[1] == 0xBB && (unsigned char)l[2] == 0xBF) l += 3; first = 0;
    trim_s(l); if (!*l || *l == '#') continue; char *eq = strchr(l, '='); if (!eq) continue; *eq = 0; char *k = l, *v = eq + 1; trim_s(k); trim_s(v);
    if (!strcmp(k, "memdump") && IMG) { }
    else if (!strcmp(k, "memdump")) OPT_NORAM = !yn_conf("memdump", v, !OPT_NORAM);
    else if (!strcmp(k, "incident_id")) { if (*v && !case_ok(v)) fprintf(stderr, "[C0F] conf: incident_id has characters other than letters, digits . _ - : the date-time stamp is used\n"); else snprintf(OPT_CASE_S, sizeof OPT_CASE_S, "%s", v); }
    else if (!strcmp(k, "incident_name")) snprintf(OPT_INC_S, sizeof OPT_INC_S, "%s", v);
    else if (!strcmp(k, "collector")) snprintf(OPT_COL_S, sizeof OPT_COL_S, "%s", v);
    else if (!strcmp(k, "output_folder")) { if (*v && _stricmp(v, "default")) snprintf(OUT_ANSWER, sizeof OUT_ANSWER, "%s", v); }
    else if (!strcmp(k, "containers_data") || !strcmp(k, "containers_images")) OPT_CTRDATA = yn_conf(k, v, OPT_CTRDATA);   /* containers_images: the name of this answer up to 0.4.2; images are not saved any more */
    else if (!strcmp(k, "temp_files")) OPT_TEMP = yn_conf("temp_files", v, OPT_TEMP);
    else if (!strcmp(k, "temp_total_mb")) { long n = atol(v); if (n >= 1) TEMP_TOTAL = (uint64_t)n << 20; else if (*v) fprintf(stderr, "[C0F] conf: temp_total_mb needs a number >= 1\n"); }
    else if (!strcmp(k, "db_forensic")) OPT_DBFOR = yn_conf("db_forensic", v, OPT_DBFOR);
    else if (!strcmp(k, "db_folders")) snprintf(DB_FOLDERS, sizeof DB_FOLDERS, "%s", v);
    else if (!strcmp(k, "archive")) OPT_NOARC = !yn_conf("archive", v, !OPT_NOARC);
    else if (!strcmp(k, "keep_work")) OPT_KEEPWORK = yn_conf("keep_work", v, OPT_KEEPWORK);
    else if (!strcmp(k, "dry_run")) OPT_DRY = yn_conf("dry_run", v, OPT_DRY);
    else if (!strcmp(k, "max_file_mb")) { long n = atol(v); if (n >= 1) MAXFILE = (uint64_t)n << 20; else fprintf(stderr, "[C0F] conf: max_file_mb needs a number >= 1\n"); }
    else if (!strcmp(k, "swap") || !strcmp(k, "pcap") || !strcmp(k, "pcap_seconds") || !strcmp(k, "timeline") || !strcmp(k, "e2image") || !strcmp(k, "db_binlogs") || !strcmp(k, "db_wal") || !strcmp(k, "db_data") ||
             !strcmp(k, "process_dumps") || !strcmp(k, "process_strings") || !strcmp(k, "screenshot") || !strcmp(k, "clipboard") || !strcmp(k, "since_days") || !strcmp(k, "timeout_factor") || !strcmp(k, "kubeconfig") || !strcmp(k, "work_folder") || !strcmp(k, "banner")) { /* Linux-only keys: same file works on both */ }
    else fprintf(stderr, "[C0F] conf: unknown key '%s' ignored\n", k);
  }
  fclose(f); return 1;
}

/* a line of input with a time limit (seconds): 1 = got a line, 0 = no answer in time (a console key press starts the wait for Enter) */
static int read_line_to(char *out, size_t n, int sec) {
  out[0] = 0; HANDLE in = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0; int con = GetConsoleMode(in, &mode); DWORD end = GetTickCount() + (DWORD)sec * 1000;
  for (;;) {
    DWORD now = GetTickCount(); if ((int)(end - now) <= 0) return 0;
    DWORD w = WaitForSingleObject(in, (end - now) > 500 ? 500 : (end - now));
    if (w == WAIT_TIMEOUT) continue;
    if (w != WAIT_OBJECT_0) return 0;
    if (con) { INPUT_RECORD r; DWORD got = 0; if (!PeekConsoleInputW(in, &r, 1, &got) || !got) continue;
      if (r.EventType == KEY_EVENT && r.Event.KeyEvent.bKeyDown) { read_line_u(out, n); return 1; }
      ReadConsoleInputW(in, &r, 1, &got); continue; }
    read_line_u(out, n); return 1;
  }
}
static void ask_line(const char *prompt, char *out, size_t n) { printf("%s", prompt); fflush(stdout); read_line_u(out, n); }
/* 1 = yes. def = 1 or 0 is used for Enter, no input and (sec > 0) no answer in time */
static int ask_yn(const char *prompt, int def, int sec) {
  char in[64]; printf("%s", prompt); fflush(stdout);
  if (sec > 0) { if (!read_line_to(in, sizeof in, sec)) { printf("\n    (no answer: %s)\n", def ? "Y" : "N"); return def; } } else read_line_u(in, sizeof in);
  if (in[0] == 'y' || in[0] == 'Y') return 1;
  if (in[0] == 'n' || in[0] == 'N') return 0;
  return def;
}
static void ask_secret(const char *prompt, char *out, size_t n) {
  HANDLE in = GetStdHandle(STD_INPUT_HANDLE); DWORD mode = 0; int con = GetConsoleMode(in, &mode); printf("%s", prompt); fflush(stdout);
  if (con) SetConsoleMode(in, mode & ~ENABLE_ECHO_INPUT);
  read_line_u(out, n);
  if (con) { SetConsoleMode(in, mode); printf("\n"); }
}

/* ---------------------------------------------------------------- what is on this system (decides which questions appear) */
static int docker_present_w(void) { return exists("C:\\ProgramData\\Docker") || exists("C:\\ProgramData\\DockerDesktop") || exists("C:\\Program Files\\Docker") || exists("C:\\Windows\\System32\\docker.exe"); }
static int find_exe(const wchar_t *name, const char *hintbase, const wchar_t *hintpat, const wchar_t *sub, char *out, size_t n);
static int podman_exe(char *o, size_t n) { return find_exe(L"podman.exe", "C:\\Program Files\\RedHat", L"Podman", L".", o, n) || find_exe(L"podman.exe", "C:\\Program Files", L"Podman*", L".", o, n) || find_exe(L"podman.exe", "C:\\Users", L"*", L"AppData\\Local\\Programs\\Podman", o, n); }
static int podman_present_w(void) {   /* the program, or its data in a user profile */
  char o[PM]; if (podman_exe(o, sizeof o)) return 1;
  WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(L"C:\\Users\\*", &fd); int yes = 0; if (h == INVALID_HANDLE_VALUE) return 0;
  do { wchar_t t[PM]; if (fd.cFileName[0] == L'.') continue; _snwprintf(t, PM, L"C:\\Users\\%ls\\.local\\share\\containers\\podman", fd.cFileName); if (GetFileAttributesW(t) != INVALID_FILE_ATTRIBUTES) yes = 1; } while (!yes && FindNextFileW(h, &fd));
  FindClose(h); return yes; }
static int db_dir_has(const char *base, const wchar_t *pat) {
  wchar_t w[PM], wb[PM]; WIN32_FIND_DATAW fd; u2w(base, wb, PM); _snwprintf(w, PM, L"%ls\\%ls", wb, pat); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return 0; FindClose(h); return 1; }
static int db_present_w(int kind) { /* 1 = SQL Server, 2 = MySQL/MariaDB, 3 = PostgreSQL, 0 = any */
  if (IMG) return kind ? 0 : db_kind('S') || db_kind('L') || db_kind('Y') || db_kind('P') || db_kind('O') || db_kind('G');   /* files only: no login is asked */
  int ms = db_kind('S') || db_kind('L') || (exists("C:\\Program Files\\Microsoft SQL Server") && db_dir_has("C:\\Program Files\\Microsoft SQL Server", L"MSSQL*"));
  int my = db_kind('Y') || exists("C:\\ProgramData\\MySQL") || db_dir_has("C:\\Program Files", L"MariaDB*") || db_dir_has("C:\\Program Files", L"MySQL*");
  int pg = db_kind('P') || exists("C:\\Program Files\\PostgreSQL");
  int other = db_kind('O') || db_kind('G') || exists("C:\\Program Files\\MongoDB") || exists("C:\\app") || exists("C:\\oracle") || exists("C:\\data\\db");
  switch (kind) { case 1: return ms; case 2: return my; case 3: return pg; default: return ms || my || pg || other; }
}
static int find_exe(const wchar_t *name, const char *hintbase, const wchar_t *hintpat, const wchar_t *sub, char *out, size_t n) {
  wchar_t f[PM]; if (SearchPathW(NULL, name, NULL, PM, f, NULL)) { w2u(f, out, (int)n); return 1; }
  if (!hintbase) return 0;
  wchar_t w[PM], wb[PM]; WIN32_FIND_DATAW fd; u2w(hintbase, wb, PM); _snwprintf(w, PM, L"%ls\\%ls", wb, hintpat); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return 0;
  int found = 0; do { wchar_t t[PM]; _snwprintf(t, PM, L"%ls\\%ls\\%ls\\%ls", wb, fd.cFileName, sub, name); if (GetFileAttributesW(t) != INVALID_FILE_ATTRIBUTES) { w2u(t, out, (int)n); found = 1; } } while (FindNextFileW(h, &fd) && !found);
  FindClose(h); return found;
}

/* An unattended run has no one to type a login: it may be given as environment variables. They are taken into memory at the very start
   and removed from the environment, so they do not appear in the environment of the collector that is recorded as evidence. */
static void db_env_take(void) {
  const char *nm[3][2] = { { "C0F_MSSQL_USER", "C0F_MSSQL_PW" }, { "C0F_MYSQL_USER", "C0F_MYSQL_PW" }, { "C0F_PG_USER", "C0F_PG_PW" } };
  char *us[3] = { DB_MS_USER, DB_MY_USER, DB_PG_USER }, *pw[3] = { DB_MS_PW, DB_MY_PW, DB_PG_PW }; size_t un[3] = { sizeof DB_MS_USER, sizeof DB_MY_USER, sizeof DB_PG_USER }, pn[3] = { sizeof DB_MS_PW, sizeof DB_MY_PW, sizeof DB_PG_PW };
  for (int i = 0; i < 3; i++) { const char *e = getenv(nm[i][0]); if (!us[i][0] && e && *e) { snprintf(us[i], un[i], "%s", e); e = getenv(nm[i][1]); if (e) snprintf(pw[i], pn[i], "%s", e); }
    for (int j = 0; j < 2; j++) { wchar_t k[64]; u2w(nm[i][j], k, 64); SetEnvironmentVariableW(k, NULL); } }
}

/* ---------------------------------------------------------------- the questions (interactive run only) */
static void ask_all(void) {
  SYSTEMTIME t; GetLocalTime(&t); char st1[32], st2[48], in[PM];
  snprintf(st1, sizeof st1, "%04d%02d%02d-%02d%02d%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
  snprintf(st2, sizeof st2, "%04d-%02d-%02d %02d:%02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
  MEMORYSTATUSEX ms; memset(&ms, 0, sizeof ms); ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms); char rs[32]; human(ms.ullTotalPhys, rs, 32);
  printf("\n[C0F] QUESTIONS - press Enter after each answer. Enter alone takes the default shown.\n\n");
  if (IMG) printf(" 1. MEMORY DUMP: not asked, a disk image has no memory\n");
  else { printf(" 1. MEMORY DUMP\n    Installed memory (RAM): %s. A memory dump needs about the SAME amount (%s) of EXTRA free storage on the output drive,\n    and it is the slowest part (can take more than 30 minutes on a large server).\n"
         "    Press Enter = TAKE the memory dump.  Type N = skip it (everything else is still collected).\n", rs, rs);
  OPT_NORAM = !ask_yn("    Take the memory dump? [Y/N] (Enter = Y): ", 1, 0); }
  printf("\n 2. INCIDENT ID\n");
  for (;;) { snprintf(in, sizeof in, "    Incident ID (letters, digits . _ -  max 64), Enter = %s: ", st1); ask_line(in, in, sizeof in); if (!in[0]) { OPT_CASE_S[0] = 0; break; } if (case_ok(in)) { snprintf(OPT_CASE_S, sizeof OPT_CASE_S, "%s", in); break; } printf("    Only letters, digits, dot, underscore, dash (max 64). Try again.\n"); }
  printf(" 3. INCIDENT NAME\n"); snprintf(in, sizeof in, "    Incident name (free text), Enter = C0F for Windows on %s: ", st2); ask_line(in, in, sizeof in); snprintf(OPT_INC_S, sizeof OPT_INC_S, "%s", in);
  printf(" 4. COLLECTOR NAME\n"); ask_line("    Collector name, Enter = anonymous: ", in, sizeof in); snprintf(OPT_COL_S, sizeof OPT_COL_S, "%s", in);
  printf("\n 5. OUTPUT FOLDER\n"); char def[PM]; snprintf(def, sizeof def, "%s\\%s", KIT, HOST);
  for (;;) {
    printf("    By default C0F writes to the folder where it runs, named after this server: %s\n", def);
    if (ask_yn("    Continue with this output folder? [Y/N] (Enter = Y): ", 1, 0)) { OUT_ANSWER[0] = 0; break; }
    int done = 0; while (!done) { ask_line("    Type the new output folder path: ", in, sizeof in); if (!in[0]) { printf("    A path is needed.\n"); continue; }
      char q[PM + 64]; snprintf(q, sizeof q, "    Use '%s' as the output folder? [Y/N] (Enter = Y): ", in); if (ask_yn(q, 1, 0)) { snprintf(OUT_ANSWER, sizeof OUT_ANSWER, "%s", in); done = 2; } else done = 0; }
    if (done == 2) break;
  }
  char dkp[PM]; snprintf(dkp, sizeof dkp, "%s\\ProgramData\\Docker", DRV);
  if (IMG ? exists(dkp) : docker_present_w() || podman_present_w()) {
    printf("\n 6. CONTAINERS (Docker, Podman)\n    C0F always collects the container configuration (settings, container details and logs, image details and history, client config).\n"
           "    It can also take the container filesystems and the volume data. This is BIG (often many GB) and slow. Images are not saved.\n");
    OPT_CTRDATA = ask_yn("    Also collect the container filesystems and volume data? [Y/N] (Enter = N, no answer in 2 minutes = N): ", 0, 120);
  }
  if (db_present_w(0)) {
    printf("\n 7. DATABASE FORENSIC DATA\n    C0F always collects what needs no database login (configuration, error and audit logs, client files).\n"
           "    It can also collect forensic data: redo/undo logs, tempdb, transaction logs (.ldf) and audit files, main data files, backups, live sessions,\n"
           "    users and privileges. The live information needs a database login. C0F does NOT collect sensitive database values (table contents);\n"
           "    the login is used for read-only queries on sessions, accounts and settings, is typed here, is kept only in memory and is never written to a file or the log.\n");
    OPT_DBFOR = ask_yn("    Collect database forensic data? [Y/N] (Enter = N, no answer in 2 minutes = N): ", 0, 120);
    if (OPT_DBFOR) {
      if (db_present_w(1)) { ask_line("    SQL Server login user (Enter = skip the live queries for this engine): ", DB_MS_USER, sizeof DB_MS_USER); if (DB_MS_USER[0]) { snprintf(in, sizeof in, "    Password for %s (not shown): ", DB_MS_USER); ask_secret(in, DB_MS_PW, sizeof DB_MS_PW); } }
      if (db_present_w(2)) { ask_line("    MySQL/MariaDB login user (Enter = skip the live queries for this engine): ", DB_MY_USER, sizeof DB_MY_USER); if (DB_MY_USER[0]) { snprintf(in, sizeof in, "    Password for %s (not shown): ", DB_MY_USER); ask_secret(in, DB_MY_PW, sizeof DB_MY_PW); } }
      if (db_present_w(3)) { ask_line("    PostgreSQL login user (Enter = skip the live queries for this engine): ", DB_PG_USER, sizeof DB_PG_USER); if (DB_PG_USER[0]) { snprintf(in, sizeof in, "    Password for %s (not shown): ", DB_PG_USER); ask_secret(in, DB_PG_PW, sizeof DB_PG_PW); } }
    }
  }
  printf("\n");
}

/* ---------------------------------------------------------------- kit verify report (--verify) */
static void verify_report(FILE *f) {
  char u[48], l[64]; utc_now(u, sizeof u); local_now(l, sizeof l);
  fprintf(f, "C0F for Windows %s - kit verification report\r\nhostname      : %s\r\nip address    : %s\r\ndate and time : %s (local)   %s (UTC)\r\nos            : %s, version %s, %s\r\nkit folder    : %s\r\n\r\n", C0F_VERSION, HOST_RAW, HOSTIP, l, u, OSNAME, OSVER, ARCH, KIT);
  fprintf(f, "KIT INTEGRITY : %s\r\n\r\nfiles that did not match:\r\n%s\r\n", KITSTATE, KITDETAIL[0] ? KITDETAIL : "  none\r\n");
  fprintf(f, "RESULT: %s\r\n", KITOK ? "the kit check passed (see the line above for what was and was not checked)." : "the kit check FAILED. The integrity of the tools may be compromised, changed or tampered with. Download the kit again from the official C0F repository and verify it.");
}
static int do_verify_mode(void) {
  char p[PM]; const char *dirs[3]; char tmp[PM]; GetTempPathA(PM, tmp); dirs[0] = KIT; dirs[1] = tmp; dirs[2] = NULL; FILE *f = NULL;
  for (int i = 0; dirs[i]; i++) { snprintf(p, sizeof p, "%s%s%s", dirs[i], dirs[i][strlen(dirs[i]) - 1] == '\\' ? "" : "\\", "kit_verify_report.log"); f = fopen_u(p, L"wb"); if (f) break; }
  if (f) { verify_report(f); fclose(f); printf("[C0F] kit verification report written to %s (kit integrity: %s)\n", p, KITOK ? "passed" : "FAILED"); }
  else { printf("[C0F] could not write kit_verify_report.log; the report follows:\n"); verify_report(stdout); }
  return KITOK ? 0 : 1;
}

/* ---------------------------------------------------------------- time evidence, containers, databases */
static int file_has_lines(const char *p) { FILE *f = fopen_u(p, L"rb"); if (!f) return 0; int c = fgetc(f); fclose(f); return c != EOF; }
static void live_time(void) {
  char d[PM], o[PM], cmd[2 * PM]; DWORD rc; int n = 0; snprintf(d, sizeof d, "%s\\live\\time", WORK); dir_make(d);
  struct { const char *file, *cmd; } T[] = {
    { "w32tm-configuration.txt", "w32tm /query /configuration" }, { "w32tm-status.txt", "w32tm /query /status /verbose" }, { "w32tm-peers.txt", "w32tm /query /peers /verbose" }, { "w32tm-source.txt", "w32tm /query /source" },
    { "timezone.txt", "tzutil /g" }, { "w32time-service.txt", "sc qc w32time" }, { "w32time-registry.txt", "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\W32Time /s" },
    { "timezone-registry.txt", "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation /s" },
    { "events-system-time-changed.txt", "wevtutil qe System \"/q:*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=1)]]\" /f:text /c:5000 /rd:true" },
    { "events-security-4616.txt", "wevtutil qe Security \"/q:*[System[(EventID=4616)]]\" /f:text /c:5000 /rd:true" },
    { "events-time-service.txt", "wevtutil qe System \"/q:*[System[Provider[@Name='Microsoft-Windows-Time-Service']]]\" /f:text /c:5000 /rd:true" } };
  for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) { snprintf(o, sizeof o, "%s\\%s", d, T[i].file); snprintf(cmd, sizeof cmd, "%s", T[i].cmd); rc = 1; run(cmd, o, NULL, 120, &rc); if (file_has_lines(o)) n++; }
  /* third-party time products: services whose name or display name looks like a time-sync product (the process list and installed programs are collected elsewhere) */
  { char all[PM], hit[PM]; snprintf(all, sizeof all, "%s\\sc-all.txt", d); snprintf(hit, sizeof hit, "%s\\time-sync-services.txt", d); rc = 1; run("sc queryex type= service state= all", all, NULL, 120, &rc);
    FILE *f = fopen_u(all, L"rb"), *g = fopen_u(hit, L"wb"); char line[1024], keep[1024] = ""; int m = 0;
    static const char *pat[] = { "ntp", "chrony", "time", "ptp", "clock", "sync", "meinberg", "tardis", "greyware", "domain time", "symmetricom", "spectracom", "nettime", "dimension 4" };
    while (f && g && fgets(line, sizeof line, f)) {
      char low[1024]; snprintf(low, sizeof low, "%s", line);
      for (char *q = low; *q; q++) { if (*q >= 'A' && *q <= 'Z') *q = (char)(*q + 32); }
      if (!strstr(low, "service_name:") && !strstr(low, "display_name:")) continue;
      int match = 0;
      for (size_t k = 0; k < sizeof pat / sizeof pat[0]; k++) { if (strstr(low, pat[k])) match = 1; }
      if (strstr(low, "service_name:")) snprintf(keep, sizeof keep, "%s", line);
      if (match) {
        if (strstr(low, "display_name:")) fputs(keep, g);
        fputs(line, g); m++;
      }
    }
    if (f) fclose(f);
    if (g) fclose(g);
    if (m) n++;
  }
  char det[160]; snprintf(det, sizeof det, "%d of 12 time evidence files have content (w32tm, time zone, time-change events, third-party time services); the time service logs and product configuration are in the raw copy (RAW-TIME)", n);
  item("LIVE-TIME", "time evidence (w32tm, time zone, time-change events, time-sync products)", n ? "OK" : "EMPTY", det);
}
#define CTR_MAX 2000
static void dir_make_live(const char *n) { char p[PM]; snprintf(p, sizeof p, "%s\\live\\%s", WORK, n); dir_make(p); }
/* ---- containers: Docker and Podman. Only questions are asked: nothing is started. Container images are not saved (they can be pulled again by
 * their digest); their details and history are. Container file systems and volume data only when the question was answered Y. */
typedef struct { int files, ctr, img, exp, expbad, low, code; } ctrs;
static int id_ok(const char *s, int hex) { if (!*s) return 0; for (; *s; s++) if (!isalnum((unsigned char)*s) && (hex || !strchr("_.-", *s))) return 0; return 1; }
/* the lines of a list command, each once; "sha256:" is cut off */
static char **ctr_ids(const char *exe, const char *args, const char *file, int hex, int *n) {
  char cmd[2 * PM], id[300]; DWORD rc = 1; *n = 0; snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args); run(cmd, file, NULL, 60, &rc); char **v = (char **)calloc(CTR_MAX, sizeof *v); FILE *f = rc == 0 && v ? fopen_u(file, L"rb") : NULL;
  while (f && *n < CTR_MAX && fgets(id, sizeof id, f)) { trim_s(id); if (!strncmp(id, "sha256:", 7)) memmove(id, id + 7, strlen(id + 7) + 1); if (!id_ok(id, hex) || (hex && strlen(id) < 12)) continue; int dup = 0; for (int i = 0; i < *n; i++) if (!strcmp(v[i], id)) { dup = 1; break; } if (!dup && (v[*n] = _strdup(id)) != NULL) (*n)++; }
  if (f) fclose(f);
  return v; }
static void ids_free(char **v, int n) { if (!v) return; for (int i = 0; i < n; i++) free(v[i]); free(v); }
static void ctr_del(const char *p) { wchar_t w[PM]; u2wp(p, w, PM); DeleteFileW(w); }
static void ctr_engine(const char *exe, int podman, ctrs *r) {
  static const struct { const char *file, *args; int who; } T[] = { { "version.txt", "version", 0 }, { "info.txt", "info", 0 }, { "ps-a.txt", "ps -a --no-trunc --size", 0 }, { "images.txt", "images -a --digests --no-trunc", 0 }, { "networks.txt", "network ls --no-trunc", 0 }, { "volumes.txt", "volume ls", 0 }, { "system-df.txt", "system df -v", 0 },
    { "contexts.txt", "context ls", 1 }, { "machines.txt", "machine list", 2 }, { "connections.txt", "system connection list", 2 }, { "pods.txt", "pod ps --no-trunc", 2 } };
  char d[PM], o[PM], od[PM], ids[PM], cmd[2 * PM]; DWORD rc; int n; char **v; memset(r, 0, sizeof *r); snprintf(d, sizeof d, "%s\\live\\%s", WORK, podman ? "podman" : "docker"); dir_make(d);
  for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) { if (T[i].who && T[i].who != (podman ? 2 : 1)) continue;
    snprintf(o, sizeof o, "%s\\%s", d, T[i].file); snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, T[i].args); rc = 1; run(cmd, o, NULL, 120, &rc); if (rc == 0 && file_has_lines(o)) r->files++; if (i == 2) r->code = (int)rc; if (STOP) return; }
  /* every container: details and log */
  snprintf(od, sizeof od, "%s\\inspect", d); dir_make(od); snprintf(ids, sizeof ids, "%s\\ids-containers.txt", d); char **cv = ctr_ids(exe, "ps -a -q --no-trunc", ids, 1, &n); int nc = n;
  for (int i = 0; i < nc && !STOP; i++) { snprintf(o, sizeof o, "%s\\%.12s.json", od, cv[i]); snprintf(cmd, sizeof cmd, "\"%s\" inspect %s", exe, cv[i]); rc = 1; run(cmd, o, NULL, 60, &rc); if (rc == 0) r->ctr++;
    snprintf(o, sizeof o, "%s\\%.12s.log", od, cv[i]); snprintf(cmd, sizeof cmd, "\"%s\" logs --timestamps %s", exe, cv[i]); rc = 1; run(cmd, o, NULL, 120, &rc);
    snprintf(o, sizeof o, "%s\\%.12s-changes.txt", od, cv[i]); snprintf(cmd, sizeof cmd, "\"%s\" diff %s", exe, cv[i]); rc = 1; run(cmd, o, NULL, 120, &rc); if (rc != 0) ctr_del(o); }
  /* every image: details (digests, entry point, environment) and the commands that built it */
  snprintf(od, sizeof od, "%s\\images", d); dir_make(od); snprintf(ids, sizeof ids, "%s\\ids-images.txt", d); v = ctr_ids(exe, "images -a -q --no-trunc", ids, 1, &n);
  for (int i = 0; i < n && !STOP; i++) { snprintf(o, sizeof o, "%s\\%.12s.json", od, v[i]); snprintf(cmd, sizeof cmd, "\"%s\" image inspect %s", exe, v[i]); rc = 1; run(cmd, o, NULL, 60, &rc); if (rc == 0) r->img++;
    snprintf(o, sizeof o, "%s\\%.12s-history.txt", od, v[i]); snprintf(cmd, sizeof cmd, "\"%s\" history --no-trunc %s", exe, v[i]); rc = 1; run(cmd, o, NULL, 60, &rc); }
  ids_free(v, n);
  /* networks and volumes by name */
  static const struct { const char *list, *verb, *dir; } N[] = { { "network ls -q", "network inspect", "networks" }, { "volume ls -q", "volume inspect", "volumes" } };
  for (int k = 0; k < 2; k++) { snprintf(od, sizeof od, "%s\\%s", d, N[k].dir); dir_make(od); snprintf(ids, sizeof ids, "%s\\ids-%s.txt", d, N[k].dir); v = ctr_ids(exe, N[k].list, ids, 0, &n);
    for (int i = 0; i < n && !STOP; i++) { if (v[i][0] == '-' || v[i][0] == '.') continue; snprintf(o, sizeof o, "%s\\%.80s.json", od, v[i]); snprintf(cmd, sizeof cmd, "\"%s\" %s %s", exe, N[k].verb, v[i]); rc = 1; run(cmd, o, NULL, 60, &rc); }
    ids_free(v, n); }
  if (OPT_CTRDATA && !(r->low = space_low(0))) {                      /* big and slow */
    char sd[PM]; snprintf(sd, sizeof sd, "%s\\raw\\containers", WORK); dir_make(sd);
    for (int i = 0; i < nc && !STOP; i++) { snprintf(o, sizeof o, "%s\\%scontainer-%.12s.tar", sd, podman ? "podman-" : "", cv[i]); snprintf(cmd, sizeof cmd, "\"%s\" export -o \"%s\" %s", exe, o, cv[i]); rc = 1; RUN_GUARD = 1; int gr = run(cmd, NULL, NULL, 4 * 3600, &rc); RUN_GUARD = 0;
      if (gr == 2) { ctr_del(o); r->low = 1; break; } if (gr == 0 && rc == 0) r->exp++; else { r->expbad++; ctr_del(o); } } }
  ids_free(cv, nc); }
/* the disk files of the Podman machine (a small Linux system that holds the images and containers): listed, not copied */
static int podman_disks(const char *dir, int depth, FILE **f) {
  char p[PM]; wchar_t w[PM]; WIN32_FIND_DATAW fd; int n = 0; snprintf(p, sizeof p, "%s\\*", dir); u2wp(p, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return 0;
  do { char nm[800]; w2u(fd.cFileName, nm, sizeof nm); if (!strcmp(nm, ".") || !strcmp(nm, "..") || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue; snprintf(p, sizeof p, "%s\\%s", dir, nm); size_t l = strlen(nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (depth) n += podman_disks(p, depth - 1, f); } else if (l > 5 && (!_stricmp(nm + l - 5, ".vhdx") || (l > 7 && !_stricmp(nm + l - 7, ".tar.xz")))) { char t[48]; ft_str(&fd.ftLastWriteTime, t, sizeof t); if (!*f) { dir_make_live("podman"); *f = csvopen("podman\\machine-disks.csv", "path,bytes,modified_utc"); } if (*f) { csvq(*f, p); fprintf(*f, ",%llu,%s\n", ((unsigned long long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow, t); n++; } } } while (FindNextFileW(h, &fd));
  FindClose(h); return n; }
/* docker.exe and podman.exe run with the rights of C0F (administrator). In Program Files only an administrator can change them. A program in any other folder
 * (installed for one user) could have been replaced, or have a harmful DLL beside it: it is started only as a copy in the C0F folder, and only when its signature is
 * valid. 0 = start it where it is, 1 = exe is now the copy (to delete), -1 = not started */
static char RUNCP[PM], RUNCP_SG[300]; static int RUNCP_OK;
static DWORD cpg_job(void) { char st[80]; const char *k; HANDLE h = open_ro(RUNCP); RUNCP_OK = 0; if (h == INVALID_HANDLE_VALUE) return 0; sig_check(h, RUNCP, st, sizeof st, RUNCP_SG, sizeof RUNCP_SG, &k); CloseHandle(h); RUNCP_OK = !strcmp(st, "valid"); return 0; }
static int ctr_prog(char *exe, int podman, char *note, size_t nn) {
  const char *q = exe[0] && exe[1] == ':' ? exe + 2 : ""; note[0] = 0;
  if (toupper((unsigned char)exe[0]) == toupper((unsigned char)DRV[0]) && (!_strnicmp(q, "\\Program Files\\", 15) || !_strnicmp(q, "\\Program Files (x86)\\", 21) || !_strnicmp(q, "\\Windows\\System32\\", 18))) return 0;
  const char *nm = podman ? "podman" : "docker"; wchar_t s[PM], t[PM]; dir_make_live(nm); snprintf(RUNCP, sizeof RUNCP, "%s\\live\\%s\\%s.exe", WORK, nm, nm); RUNCP_OK = 0; RUNCP_SG[0] = 0; u2wp(exe, s, PM); u2wp(RUNCP, t, PM);
  if (!CopyFileW(s, t, FALSE)) { snprintf(note, nn, "%.200s is outside Program Files and could not be copied for a check: not started", exe); return -1; }
  if (vis_run(cpg_job, 60) != 0 || !RUNCP_OK) { ctr_del(RUNCP); snprintf(note, nn, "%.200s is outside Program Files and has no valid signature: not started", exe); return -1; }
  snprintf(note, nn, "started from a checked copy of %.200s (signed by %.80s)", exe, RUNCP_SG); snprintf(exe, PM, "%s", RUNCP); return 1; }
static int docker_exe(char *o, size_t n) { return find_exe(L"docker.exe", "C:\\Program Files\\Docker", L"Docker", L"resources\\bin", o, n) || find_exe(L"docker.exe", "C:\\Program Files", L"Docker", L".", o, n); }
static void live_containers(void) {
  const char *what = "Docker and Podman state (version, containers, images, networks, volumes)"; char dk[PM], pm[PM], det[900] = ""; ctrs r; size_t L = 0; int st = 0 /* 1 answered, 2 problem */, hd = docker_exe(dk, sizeof dk), hp = podman_exe(pm, sizeof pm); FILE *pf = NULL; int np = 0;
  for (int i = 0; i < NPROF; i++) { char p[PM]; snprintf(p, sizeof p, "%s\\.local\\share\\containers\\podman\\machine", PROF[i]); np += podman_disks(p, 5, &pf); snprintf(p, sizeof p, "%s\\AppData\\Local\\containers\\podman\\machine", PROF[i]); np += podman_disks(p, 5, &pf); }
  if (pf) fclose(pf);
  if (!hd && !hp) { item("LIVE-CTR", what, "NOT_FOUND", docker_present_w() || podman_present_w() ? "docker.exe and podman.exe not found, but their folders exist on this system: see RAW-DOCKER" : "no Docker and no Podman on this system"); return; }
  for (int k = 0; k < 2 && !STOP; k++) { if (!(k ? hp : hd)) continue;
    const char *nm = k ? "Podman" : "Docker"; char *ex = k ? pm : dk, note[420]; int cp = ctr_prog(ex, k, note, sizeof note);
    if (cp < 0) { st |= 2; L += (size_t)snprintf(det + L, sizeof det - L, "%s%s: %s", L ? "; " : "", nm, note); if (L >= sizeof det) L = sizeof det - 1; continue; }
    ctr_engine(ex, k, &r); if (cp) ctr_del(ex);
    if (r.code) L += (size_t)snprintf(det + L, sizeof det - L, "%s%s: installed, but its service did not answer (not running, or it belongs to another user); %d state files", L ? "; " : "", nm, r.files);
    else { st |= 1; L += (size_t)snprintf(det + L, sizeof det - L, "%s%s: %d state files, %d containers and %d images inspected", L ? "; " : "", nm, r.files, r.ctr, r.img);
      if (OPT_CTRDATA && L < sizeof det) L += (size_t)snprintf(det + L, sizeof det - L, ", %d container filesystems exported", r.exp); }
    if (r.expbad && L < sizeof det) { int w = !k && exists("C:\\ProgramData\\Docker\\windowsfilter"); if (!w) st |= 2; L += (size_t)snprintf(det + L, sizeof det - L, ", %d not exported%s", r.expbad, w ? " (Docker cannot export Windows containers: their writable layer sandbox.vhdx is copied by RAW-CTRVOL)" : ""); }
    if (cp && L < sizeof det) L += (size_t)snprintf(det + L, sizeof det - L, ", %s", note);
    if (r.low && L < sizeof det) { st |= 2; L += (size_t)snprintf(det + L, sizeof det - L, ", NO_SPACE: filesystems not complete"); }
    if (L >= sizeof det) L = sizeof det - 1; }
  if (np && L + 90 < sizeof det) L += (size_t)snprintf(det + L, sizeof det - L, "; %d Podman machine disk file(s) listed in machine-disks.csv, not copied", np);
  if (L + 90 < sizeof det) snprintf(det + L, sizeof det - L, "; images are not saved%s", OPT_CTRDATA ? "" : "; filesystems and volume data skipped by your answer");
  item("LIVE-CTR", what, st & 2 ? "PARTIAL" : st & 1 ? "OK" : "EMPTY", det);
}
static void db_query(const char *label, const char *exe, const char *args, const char *envk, const char *envv, const char *outname, int *ok) {
  char o[PM], cmd[2 * PM]; DWORD rc = 1; snprintf(o, sizeof o, "%s\\live\\db\\%s", WORK, outname); snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
  if (envk) { wchar_t k[64], v[512]; u2w(envk, k, 64); u2w(envv, v, 512); SetEnvironmentVariableW(k, v); }
  run(cmd, o, NULL, 300, &rc);
  if (envk) { wchar_t k[64]; u2w(envk, k, 64); SetEnvironmentVariableW(k, NULL); }
  if (file_has_lines(o) && rc == 0) { (*ok)++; say("database live queries: %s ok", label); } else say("database live queries: %s did not work (login or query problem, exit %lu)", label, (unsigned long)rc);
}
static const char *MY_STMT[] = { "SELECT NOW(), @@hostname, VERSION()", "SHOW FULL PROCESSLIST", "SELECT user,host FROM mysql.user",
  "SELECT user,host,plugin,account_locked,password_expired,password_last_changed FROM mysql.user", "SELECT user,host,plugin,is_role,password_expired FROM mysql.user",
  "SELECT * FROM information_schema.user_privileges", "SELECT * FROM information_schema.schema_privileges", "SHOW GLOBAL VARIABLES", "SHOW GLOBAL STATUS", "SHOW BINARY LOGS",
  "SELECT * FROM information_schema.triggers WHERE trigger_schema NOT IN ('mysql','sys','information_schema','performance_schema')", "SELECT * FROM information_schema.events" };
/* one connection per statement: a statement that this server version rejects must not stop the others */
static void db_query_my(const char *exe, const char *user, const char *pw, const char *outname, int *ok) {
  char o[PM], t[PM], cmd[4 * PM]; DWORD rc; int good = 0, nst = (int)(sizeof MY_STMT / sizeof MY_STMT[0]); snprintf(o, sizeof o, "%s\\live\\db\\%s", WORK, outname);
  char port[24] = ""; if (MY_PORT > 0) snprintf(port, sizeof port, "--port=%d ", MY_PORT);
  { wchar_t k[64], v[512]; u2w("MYSQL_PWD", k, 64); u2w(pw, v, 512); SetEnvironmentVariableW(k, v); }
  FILE *out = fopen_u(o, L"wb");
  for (int i = 0; i < nst && out; i++) { snprintf(t, sizeof t, "%s.part", o); snprintf(cmd, sizeof cmd, "\"%s\" -u \"%s\" %s--batch --connect-timeout=15 -e \"%s\"", exe, user, port, MY_STMT[i]); rc = 1; run(cmd, t, NULL, 300, &rc);
    fprintf(out, "\r\n-- %s\r\n", MY_STMT[i]); FILE *p = fopen_u(t, L"rb"); if (p) { char b[4096]; size_t n; while ((n = fread(b, 1, sizeof b, p)) > 0) fwrite(b, 1, n, out); fclose(p); }
    if (rc == 0) good++; else fprintf(out, "FAILED (exit %lu): %s\r\n", (unsigned long)rc, MY_STMT[i]); wchar_t wt[PM]; u2w(t, wt, PM); DeleteFileW(wt); }
  if (out) fclose(out);
  { wchar_t k[64]; u2w("MYSQL_PWD", k, 64); SetEnvironmentVariableW(k, NULL); }
  if (good > 0) { (*ok)++; say("database live queries: MySQL/MariaDB ok (%d of %d statements answered)", good, nst); } else say("database live queries: MySQL/MariaDB did not work (login or query problem)");
}
static int exe_in(const char *dir, const char *name, char *out, size_t n) { if (!dir[0]) return 0; snprintf(out, n, "%s\\%s", dir, name); return exists(out); }   /* next to the server program of the installed service */
static int find_my_client(char *exe, size_t n) {
  return exe_in(MY_BIN, "mysql.exe", exe, n) || exe_in(MY_BIN, "mariadb.exe", exe, n) || find_exe(L"mysql.exe", "C:\\Program Files\\MySQL", L"MySQL Server*", L"bin", exe, n) || find_exe(L"mariadb.exe", "C:\\Program Files", L"MariaDB*", L"bin", exe, n) ||
         find_exe(L"mysql.exe", "C:\\Program Files", L"MariaDB*", L"bin", exe, n);
}
static int sql_instances(char out[][128], int max) {   /* names of the installed SQL Server instances, from the registry */
  HKEY k; int n = 0; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Microsoft SQL Server\\Instance Names\\SQL", 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 0;
  for (DWORD i = 0; n < max; i++) { wchar_t nm[128]; DWORD l = 128; if (RegEnumValueW(k, i, nm, &l, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break; w2u(nm, out[n], 128);
    int bad = !out[n][0]; for (char *c = out[n]; *c; c++) if (!isalnum((unsigned char)*c) && *c != '_' && *c != '$' && *c != '#') bad = 1; if (!bad) n++; }
  RegCloseKey(k); return n;
}
static void live_db(void) {
  if (!OPT_DBFOR) { item("LIVE-DB", "database live queries (sessions, accounts, privileges)", "SKIPPED", "not collected: answer N (default) to the database question"); return; }
  char d[PM]; snprintf(d, sizeof d, "%s\\live\\db", WORK); dir_make(d); int ok = 0, tried = 0, nocl = 0; char exe[PM], args[PM * 2];
  if (DB_MS_USER[0] && find_exe(L"sqlcmd.exe", "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC", L"*", L"Tools\\Binn", exe, sizeof exe)) {
    char inst[16][128]; int ni = sql_instances(inst, 16); if (!ni) { snprintf(inst[0], sizeof inst[0], "MSSQLSERVER"); ni = 1; }
    for (int i = 0; i < ni; i++) { char srv[160], outn[180], lab[180]; int def = !_stricmp(inst[i], "MSSQLSERVER"); tried++;   /* every instance: SQL Server Express is a named instance */
      if (def) { snprintf(srv, sizeof srv, "localhost"); snprintf(outn, sizeof outn, "sqlserver-live.txt"); } else { snprintf(srv, sizeof srv, "localhost\\%s", inst[i]); snprintf(outn, sizeof outn, "sqlserver-live-%s.txt", inst[i]); }
      snprintf(lab, sizeof lab, "SQL Server instance %s", inst[i]);
      snprintf(args, sizeof args, "-S \"%s\" -U \"%s\" -b -W -s \",\" -Q \"SET NOCOUNT ON; SELECT @@SERVERNAME,@@VERSION,GETDATE(); SELECT session_id,login_name,original_login_name,host_name,program_name,client_interface_name,status,login_time,last_request_start_time FROM sys.dm_exec_sessions; SELECT session_id,client_net_address,local_net_address,auth_scheme,connect_time FROM sys.dm_exec_connections; SELECT name,type_desc,is_disabled,create_date,modify_date,default_database_name FROM sys.server_principals; SELECT * FROM sys.server_role_members; SELECT name,value_in_use FROM sys.configurations; SELECT name,is_disabled FROM sys.server_triggers; SELECT * FROM sys.server_audits; SELECT DB_NAME(database_id),type_desc,physical_name,size FROM sys.master_files; SELECT name,enabled,date_created,date_modified FROM msdb.dbo.sysjobs\"", srv, DB_MS_USER);
      db_query(lab, exe, args, "SQLCMDPASSWORD", DB_MS_PW, outn, &ok); } }
  else if (DB_MS_USER[0]) { nocl++; say("database live queries: SQL Server login given, but no client program (sqlcmd) was found on this system"); }
  if (DB_MY_USER[0] && find_my_client(exe, sizeof exe)) { tried++; db_query_my(exe, DB_MY_USER, DB_MY_PW, "mysql-live.txt", &ok); }
  else if (DB_MY_USER[0]) { nocl++; say("database live queries: MySQL/MariaDB login given, but no client program (mysql, mariadb) was found on this system"); }
  if (DB_PG_USER[0] && (exe_in(PG_BIN, "psql.exe", exe, sizeof exe) || find_exe(L"psql.exe", "C:\\Program Files\\PostgreSQL", L"*", L"bin", exe, sizeof exe))) { tried++;
    snprintf(args, sizeof args, "-X -h 127.0.0.1 -p %d -U \"%s\" -d postgres -A -F , -c \"SELECT now(), version();\" -c \"SELECT pid,usename,datname,client_addr,application_name,backend_start,xact_start,query_start,state,left(query,300) AS query FROM pg_stat_activity;\" -c \"SELECT rolname,rolsuper,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolvaliduntil FROM pg_roles;\" -c \"SELECT name,setting FROM pg_settings;\" -c \"SELECT * FROM pg_hba_file_rules;\"", PG_PORT > 0 ? PG_PORT : 5432, DB_PG_USER);
    db_query("PostgreSQL", exe, args, "PGPASSWORD", DB_PG_PW, "postgres-live.txt", &ok); }
  else if (DB_PG_USER[0]) { nocl++; say("database live queries: PostgreSQL login given, but no client program (psql) was found on this system"); }
  memset(DB_MS_PW, 0, sizeof DB_MS_PW); memset(DB_MY_PW, 0, sizeof DB_MY_PW); memset(DB_PG_PW, 0, sizeof DB_PG_PW);
  if (!tried && nocl) item("LIVE-DB", "database live queries (sessions, accounts, privileges)", "NOT_FOUND", "a login was given, but no client program (sqlcmd, mysql, psql) was found on this system");
  else if (!tried) item("LIVE-DB", "database live queries (sessions, accounts, privileges)", "SKIPPED", "no login given");
  else { char det[200], nc[60] = ""; if (nocl) snprintf(nc, sizeof nc, "; %d more without a client program", nocl); snprintf(det, sizeof det, "%d of %d engines answered%s; no table contents, no password hashes", ok, tried, nc); item("LIVE-DB", "database live queries (sessions, accounts, privileges)", ok == tried && !nocl ? "OK" : ok ? "PARTIAL" : "FAILED", det); }
}
