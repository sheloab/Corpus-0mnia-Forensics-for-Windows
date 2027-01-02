/* dbloc.inc - finds the databases of this system, wherever the administrator installed them (any drive, any folder name).
 * Sources: installed services (program path and options), the registry, the configuration files of the databases, and a look at the
 * folders of every fixed drive for files that only a database has (ibdata1, PG_VERSION, WiredTiger, *.mdf, spfile*.ora, control files ...).
 * Folder names are never used as proof. Nothing is written here; only names are read. */
typedef struct { char path[PM]; char kind; int rec; const char *src; } dbroot;   /* kind: S SQL Server, L SQL Server logs, Y MySQL/MariaDB, P PostgreSQL, G MongoDB, O Oracle */
static dbroot DBR[512]; static int NDBR; static char MY_BIN[PM], PG_BIN[PM], DB_FOLDERS[4096]; static int MY_PORT, PG_PORT;
static void lowerc_db(char *s) { for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s = (char)(*s + 32); }
static unsigned char *small_file_db(const char *path, uint32_t *len) {   /* up to 4 MB */
  FILE *f = fopen_u(path, L"rb"); if (!f) return NULL; unsigned char *b = (unsigned char *)malloc(4u << 20); if (!b) { fclose(f); return NULL; } *len = (uint32_t)fread(b, 1, 4u << 20, f); fclose(f); return b; }
static int glob_ci(const wchar_t *p, const wchar_t *s) {            /* * and ? wildcards, case-insensitive */
  const wchar_t *star = NULL, *back = NULL;
  while (*s) { if (*p == L'*') { star = p++; back = s; } else if (*p == L'?' || towlower(*p) == towlower(*s)) { p++; s++; } else if (star) { p = star + 1; s = ++back; } else return 0; }
  while (*p == L'*') p++;
  return !*p; }
static int is_dir_u(const char *p) { wchar_t w[PM]; u2w(p, w, PM); DWORD a = GetFileAttributesW(w); return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
static void dbr_add(const char *path, char kind, int rec, const char *src) {
  char p[PM]; snprintf(p, sizeof p, "%s", path); for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
  size_t l = strlen(p); while (l > 3 && p[l - 1] == '\\') p[--l] = 0;
  if (l < 3 || !isalpha((unsigned char)p[0]) || p[1] != ':' || p[2] != '\\' || !is_dir_u(p)) return;
  if (l == 3) rec = 0;                                               /* a drive root is never walked as a whole */
  for (int i = 0; i < NDBR; i++) { if (DBR[i].kind != kind) continue; size_t n = strlen(DBR[i].path);
    if (!_stricmp(DBR[i].path, p)) { if (rec) DBR[i].rec = 1; return; }
    if (DBR[i].rec && !_strnicmp(DBR[i].path, p, n) && p[n] == '\\') return; }
  if (NDBR < (int)(sizeof DBR / sizeof DBR[0])) { snprintf(DBR[NDBR].path, PM, "%s", p); DBR[NDBR].kind = kind; DBR[NDBR].rec = rec; DBR[NDBR].src = src; NDBR++; } }
static void dbr_parent(const char *file, char kind, int rec, const char *src) { char p[PM]; snprintf(p, sizeof p, "%s", file); for (char *q = p; *q; q++) if (*q == '/') *q = '\\'; char *b = strrchr(p, '\\'); if (!b) return; if (b == p + 2) b[1] = 0; else *b = 0; dbr_add(p, kind, rec, src); }
static int reg_str(const char *sub, const char *name, char *out, size_t n) {
  wchar_t ws[600], wn[128], v[2048], x[2048]; DWORD t = 0, l = sizeof v - 4; HKEY k; out[0] = 0; u2w(sub, ws, 600); u2w(name, wn, 128); memset(v, 0, sizeof v);
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ws, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 0;
  LONG r = RegQueryValueExW(k, wn, NULL, &t, (BYTE *)v, &l); RegCloseKey(k); if (r != ERROR_SUCCESS || (t != REG_SZ && t != REG_EXPAND_SZ)) return 0;
  if (t == REG_EXPAND_SZ && ExpandEnvironmentStringsW(v, x, 2048)) w2u(x, out, (int)n); else w2u(v, out, (int)n);
  return out[0] != 0; }
/* value of an option in a service command line: --key=value, --key value, "--key=value with spaces", --key="value with spaces" */
static int cl_opt(const char *cl, const char *key, char *out, size_t n) {
  out[0] = 0; size_t kl = strlen(key);
  for (const char *p = cl; (p = strstr(p, key)) != NULL; p += kl) {
    if (p > cl && p[-1] != ' ' && p[-1] != '"') continue;
    const char *v = p + kl; char stop = ' '; if (p > cl && p[-1] == '"' && *v == '=') stop = '"';
    if (*v == '=') v++; else if (*v == ' ' || *v == '"') { if (*v == '"') v++; while (*v == ' ') v++; } else continue;
    if (*v == '"') { stop = '"'; v++; }
    size_t i = 0; while (v[i] && v[i] != stop && i + 1 < n) { out[i] = v[i]; i++; } out[i] = 0; return i > 0; }
  return 0; }
static void cl_exe(const char *cl, char *out, size_t n) {           /* the program path at the start of a service command line */
  const char *v = cl; char stop = ' '; if (*v == '"') { v++; stop = '"'; }
  const char *x = NULL; if (stop == ' ') { char lo[2 * PM]; snprintf(lo, sizeof lo, "%s", cl); lowerc_db(lo); char *e = strstr(lo, ".exe"); if (e) x = cl + (e - lo) + 4; }
  size_t i = 0; while (v[i] && (x ? v + i < x : v[i] != stop) && i + 1 < n) { out[i] = v[i]; i++; } out[i] = 0; }
static int conf_val(const char *file, const char *key, char sep, char *out, size_t n) {   /* key = value  /  key: value ; quotes and trailing comments removed */
  FILE *f = fopen_u(file, L"rb"); char l[2048]; int hit = 0; size_t kl = strlen(key); if (!f) return 0;
  while (fgets(l, sizeof l, f)) { char *p = l; while (*p == ' ' || *p == '\t') p++; size_t i = 0; for (; i < kl; i++) { char a = p[i], b = key[i]; if (a == '-') a = '_'; if (b == '-') b = '_'; if (tolower((unsigned char)a) != tolower((unsigned char)b)) break; }
    if (i < kl) continue;
    p += kl; while (*p == ' ' || *p == '\t') p++;
    if (*p != sep) continue;
    p++; while (*p == ' ' || *p == '\t') p++; char q = (*p == '"' || *p == '\'') ? *p++ : 0; size_t o = 0; while (*p && *p != '\r' && *p != '\n' && (q ? *p != q : *p != '#') && o + 1 < n) out[o++] = *p++;
    while (o && (out[o - 1] == ' ' || out[o - 1] == '\t')) o--;
    out[o] = 0; hit = o > 0; }                                       /* the last one wins, as in the databases themselves */
  fclose(f); return hit; }
static void my_conf(const char *ini) {
  static const char *ks[] = { "innodb_data_home_dir", "innodb_log_group_home_dir", "innodb_undo_directory", "tmpdir" }; char v[PM]; if (!exists(ini)) return;
  dbr_parent(ini, 'I', 0, "MySQL/MariaDB configuration file"); if (conf_val(ini, "datadir", '=', v, sizeof v)) dbr_add(v, 'Y', 1, "MySQL/MariaDB datadir setting");
  for (int i = 0; i < 3; i++) if (conf_val(ini, ks[i], '=', v, sizeof v)) dbr_add(v, 'Y', 1, "MySQL/MariaDB InnoDB folder setting");
  if (conf_val(ini, "port", '=', v, sizeof v)) MY_PORT = atoi(v);
  if (conf_val(ini, "log_bin", '=', v, sizeof v) && v[1] == ':') dbr_parent(v, 'Y', 0, "MySQL/MariaDB binary log setting");
  if (conf_val(ini, "log_error", '=', v, sizeof v) && v[1] == ':') dbr_parent(v, 'I', 0, "MySQL/MariaDB error log setting"); }
static void ora_strings(const char *file) {                          /* X:\... paths inside an Oracle parameter file (spfile = binary with text) */
  uint32_t n = 0; unsigned char *b = small_file_db(file, &n); if (!b) return;
  for (uint32_t i = 0; i + 4 < n; i++) if (isalpha(b[i]) && b[i + 1] == ':' && b[i + 2] == '\\' && (i == 0 || !isalnum(b[i - 1]))) {
    char p[PM]; size_t o = 0; while (i + o < n && o + 1 < sizeof p && b[i + o] >= 0x20 && b[i + o] < 0x7f && b[i + o] != '\'' && b[i + o] != '"' && b[i + o] != ',' && b[i + o] != ')') { p[o] = (char)b[i + o]; o++; }
    while (o && p[o - 1] == ' ') o--;
    p[o] = 0; if (o > 3) { if (is_dir_u(p)) dbr_add(p, 'O', 1, "Oracle parameter file"); else dbr_parent(p, 'O', 0, "Oracle parameter file"); } i += (uint32_t)o; }
  free(b); }
static void ora_home(const char *home) {
  char d[PM], f[PM], pat[PM]; if (!is_dir_u(home)) return;
  static const char *subs[] = { "database", "dbs" }; snprintf(d, sizeof d, "%s\\network\\admin", home); dbr_add(d, 'O', 1, "Oracle home"); snprintf(d, sizeof d, "%s\\rdbms\\audit", home); dbr_add(d, 'O', 1, "Oracle home"); snprintf(d, sizeof d, "%s\\admin", home); dbr_add(d, 'O', 1, "Oracle home");
  for (int s = 0; s < 2; s++) { snprintf(d, sizeof d, "%s\\%s", home, subs[s]); dbr_add(d, 'O', 0, "Oracle home"); snprintf(pat, sizeof pat, "%s\\*.ora", d); wchar_t w[PM]; WIN32_FIND_DATAW fd; u2w(pat, w, PM); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) continue;
    do { char nm[PM]; w2u(fd.cFileName, nm, sizeof nm); if (!_strnicmp(nm, "spfile", 6) || !_strnicmp(nm, "init", 4)) { snprintf(f, sizeof f, "%s\\%s", d, nm); ora_strings(f); } } while (FindNextFileW(h, &fd)); FindClose(h); } }
static void dbf_services(void) {
  HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &k) != ERROR_SUCCESS) return;
  for (DWORD i = 0;; i++) { wchar_t nm[300]; DWORD l = 300; LONG r = RegEnumKeyExW(k, i, nm, &l, NULL, NULL, NULL, NULL); if (r == ERROR_NO_MORE_ITEMS) break; if (r != ERROR_SUCCESS) continue;
    char n[600], sub[700], cl[2 * PM], lo[2 * PM], exe[PM], bin[PM], v[PM]; w2u(nm, n, sizeof n); snprintf(sub, sizeof sub, "SYSTEM\\CurrentControlSet\\Services\\%s", n); if (!reg_str(sub, "ImagePath", cl, sizeof cl)) continue;
    snprintf(lo, sizeof lo, "%s", cl); lowerc_db(lo); int my = strstr(lo, "mysqld") || strstr(lo, "mariadbd"), pg = strstr(lo, "pg_ctl") || strstr(lo, "postgres.exe"), mo = strstr(lo, "mongod.exe") != NULL, ora = strstr(lo, "\\oracle.exe") != NULL; if (!my && !pg && !mo && !ora) continue;
    cl_exe(cl, exe, sizeof exe); snprintf(bin, sizeof bin, "%s", exe); char *b = strrchr(bin, '\\'); if (b) *b = 0;
    if (my) { snprintf(MY_BIN, sizeof MY_BIN, "%s", bin); if (cl_opt(cl, "--defaults-file", v, sizeof v) || cl_opt(cl, "--defaults-extra-file", v, sizeof v)) my_conf(v); if (cl_opt(cl, "--datadir", v, sizeof v)) dbr_add(v, 'Y', 1, "MySQL/MariaDB service option");
      snprintf(v, sizeof v, "%s\\..\\my.ini", bin); char full[PM]; wchar_t wv[PM], wf[PM]; u2w(v, wv, PM); if (GetFullPathNameW(wv, PM, wf, NULL)) { w2u(wf, full, sizeof full); my_conf(full); b = strrchr(full, '\\'); if (b) { snprintf(b, sizeof full - (size_t)(b - full), "\\data"); dbr_add(full, 'Y', 1, "MySQL/MariaDB program folder"); } } }
    if (pg) { snprintf(PG_BIN, sizeof PG_BIN, "%s", bin); if (cl_opt(cl, "-D", v, sizeof v)) { dbr_add(v, 'P', 1, "PostgreSQL service option"); char c[PM]; snprintf(c, sizeof c, "%s\\postgresql.conf", v); char pv[64]; if (conf_val(c, "port", '=', pv, sizeof pv)) PG_PORT = atoi(pv); } }
    if (mo) { if (cl_opt(cl, "--dbpath", v, sizeof v)) dbr_add(v, 'G', 1, "MongoDB service option"); if (cl_opt(cl, "--logpath", v, sizeof v)) dbr_parent(v, 'g', 0, "MongoDB service option"); if (cl_opt(cl, "--config", v, sizeof v) || cl_opt(cl, "-f", v, sizeof v)) { char c[PM]; dbr_parent(v, 'g', 0, "MongoDB configuration file"); if (conf_val(v, "dbPath", ':', c, sizeof c)) dbr_add(c, 'G', 1, "MongoDB configuration file"); if (conf_val(v, "path", ':', c, sizeof c)) dbr_parent(c, 'g', 0, "MongoDB configuration file"); } }
    if (ora) { b = strrchr(bin, '\\'); if (b) { *b = 0; ora_home(bin); } } }
  RegCloseKey(k); }
static void dbf_oracle_reg(void) {
  HKEY k; char h[PM]; const char *base = "SOFTWARE\\ORACLE"; if (reg_str(base, "ORACLE_BASE", h, sizeof h)) dbr_add(h, 'O', 1, "Oracle registry (ORACLE_BASE)");
  if (reg_str(base, "ORACLE_HOME", h, sizeof h)) ora_home(h);
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ORACLE", 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return;
  for (DWORD i = 0;; i++) { wchar_t nm[300]; DWORD l = 300; if (RegEnumKeyExW(k, i, nm, &l, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break; char n[600], sub[700]; w2u(nm, n, sizeof n); snprintf(sub, sizeof sub, "SOFTWARE\\ORACLE\\%s", n);
    if (reg_str(sub, "ORACLE_BASE", h, sizeof h)) dbr_add(h, 'O', 1, "Oracle registry (ORACLE_BASE)");
    if (reg_str(sub, "ORACLE_HOME", h, sizeof h)) ora_home(h); }
  RegCloseKey(k); }
static void dbf_mssql_reg(void) {
  HKEY k; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Microsoft SQL Server\\Instance Names\\SQL", 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return;
  for (DWORD i = 0;; i++) { wchar_t nm[128], da[256]; DWORD l = 128, t = 0, dl = sizeof da - 2; memset(da, 0, sizeof da); if (RegEnumValueW(k, i, nm, &l, NULL, &t, (BYTE *)da, &dl) != ERROR_SUCCESS) break; if (t != REG_SZ) continue;
    char id[512], sub[700], v[PM]; w2u(da, id, sizeof id); static const char *ks[] = { "DefaultData", "DefaultLog", "BackupDirectory" }; snprintf(sub, sizeof sub, "SOFTWARE\\Microsoft\\Microsoft SQL Server\\%s\\MSSQLServer", id);
    for (int j = 0; j < 3; j++) if (reg_str(sub, ks[j], v, sizeof v)) dbr_add(v, 'S', 1, "SQL Server registry (default folders)");
    snprintf(sub, sizeof sub, "SOFTWARE\\Microsoft\\Microsoft SQL Server\\%s\\MSSQLServer\\Parameters", id);
    for (int j = 0; j < 12; j++) { char a[16]; snprintf(a, sizeof a, "SQLArg%d", j); if (!reg_str(sub, a, v, sizeof v) || v[0] != '-') continue; if (v[1] == 'd' || v[1] == 'l') dbr_parent(v + 2, 'S', 1, "SQL Server start parameters"); else if (v[1] == 'e') dbr_parent(v + 2, 'L', 0, "SQL Server start parameters"); } }
  RegCloseKey(k); }
/* look at the folders of the fixed drives: files that only a database has */
static int own_drive(int d);                                          /* drives.inc: 1 = an external disk that holds the kit or the output of C0F */
static int db_kind(char k) { for (int i = 0; i < NDBR; i++) if (DBR[i].kind == k) return 1; return 0; }
static int PB_DIRS, PB_CUT; static DWORD PB_T0;
/* the same walk notes a few small files that an intruder can leave anywhere: T = settings of file transfer tools, N = results of network scanners, P = PowerShell transcripts */
typedef struct { char *p; char kind; } anyf; static anyf *ANYF; static int NANYF, CANYF;
static void any_note(const char *dir, const wchar_t *n) {
  static const struct { char k; const wchar_t *pat; } m[] = { { 'T', L"WinSCP.ini" }, { 'T', L"rclone.conf" }, { 'T', L".rclone.conf" }, { 'N', L"netscan.xml" }, { 'N', L"advanced_ip_scanner_*.bin" }, { 'N', L"advanced_port_scanner_*.bin" }, { 'P', L"PowerShell_transcript*" } };
  wchar_t c = (wchar_t)towlower(n[0]); if (!c || !wcschr(L"wr.nap", c)) return;
  for (size_t i = 0; i < sizeof m / sizeof m[0]; i++) if (glob_ci(m[i].pat, n)) { char nm[800], p[2 * PM]; w2u(n, nm, sizeof nm); snprintf(p, sizeof p, "%s%s%s", dir, dir[strlen(dir) - 1] == '\\' ? "" : "\\", nm); if (strlen(p) >= PM || NANYF >= 20000) return;
      if (NANYF == CANYF) { int nc = CANYF ? CANYF * 2 : 64; anyf *t = (anyf *)realloc(ANYF, (size_t)nc * sizeof *t); if (!t) return; ANYF = t; CANYF = nc; }
      ANYF[NANYF].p = _strdup(p); ANYF[NANYF].kind = m[i].k; if (ANYF[NANYF].p) NANYF++; return; } }
static void db_probe(const char *dir, int depth) {
  if (PB_CUT) return;
  if (++PB_DIRS > 300000 || GetTickCount() - PB_T0 > 120000u) { PB_CUT = 1; return; }
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; u2w(dir, wd, PM); size_t dl = wcslen(wd); if (dl + 3 >= PM) return; _snwprintf(w, PM, dl == 3 ? L"%ls*" : L"%ls\\*", wd);
  HANDLE h = FindFirstFileExW(w, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0); if (h == INVALID_HANDLE_VALUE) return;
  int ib = 0, pv = 0, gl = 0, wt = 0, ms = 0, ora = 0, ctl = 0, dbf = 0, run1 = 0, run2 = 0; char **subs = NULL; int ns = 0, cs = 0;
  do { const wchar_t *n = fd.cFileName; if (!wcscmp(n, L".") || !wcscmp(n, L"..")) continue;
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue; if (!_wcsicmp(n, L"global")) gl = 1;
      if (dl == 3 && (!_wcsicmp(n, L"Windows") || !_wcsicmp(n, L"$Recycle.Bin") || !_wcsicmp(n, L"System Volume Information") || !_wcsicmp(n, L"Recovery"))) continue;
      if (!_wcsicmp(n, L"node_modules") || !_wcsicmp(n, L"windowsfilter")) continue;
      if (ns == cs) { cs = cs ? cs * 2 : 32; char **t = (char **)realloc(subs, (size_t)cs * sizeof *t); if (!t) break; subs = t; }
      char nm[PM], sp[PM * 2]; w2u(n, nm, sizeof nm); snprintf(sp, sizeof sp, "%s%s%s", dir, dl == 3 ? "" : "\\", nm); if (strlen(sp) < PM) subs[ns++] = _strdup(sp); continue; }
    any_note(dir, n);
    if (!_wcsicmp(n, L"ibdata1")) ib = 1; else if (!_wcsicmp(n, L"PG_VERSION")) pv = 1; else if (!_wcsicmp(n, L"WiredTiger")) wt = 1; else if (!_wcsicmp(n, L"items.csv")) run1 = 1; else if (!_wcsicmp(n, L"c0f-run.log")) run2 = 1;
    else if (glob_ci(L"*.mdf", n) || glob_ci(L"*.ndf", n) || glob_ci(L"*.ldf", n)) ms = 1;
    else if (glob_ci(L"spfile*.ora", n) || glob_ci(L"init*.ora", n)) { char pn[PM], pf[2 * PM]; w2u(n, pn, sizeof pn); snprintf(pf, sizeof pf, "%s\\%s", dir, pn); if (strlen(pf) < PM) ora_strings(pf); if (n[0] == L's' || n[0] == L'S') ora = 1; }   /* the parameter file names the control file, archive, audit and trace folders */
    else if (glob_ci(L"*.arc", n) || glob_ci(L"arc0*", n)) { if (db_kind('O') || wcsstr(wd, L"ARCHIVELOG")) ora = 1; }
    else if ( glob_ci(L"alert_*.log", n) || glob_ci(L"*.aud", n) || !_wcsicmp(n, L"listener.log") || !_wcsicmp(n, L"listener.ora")) ora = 1; else if (!_wcsicmp(n, L"log.xml") && dl > 6 && !_wcsicmp(wd + dl - 6, L"\\alert")) ora = 1; else if (glob_ci(L"*.ctl", n)) { ctl = 1; if (glob_ci(L"control*.ctl", n) && (fd.nFileSizeHigh || fd.nFileSizeLow > (4u << 20))) ora = 1; } else if (glob_ci(L"*.dbf", n) || glob_ci(L"redo*.log", n)) dbf = 1;
  } while (FindNextFileW(h, &fd));
  FindClose(h); int down = depth > 0; const char *src = "found by its files";
  if (run1 && run2) down = 0;                                        /* the result of an earlier C0F run: copies, not databases */
  else { if (ib) { dbr_add(dir, 'Y', 1, src); down = 0; } if (pv && gl) { dbr_add(dir, 'P', 1, src); down = 0; } if (wt) { dbr_add(dir, 'G', 1, src); down = 0; } if (ms) dbr_add(dir, 'S', 0, src); if (ora || (ctl && dbf)) dbr_add(dir, 'O', 0, src); }
  for (int i = 0; i < ns; i++) { if (down) db_probe(subs[i], depth - 1); free(subs[i]); }
  free(subs); }
/* one search with its own limit, so that a large drive cannot use up the time of the drives after it; what was not finished is added to cut */
static void db_probe_one(const char *dir, int depth, char *cut, size_t n) {
  PB_T0 = GetTickCount(); PB_DIRS = PB_CUT = 0; db_probe(dir, depth);
  if (PB_CUT) { size_t k = strlen(cut); if (k + strlen(dir) + 3 < n) snprintf(cut + k, n - k, "%s%s", k ? ", " : "", dir); } }
static void db_discover(void) {
  if (NDBR) return;
  char cut[1024] = ""; if (IMG) say("Looking for databases on drive %s ...", DRV); else { say("Looking for databases on every fixed drive (services, registry, configuration files, folders) ..."); dbf_services(); dbf_oracle_reg(); dbf_mssql_reg(); }
  for (char *t = strtok(DB_FOLDERS, ";"); t; t = strtok(NULL, ";")) { while (*t == ' ') t++; size_t l = strlen(t); while (l && (t[l - 1] == ' ' || (t[l - 1] == '\\' && l > 3))) t[--l] = 0; if (!*t) continue; if (!is_dir_u(t)) { say("conf: db_folders: folder not found: %s", t); continue; } db_probe_one(t, 30, cut, sizeof cut); dbr_add(t, 'O', 1, "answers file (db_folders)"); dbr_add(t, 'S', 1, "answers file (db_folders)"); }
  DWORD m = GetLogicalDrives(); for (int d = 0; d < 26; d++) { if (!(m & (1u << d))) continue; char r[4] = { (char)('A' + d), ':', '\\', 0 }; if (IMG ? d == toupper((unsigned char)DRV[0]) - 'A' : GetDriveTypeA(r) == DRIVE_FIXED && !own_drive(d)) db_probe_one(r, 12, cut, sizeof cut); }
  if (cut[0]) say("WARNING: the search for databases was not finished on: %s (limit for each drive: 2 minutes or 300000 folders). A database in an unusual folder there may be missing: name its folder in the answers file (db_folders=) and run c0f.exe --unattended.", cut);
  int c[128] = { 0 }; for (int i = 0; i < NDBR; i++) c[(int)DBR[i].kind]++;
  say("Database folders found: SQL Server %d, MySQL/MariaDB %d, PostgreSQL %d, MongoDB %d, Oracle %d", c['S'], c['Y'], c['P'], c['G'], c['O']); }
