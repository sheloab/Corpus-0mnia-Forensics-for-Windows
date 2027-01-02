/* bkeys.inc - exports the Chromium "os_crypt" master key of every collected browser profile with Windows DPAPI.
 * DPAPI opens a key only for the account that owns it, on the computer that made it: every account that is logged on during the
 * collection is tried; keys of accounts that are not logged on are reported as not exported. The key is what lets the report decrypt saved passwords.
 * parsed\browser-keys.json is SENSITIVE: it is inside the password-protected archive like the rest of the collection. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"
typedef struct { DWORD cb; BYTE *pb; } dpblob;
typedef BOOL (WINAPI *cud_t)(dpblob *, LPWSTR *, dpblob *, PVOID, PVOID, DWORD, dpblob *);
static int b64v(int c) { if (c >= 'A' && c <= 'Z') return c - 'A'; if (c >= 'a' && c <= 'z') return c - 'a' + 26; if (c >= '0' && c <= '9') return c - '0' + 52; if (c == '+') return 62; if (c == '/') return 63; return -1; }
static size_t b64dec(const char *s, size_t n, unsigned char *o) { size_t m = 0; unsigned acc = 0; int bits = 0; for (size_t i = 0; i < n; i++) { int v = b64v((unsigned char)s[i]); if (v < 0) continue; acc = (acc << 6) | (unsigned)v; bits += 6; if (bits >= 8) { bits -= 8; o[m++] = (unsigned char)((acc >> bits) & 0xff); } } return m; }
static void json_s(FILE *f, const char *s) { fputc('"', f); for (; *s; s++) { unsigned char c = (unsigned char)*s; if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); } else if (c < 0x20) fprintf(f, "\\u%04x", c); else fputc(c, f); } fputc('"', f); }
static void ls_find(const char *dir, char (*names)[PM], int *n, int max) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2wp(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); w[PM - 1] = 0; HANDLE hh = FindFirstFileW(w, &fd); if (hh == INVALID_HANDLE_VALUE) return;
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) ls_find(sub, names, n, max); }
    else if (!_wcsicmp(fd.cFileName, L"Local State") && *n < max) { snprintf(names[*n], PM, "%s", sub); (*n)++; } } while (FindNextFileW(hh, &fd));
  FindClose(hh);
}
static unsigned char *small_file(const char *path, uint32_t *len) {
  wchar_t w[PM]; u2wp(path, w, PM); HANDLE f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE) return NULL;
  DWORD sz = GetFileSize(f, NULL); if (sz == 0 || sz == INVALID_FILE_SIZE || sz > (64u << 20)) { CloseHandle(f); return NULL; } unsigned char *b = (unsigned char *)malloc((size_t)sz + 1); DWORD got = 0;
  if (!b || !ReadFile(f, b, sz, &got, NULL) || got != sz) { CloseHandle(f); free(b); return NULL; } CloseHandle(f); b[sz] = 0; *len = sz; return b;
}
/* A6: the key of an account is opened with DPAPI under that account's own token. The token comes from a running process of the
 * account (explorer.exe first). Needs SeDebugPrivilege (C0F runs as Administrator). Accounts with no process are not exported. */
static int user_of(const char *p, char *u, size_t cap) { const char *r = strstr(p, "\\Users\\"); if (!r) return 0; r += 7; const char *e = strchr(r, '\\'); if (!e) return 0; size_t n = (size_t)(e - r); if (!n || n >= cap) return 0; memcpy(u, r, n); u[n] = 0; return 1; }
static void enable_debug_priv(void) {
  HANDLE t; TOKEN_PRIVILEGES tp; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
  tp.PrivilegeCount = 1; if (LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &tp.Privileges[0].Luid)) { tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL); }
  CloseHandle(t);
}
static HANDLE user_token(const char *user) {
  HANDLE found = NULL;
  for (int pass = 0; pass < 2 && !found; pass++) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (snap == INVALID_HANDLE_VALUE) return NULL;
    PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) do {
      char exe[PM]; w2u(pe.szExeFile, exe, sizeof exe);
      if ((pass == 0) != (_stricmp(exe, "explorer.exe") == 0)) continue;             /* pass 0: explorer.exe, pass 1: any other process */
      HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID); if (!p) continue;
      HANDLE pt = NULL;
      if (OpenProcessToken(p, TOKEN_QUERY | TOKEN_DUPLICATE, &pt)) {
        DWORD n = 0; GetTokenInformation(pt, TokenUser, NULL, 0, &n); TOKEN_USER *tu = (TOKEN_USER *)malloc(n ? n : 1);
        if (tu && n && GetTokenInformation(pt, TokenUser, tu, n, &n)) {
          char nm[PM] = "", dm[PM] = ""; DWORD nl = sizeof nm, dl = sizeof dm; SID_NAME_USE use;
          if (LookupAccountSidA(NULL, tu->User.Sid, nm, &nl, dm, &dl, &use) && !_stricmp(nm, user)) DuplicateTokenEx(pt, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &found);
        }
        free(tu); CloseHandle(pt);
      }
      CloseHandle(p);
      if (found) break;
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
  }
  return found;
}
static void parse_browser_keys(void) {
  char cur[PM] = ""; DWORD curn = sizeof cur; GetUserNameA(cur, &curn);
  enable_debug_priv();
  static char names[600][PM]; int n = 0; char rawdir[PM], p[PM]; snprintf(rawdir, sizeof rawdir, "%s\\raw\\files", WORK); ls_find(rawdir, names, &n, 600);
  if (!n) { item("PARSE-BKEYS", "browser password keys (Chromium, Windows DPAPI)", "NOT_FOUND", "no Chromium Local State file in the collection"); return; }
  HMODULE m = LoadLibraryA("crypt32.dll"); cud_t cud = m ? (cud_t)(void *)GetProcAddress(m, "CryptUnprotectData") : NULL;
  snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\browser-keys.json", WORK); FILE *f = fopen_u(p, L"wb");
  if (!f) { item("PARSE-BKEYS", "browser password keys (Chromium, Windows DPAPI)", "FAILED", "cannot write parsed\\browser-keys.json"); return; }
  fprintf(f, "{\"note\":\"Chromium master keys unwrapped with Windows DPAPI by the account that ran c0f.exe. SENSITIVE: anyone with this file can decrypt that browser's saved passwords.\",\"keys\":[\n");
  int ok = 0, fail = 0, first = 1;
  for (int i = 0; i < n; i++) {
    uint32_t len = 0; unsigned char *b = small_file(names[i], &len); const char *status = "FAILED", *note = ""; char nbuf[200] = ""; unsigned char key[512]; DWORD klen = 0;
    static char orig[100000];   /* the full original path, also when the copy has a shortened path */ const char *r = strstr(names[i], "\\raw\\files\\"); if (long_orig(names[i], orig, sizeof orig)) { } else if (r && r[11] && r[12] == '\\') snprintf(orig, sizeof orig, "%c:%s", r[11], r + 12); else snprintf(orig, sizeof orig, "%s", names[i]);
    const char *br = "Chromium browser"; { static const char *const bm[][2] = { { "\\Microsoft\\Edge", "Edge" }, { "Brave", "Brave" }, { "Vivaldi", "Vivaldi" }, { "Opera", "Opera" }, { "\\Google\\Chrome", "Chrome" }, { "\\Chromium\\", "Chromium" }, { "Yandex", "Yandex" }, { "360se6", "360" }, { "QQBrowser", "QQ Browser" }, { "CocCoc", "CocCoc" }, { "UCBrowser", "UC Browser" }, { "\\Arc\\", "Arc" }, { "Supermium", "Supermium" }, { "WaveBrowser", "Wave" }, { "PrismaAccess", "Prisma Access" } };
      for (size_t j = 0; j < sizeof bm / sizeof bm[0]; j++) if (strstr(orig, bm[j][0])) { br = bm[j][1]; break; } }
    if (!b) note = "Local State could not be read";
    else {
      char *k = strstr((char *)b, "\"encrypted_key\""); if (k) k = strchr(k + 15, ':'); if (k) k = strchr(k, '"');
      if (!k) { note = "no os_crypt encrypted_key in Local State (old profile, or a browser that does not use it)"; }
      else { k++; char *e = strchr(k, '"'); if (!e) note = "encrypted_key not terminated"; else {
        unsigned char *raw = (unsigned char *)malloc((size_t)(e - k) + 8); size_t rl = raw ? b64dec(k, (size_t)(e - k), raw) : 0;
        if (rl < 6 || memcmp(raw, "DPAPI", 5)) note = "encrypted_key does not start with DPAPI (unknown key format)";
        else if (!cud) note = "crypt32.dll / CryptUnprotectData not available";
        else { dpblob in, out; in.cb = (DWORD)(rl - 5); in.pb = raw + 5; out.cb = 0; out.pb = NULL;
          HANDLE tok = NULL; int imp = 0, can = 1; char usr[PM] = "";
          if (user_of(orig, usr, sizeof usr) && _stricmp(usr, cur)) {
            tok = user_token(usr);
            if (!tok) { note = "account not logged on (no process of it is running): its browser key needs the account's Windows password or the domain DPAPI backup key"; can = 0; }
            else if (SetThreadToken(NULL, tok)) imp = 1;
            else { note = "could not take the account's token (SetThreadToken failed)"; can = 0; } }
          if (can) {
            if (cud(&in, NULL, NULL, NULL, NULL, 0x1, &out) && out.cb > 0 && out.cb <= sizeof key) { memcpy(key, out.pb, out.cb); klen = out.cb; status = "OK"; LocalFree(out.pb); }
            else { snprintf(nbuf, sizeof nbuf, "DPAPI refused (Windows error %lu): the key belongs to another account or another computer; run C0F as that user", (unsigned long)GetLastError()); note = nbuf; } }
          if (imp) SetThreadToken(NULL, NULL);
          if (tok) CloseHandle(tok); }
        free(raw); } }
      if (strstr((char *)b, "app_bound_encrypted_key") && !*nbuf && !strcmp(status, "OK")) { snprintf(nbuf, sizeof nbuf, "profile also has an app-bound (v20) key: passwords saved with v20 cannot be decrypted"); note = nbuf; }
      free(b); }
    if (!strcmp(status, "OK")) ok++; else fail++;
    fprintf(f, "%s{\"local_state\":", first ? "" : ",\n"); json_s(f, orig); fprintf(f, ",\"browser\":\"%s\",\"status\":\"%s\",\"key_hex\":\"", br, status);
    for (DWORD q = 0; q < klen; q++) fprintf(f, "%02x", key[q]); fprintf(f, "\",\"note\":"); json_s(f, note); fputc('}', f); first = 0; memset(key, 0, sizeof key);
  }
  fprintf(f, "\n]}\n"); fclose(f);
  char d[300]; snprintf(d, sizeof d, "%d Chromium profile key(s) found: %d exported, %d not exported%s; parsed\\browser-keys.json is sensitive", n, ok, fail, " (all accounts: each through its own logged-on token)");
  item("PARSE-BKEYS", "browser password keys (Chromium, Windows DPAPI)", ok ? (fail ? "PARTIAL" : "OK") : "FAILED", d);
}
#pragma GCC diagnostic pop
