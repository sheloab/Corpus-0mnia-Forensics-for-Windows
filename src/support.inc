/* support.inc - the support log (log 2): the file to send when C0F has a problem. Included by c0f.c before diag.inc.
 * It has the same lines as c0f-run.log, but without the identity of the system: no host name, address, user, case or collector.
 * Paths stay complete; only the parts that name somebody or something are replaced:
 *   C:\Users\<user1>\...   <output>\raw\files\...   \\<server>\share\...   <ip>   <mac>   <email>   phone=<id>   S-1-5-21-<id>-1001
 * c0f-run.log (log 1, inside the encrypted archive) says who <user1> is. No password is ever written to either log. */
static char RUNID[12]; static FILE *SUPF; static char SUPPATH[PM];
static struct { char name[160]; } SU[200]; static int NSU;
static struct { char from[PM], to[24]; size_t n; int word; } SR[260]; static int NSR;
static void sup_note(const char *b);                               /* a line for c0f-run.log only */

static int alnum_(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c & 0x80); }
static int digit_(char c) { return c >= '0' && c <= '9'; }
static int hex_(char c) { return digit_(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
/* word = replace only where the text stands alone, not inside a longer word */
static void scrub_add(const char *from, const char *to, int word) {
  size_t n = strlen(from); if (n < 2 || n >= PM || NSR >= (int)(sizeof SR / sizeof SR[0])) return;
  for (int i = 0; i < NSR; i++) if (!_stricmp(SR[i].from, from)) return;
  int k = NSR++; while (k > 0 && SR[k - 1].n < n) { SR[k] = SR[k - 1]; k--; }     /* longest first */
  snprintf(SR[k].from, sizeof SR[k].from, "%s", from); snprintf(SR[k].to, sizeof SR[k].to, "%s", to); SR[k].n = n; SR[k].word = word; }
/* accounts that exist on every Windows say nothing about a person */
static int common_user(const char *u) {
  static const char *const c[] = { "Public", "Default", "Default User", "All Users", "Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount", "SYSTEM", "LocalService", "NetworkService", "LOCAL SERVICE", "NETWORK SERVICE", "systemprofile", "DefaultAppPool", "desktop.ini",
    "user", "admin", "owner", "test", "root", "sa", "postgres", "mysql", "pc", "windows", "guest1", "local", "server" };   /* the last ones are words that say nothing and appear in normal messages */
  for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) if (!_stricmp(u, c[i])) return 1;
  return !u[0] || u[0] == '<' || u[0] == '*' || u[0] == '%'; }
static void user_tag(const char *u, char *o, size_t n) {            /* <user1>, <user2> ... : the same person has the same number in one run */
  if (common_user(u)) { snprintf(o, n, "%s", u); return; }
  int i; for (i = 0; i < NSU; i++) if (!_stricmp(SU[i].name, u)) break;
  if (i == NSU) { if (NSU >= (int)(sizeof SU / sizeof SU[0])) { snprintf(o, n, "<user>"); return; }
    snprintf(SU[NSU++].name, sizeof SU[0].name, "%s", u); snprintf(o, n, "<user%d>", i + 1); if (strlen(u) >= 3) scrub_add(u, o, 1);
    char b[260]; snprintf(b, sizeof b, "SUPPORT-LOG NAME <user%d> = %s", i + 1, u); sup_note(b); return; }
  snprintf(o, n, "<user%d>", i + 1); }
static size_t after_ci(const char *s, size_t i, const char *pre) { size_t n = strlen(pre); return i >= n && !_strnicmp(s + i - n, pre, n); }
static int id_key(const char *k, size_t n) {
  static const char *const w[] = { "me", "phone", "phonenumber", "tel", "mobile", "msisdn", "session", "sessionid", "sess", "sid", "token", "access_token", "refresh_token", "id_token", "auth", "apikey", "api_key", "key", "secret", "password", "passwd", "pwd", "pass", "user", "username", "userid", "uid", "login", "email", "mail", "account", "client_id", "signature", "sig" };
  for (size_t i = 0; i < sizeof w / sizeof w[0]; i++) if (strlen(w[i]) == n && !_strnicmp(k, w[i], n)) return 1;
  return 0; }
/* one line in, the same line without identity out. out is always terminated; a too long line is cut */
static void scrub(const char *s, char *out, size_t cap) {
  size_t o = 0, i = 0; out[0] = 0;
#define PUT(t) do { const char *t_ = (t); while (*t_ && o + 1 < cap) out[o++] = *t_++; } while (0)
  while (s[i] && o + 1 < cap) {
    char p = i ? s[i - 1] : ' ', c = s[i]; int start = !alnum_(p), hit = 0;
    for (int k = 0; k < NSR; k++) { if (_strnicmp(s + i, SR[k].from, SR[k].n)) continue; if (SR[k].word && (!start || alnum_(s[i + SR[k].n]))) continue; PUT(SR[k].to); i += SR[k].n; hit = 1; break; }
    if (hit) continue;
    /* the folder name after \Users\ is the user */
    if (c != '\\' && c != '/' && (after_ci(s, i, "\\Users\\") || after_ci(s, i, "/Users/") || after_ci(s, i, "\\Documents and Settings\\"))) {
      size_t e = i + strcspn(s + i, "\\/\"|<>*?:;,\t\r\n"); if (s[e] != '\\' && s[e] != '/') { size_t q = i + strcspn(s + i, " \"|<>*?:;,\t\r\n"); if (q < e) e = q; }
      char u[160], t[172]; size_t n = e - i; if (n && n < sizeof u) { memcpy(u, s + i, n); u[n] = 0; user_tag(u, t, sizeof t); PUT(t); i = e; continue; } if (n) { PUT("<user>"); i = e; continue; } }
    if (c == '\\' && s[i + 1] == '\\' && p != '\\' && alnum_(s[i + 2])) { size_t e = i + 2; while (s[e] && (alnum_(s[e]) || s[e] == '.' || s[e] == '-' || s[e] == '_')) e++; if (s[e] == '\\') { PUT("\\\\<server>"); i = e; continue; } }
    if (start && !_strnicmp(s + i, "S-1-5-21-", 9)) { size_t e = i + 9, last = 0; while (digit_(s[e]) || (s[e] == '-' && digit_(s[e + 1]))) { if (s[e] == '-') last = e; e++; } PUT("S-1-5-21-<id>"); i = last ? last : e; if (last) while (i < e && o + 1 < cap) out[o++] = s[i++]; continue; }
    if (start && digit_(c) && p != '.') {                             /* IPv4; a version number after "version" stays */
      size_t e = i; int g = 0; for (; g < 4; g++) { int v = 0, d = 0; while (digit_(s[e]) && d < 4) { v = v * 10 + (s[e] - '0'); e++; d++; } if (!d || d > 3 || v > 255) break; if (g < 3) { if (s[e] != '.') break; e++; } }
      if (g == 4 && !alnum_(s[e]) && !(s[e] == '.' && digit_(s[e + 1])) && !after_ci(s, i, "version ") && !after_ci(s, i, "version=")) { if (strncmp(s + i, "127.0.0.1", 9) && strncmp(s + i, "0.0.0.0", 7)) PUT("<ip>"); else while (i < e && o + 1 < cap) out[o++] = s[i++]; i = e; continue; } }
    if (start && p != ':' && (hex_(c) || (c == ':' && s[i + 1] == ':'))) {   /* MAC and IPv6 */
      size_t e = i; int col = 0, dash = 0, dbl = 0; while (hex_(s[e]) || s[e] == ':' || s[e] == '-') { if (s[e] == ':') { col++; if (s[e + 1] == ':') dbl = 1; } if (s[e] == '-') dash++; e++; }
      size_t n = e - i; if (n == 17 && !alnum_(s[e]) && (col == 5 || dash == 5) && col * dash == 0) { int ok = 1; for (int q = 2; q < 17; q += 3) if (s[i + (size_t)q] != ':' && s[i + (size_t)q] != '-') ok = 0; if (ok) { PUT("<mac>"); i = e; continue; } }
      e = i; while (hex_(s[e]) || s[e] == ':') e++; n = e - i; if (((dbl && col >= 2 && n > 3) || col == 7) && !alnum_(s[e])) { PUT("<ip>"); i = e; if (s[i] == '%') while (s[i] == '%' || digit_(s[i])) i++; continue; } }
    if (start && alnum_(c)) {                                        /* e-mail address; key=value of a person or a session */
      size_t e = i; while (alnum_(s[e]) || (s[e] && strchr("._%+-", s[e]))) e++;
      if (s[e] == '@' && alnum_(s[e + 1])) { size_t d = e + 1, dot = 0; while (alnum_(s[d]) || s[d] == '.' || s[d] == '-') { if (s[d] == '.') dot = d; d++; } if (dot && dot + 2 < d) { PUT("<email>"); i = d; continue; } }
      e = i; while (alnum_(s[e]) || s[e] == '_') e++;
      if (s[e] == '=' && s[e + 1] && !strchr(" ,;&\"'|)", s[e + 1]) && s[e + 1] != '<' && id_key(s + i, e - i)) { while (i <= e && o + 1 < cap) out[o++] = s[i++]; while (s[i] && !strchr(" ,;&\"'|)\t", s[i])) i++; PUT("<id>"); continue; } }
    out[o++] = s[i++];
  }
#undef PUT
  out[o] = 0; }
/* the run ID: in both logs and in the folder name inside the archive; random, says nothing about the system */
static void runid_make(void) {
  static const char a[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; BYTE r[8] = { 0 }; typedef BOOLEAN (WINAPI *rg_t)(PVOID, ULONG); HMODULE m = LoadLibraryA("advapi32.dll"); rg_t f = m ? (rg_t)(void *)GetProcAddress(m, "SystemFunction036") : NULL;
  if (!f || !f(r, sizeof r)) { LARGE_INTEGER q; FILETIME t; QueryPerformanceCounter(&q); GetSystemTimeAsFileTime(&t); uint64_t x = (uint64_t)q.QuadPart * 6364136223846793005ULL ^ (((uint64_t)t.dwHighDateTime << 32) | t.dwLowDateTime) ^ ((uint64_t)GetCurrentProcessId() << 40); for (int i = 0; i < 8; i++) { x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ULL; r[i] = (BYTE)(x >> 56); } }
  for (int i = 0; i < 8; i++) RUNID[i] = a[r[i] & 31];
  RUNID[8] = 0; }
