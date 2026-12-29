/* accounts.inc - one table that answers: who can log in, who is locked or disabled, when was the password set or reset and by whom, when was the
 * account created and by whom. Included by c0f.c after state.inc.
 *   parsed\accounts.csv         one row per account (and per account that the logs show as deleted)
 *   parsed\account-events.csv   every account event of the Security log, oldest first
 * "created" comes from the best source that exists, and the table names it: event 4720, else the last write time of the key SAM\...\Names\<name>
 * (an estimate: a rename changes it too), else the creation time of the profile folder (weak: that is the first login). */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"
typedef struct { char t[32], who[200], sid[200], by[260], from[120]; unsigned id; } aev;
static aev *AE; static int NAE, CAE; static char AE_FIRST[32]; static int AE_SEC;
static const char *aev_name(unsigned id) { switch (id) { case 4720: return "created"; case 4722: return "enabled"; case 4723: return "password changed by the user"; case 4724: return "password reset"; case 4725: return "disabled"; case 4726: return "deleted"; case 4738: return "changed"; case 4740: return "locked"; case 4767: return "unlocked"; case 4781: return "renamed"; default: return ""; } }
/* value of name= in "a=1 | b=2" */
static void ev_kv(const char *d, const char *name, char *o, size_t n) {
  size_t l = strlen(name); o[0] = 0; for (const char *p = d; p && *p; ) { if (!strncmp(p, name, l) && p[l] == '=') { const char *v = p + l + 1, *e = strstr(v, " | "); size_t k = e ? (size_t)(e - v) : strlen(v); if (k >= n) k = n - 1; memcpy(o, v, k); o[k] = 0; if (!strcmp(o, "-")) o[0] = 0; return; } p = strstr(p, " | "); if (p) p += 3; } }
static int aev_cmp(const void *a, const void *b) { const aev *x = (const aev *)a, *y = (const aev *)b; int c = strcmp(x->t, y->t); return c ? c : (int)x->id - (int)y->id; }
static long long iso_sec(const char *s) {                            /* seconds since 1601 of yyyy-mm-ddThh:mm:ss, 0 = not a time */
  SYSTEMTIME t; memset(&t, 0, sizeof t); unsigned y, m, d, h, i, c; if (sscanf(s, "%4u-%2u-%2uT%2u:%2u:%2u", &y, &m, &d, &h, &i, &c) != 6) return 0;
  t.wYear = (WORD)y; t.wMonth = (WORD)m; t.wDay = (WORD)d; t.wHour = (WORD)h; t.wMinute = (WORD)i; t.wSecond = (WORD)c; FILETIME f; if (!SystemTimeToFileTime(&t, &f)) return 0;
  return (long long)((((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime) / 10000000ULL); }
static void sec_iso(long long s, char *o, size_t n) { uint64_t t = (uint64_t)s * 10000000ULL; FILETIME f; f.dwLowDateTime = (DWORD)t; f.dwHighDateTime = (DWORD)(t >> 32); ft_str(&f, o, n); }
#define ALINE 262144
static void acc_events(void) {
  char p[PM]; snprintf(p, sizeof p, "%s\\parsed\\events-highlights.csv", WORK); FILE *f = fopen_u(p, L"rb"); char *ln = (char *)malloc(ALINE), *d = (char *)malloc(ALINE); if (!f || !ln || !d) { if (f) fclose(f); free(ln); free(d); return; }
  while (fgets(ln, ALINE, f) && !STOP) { char t[40], id[16], ch[80], kw[40]; if (!csv_field(ln, 3, id, sizeof id) || !csv_field(ln, 2, t, sizeof t)) continue; unsigned n = (unsigned)atoi(id); if (n < 4600 || n > 5200) continue;
    if (!csv_field(ln, 6, ch, sizeof ch) || strcmp(ch, "Security")) continue; AE_SEC = 1; if (t[0] && (!AE_FIRST[0] || strcmp(t, AE_FIRST) < 0)) snprintf(AE_FIRST, sizeof AE_FIRST, "%.19sZ", t);
    if (!aev_name(n)[0]) continue; kw[0] = 0; csv_field(ln, 10, kw, sizeof kw); if (strstr(kw, "0x8010")) continue;      /* audit failure: the change did not happen */
    if (!csv_field(ln, 14, d, ALINE)) continue;
    if (NAE == CAE) { int c = CAE ? CAE * 2 : 256; aev *x = (aev *)realloc(AE, (size_t)c * sizeof *x); if (!x) break; AE = x; CAE = c; }
    aev *e = &AE[NAE]; memset(e, 0, sizeof *e); e->id = n; snprintf(e->t, sizeof e->t, "%.19sZ", t); char a[200], b[200];
    ev_kv(d, n == 4781 ? "NewTargetUserName" : "TargetUserName", e->who, sizeof e->who); ev_kv(d, "TargetSid", e->sid, sizeof e->sid); ev_kv(d, "SubjectUserName", a, sizeof a); ev_kv(d, "SubjectDomainName", b, sizeof b); snprintf(e->by, sizeof e->by, "%.120s%s%.120s", b, b[0] && a[0] ? "\\" : "", a);
    if (n == 4740) ev_kv(d, "TargetDomainName", e->from, sizeof e->from); else if (n == 4781) ev_kv(d, "OldTargetUserName", e->from, sizeof e->from);
    size_t l = strlen(e->who); if (l && e->who[l - 1] == '$') continue;                                                   /* computer accounts */
    NAE++; }
  fclose(f); free(ln); free(d); if (NAE > 1) { qsort(AE, (size_t)NAE, sizeof *AE, aev_cmp); int k = 1; for (int i = 1; i < NAE; i++) if (memcmp(&AE[i], &AE[k - 1], sizeof *AE)) AE[k++] = AE[i]; NAE = k; } }   /* the same event is in the live export and in the copied log */
/* first successful login of an account within 24 hours after its password was reset */
typedef struct { const char *who; long long t; char first[32]; } arst;
static void acc_logins(arst *r, int n) {
  if (!n) return;
  char p[PM]; snprintf(p, sizeof p, "%s\\parsed\\events-highlights.csv", WORK); FILE *f = fopen_u(p, L"rb"); char *ln = (char *)malloc(ALINE), *d = (char *)malloc(ALINE); if (!f || !ln || !d) { if (f) fclose(f); free(ln); free(d); return; }
  while (fgets(ln, ALINE, f) && !STOP) { char t[40], id[16], u[200]; if (!strstr(ln, ",4624,") || !csv_field(ln, 3, id, sizeof id) || strcmp(id, "4624") || !csv_field(ln, 2, t, sizeof t)) continue; long long s = iso_sec(t); int near_ = 0; for (int i = 0; i < n; i++) if (s >= r[i].t && s - r[i].t <= 86400) near_ = 1;
    if (!near_ || !csv_field(ln, 14, d, ALINE)) continue;
    ev_kv(d, "TargetUserName", u, sizeof u); for (int i = 0; i < n; i++) if (s >= r[i].t && s - r[i].t <= 86400 && !_stricmp(u, r[i].who) && (!r[i].first[0] || strncmp(t, r[i].first, 19) < 0)) snprintf(r[i].first, sizeof r[i].first, "%.19sZ", t); }
  fclose(f); free(ln); free(d); }
/* last write time of SAM\Domains\Account\Users\Names\<name> in the copied hive */
typedef struct { char name[200], t[32]; } samn; static samn *SN; static int NSN, CSN;
static void sam_cb(hive *h, uint32_t child, void *a) {
  (void)a; uint32_t sz; const unsigned char *c = hnk(h, child, &sz); if (!c) return; if (NSN == CSN) { int k = CSN ? CSN * 2 : 64; samn *x = (samn *)realloc(SN, (size_t)k * sizeof *x); if (!x) return; SN = x; CSN = k; }
  nk_name(c, sz, SN[NSN].name, sizeof SN[NSN].name); char t[48]; ft_iso(r64(c + 4), t, sizeof t); if (strlen(t) < 19) SN[NSN].t[0] = 0; else snprintf(SN[NSN].t, sizeof SN[NSN].t, "%.19sZ", t); NSN++; }
static void sam_names(void) {
  char p[PM]; hive h; memset(&h, 0, sizeof h); snprintf(p, sizeof p, "%s\\raw\\files\\%c\\Windows\\System32\\config\\SAM", WORK, DRV[0]); if (!exists(p) || !hive_load(p, &h)) return;
  uint32_t k = hfind(&h, r32(h.d + 0x24), "SAM\\Domains\\Account\\Users\\Names"); if (k != 0xFFFFFFFFu) hsubs(&h, k, sam_cb, NULL); free(h.d); }
static void acc_flag(char *f, size_t n, const char *t) { size_t k = strlen(f); snprintf(f + k, n - k, "%s%s", k ? "; " : "", t); }
static void parse_accounts(void) {
  const char *what = "accounts: enabled, locked, password set and reset, created"; char p[PM]; snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); acc_events(); sam_names();
  snprintf(p, sizeof p, "%s\\parsed\\accounts.csv", WORK); FILE *o = fopen_u(p, L"wb"); if (!o) { item("PARSE-ACC", what, "FAILED", "cannot write"); return; }
  fprintf(o, "name,status,locked_since_utc,locked_until_utc,password_last_set_utc,last_password_reset_utc,reset_by,created_utc,created_source,created_by,last_logon_utc,logon_count,bad_password_count,privilege,last_disabled_utc,disabled_by,last_enabled_utc,enabled_by,sid,notes\n");
  long long now = iso_sec(TS_START_UTC); int nflag = 0, del = 0; arst *rs = (arst *)calloc((size_t)(NACC ? NACC : 1), sizeof *rs); int nr = 0; const char *none = AE_SEC ? "none in the logs" : "no Security log";
#define MINE(e, a) ((e)->sid[0] && (a)->sid[0] ? !strcmp((e)->sid, (a)->sid) : !_stricmp((e)->who, (a)->name))
  if (rs) { for (int i = 0; i < NACC; i++) { const aev *r = NULL; for (int j = 0; j < NAE; j++) if (AE[j].id == 4724 && MINE(&AE[j], &ACC[i])) r = &AE[j]; if (r) { rs[nr].who = ACC[i].name; rs[nr].t = iso_sec(r->t); nr++; } } acc_logins(rs, nr); }
  for (int i = 0; i < NACC; i++) { acct *a = &ACC[i]; const aev *cr = NULL, *re = NULL, *dis = NULL, *ena = NULL, *lock = NULL; char fl[700] = "", since[40] = "", until[64] = "", cre[40] = "", src[80] = "", b[300];
    for (int j = 0; j < NAE; j++) { const aev *e = &AE[j]; if (!MINE(e, a)) continue; if (e->id == 4720) cr = e; else if (e->id == 4724) re = e; else if (e->id == 4725) dis = e; else if (e->id == 4722) ena = e; else if (e->id == 4740) lock = e; else if (e->id == 4767) lock = NULL; else if (e->id == 4781) { snprintf(b, sizeof b, "renamed from %s on %s by %s", e->from, e->t, e->by); acc_flag(fl, sizeof fl, b); } }
    if (cr) { snprintf(cre, sizeof cre, "%s", cr->t); strcpy(src, "event 4720"); }
    for (int j = 0; !cre[0] && j < NSN; j++) if (!_stricmp(SN[j].name, a->name) && SN[j].t[0]) { snprintf(cre, sizeof cre, "%s", SN[j].t); strcpy(src, "SAM key time (estimate)"); }
    if (!cre[0]) { char pr[PM]; wchar_t w[PM]; WIN32_FILE_ATTRIBUTE_DATA ad; snprintf(pr, sizeof pr, "%s\\Users\\%s", DRV, a->name); u2wp(pr, w, PM); if (GetFileAttributesExW(w, GetFileExInfoStandard, &ad)) { ft_str(&ad.ftCreationTime, cre, sizeof cre); strcpy(src, "profile folder (weak: first login)"); } else strcpy(src, "unknown"); }
    if (a->locked) { if (lock) { snprintf(since, sizeof since, "%s", lock->t); if (LOCK_SEC == 0xFFFFFFFFu) strcpy(until, "an administrator unlocks it"); else sec_iso(iso_sec(lock->t) + (long long)LOCK_SEC, until, sizeof until); if (lock->from[0]) { snprintf(b, sizeof b, "locked by failed logins from %s", lock->from); acc_flag(fl, sizeof fl, b); } } else strcpy(since, none); }
    if (cre[0] && cr && now && now - iso_sec(cre) < 30LL * 86400) { acc_flag(fl, sizeof fl, "CHECK: created in the last 30 days"); nflag++; }
    else if (cre[0] && !strncmp(src, "SAM", 3) && now && now - iso_sec(cre) < 30LL * 86400) acc_flag(fl, sizeof fl, "account key written in the last 30 days (created or renamed)");
    if (dis && ena && strcmp(ena->t, dis->t) > 0) { acc_flag(fl, sizeof fl, "CHECK: was disabled, then enabled again"); nflag++; }
    for (int j = 0; j < nr; j++) if (rs[j].who == a->name && rs[j].first[0]) { snprintf(b, sizeof b, "CHECK: login at %s, %lld minutes after the password reset", rs[j].first, (iso_sec(rs[j].first) - rs[j].t) / 60); acc_flag(fl, sizeof fl, b); nflag++; }
    csvq(o, a->name); fprintf(o, ",%s%s,%s,%s,%s,%s,", a->enabled ? "enabled" : "disabled", a->locked ? ", locked" : "", since, until, a->pwset[0] ? a->pwset : "never", re ? re->t : none); csvq(o, re ? re->by : ""); fprintf(o, ",%s,%s,", cre[0] ? cre : "unknown", src); csvq(o, cr ? cr->by : "");
    fprintf(o, ",%s,%lu,%lu,%s,%s,", a->last[0] ? a->last : "never", a->logons, a->bad, a->priv, dis ? dis->t : ""); csvq(o, dis ? dis->by : ""); fprintf(o, ",%s,", ena ? ena->t : ""); csvq(o, ena ? ena->by : ""); fprintf(o, ",%s,", a->sid); csvq(o, fl); fputc('\n', o); }
  /* accounts that the logs show as deleted */
  for (int j = 0; j < NAE; j++) { const aev *e = &AE[j], *cr = NULL, *re = NULL; if (e->id != 4726) continue; int here = 0; for (int i = 0; i < NACC; i++) if (MINE(e, &ACC[i])) here = 1; if (here) continue;
    for (int k = 0; k < j; k++) if (AE[k].sid[0] && e->sid[0] ? !strcmp(AE[k].sid, e->sid) : !_stricmp(AE[k].who, e->who)) { if (AE[k].id == 4720) cr = &AE[k]; else if (AE[k].id == 4724) re = &AE[k]; }
    char b[400]; snprintf(b, sizeof b, "deleted on %s by %s%s", e->t, e->by, cr ? "; CHECK: created and deleted in the period of the logs" : ""); if (cr) nflag++;
    csvq(o, e->who); fprintf(o, ",deleted,,,,%s,", re ? re->t : none); csvq(o, re ? re->by : ""); fprintf(o, ",%s,%s,", cr ? cr->t : "unknown", cr ? "event 4720" : "unknown"); csvq(o, cr ? cr->by : ""); fprintf(o, ",,,,,,,,,%s,", e->sid); csvq(o, b); fputc('\n', o); del++; }
  fclose(o);
  if (NAE) { snprintf(p, sizeof p, "%s\\parsed\\account-events.csv", WORK); FILE *f = fopen_u(p, L"wb"); if (f) { fprintf(f, "time_utc,event_id,what,account,sid,by,from_computer_or_old_name\n"); for (int j = 0; j < NAE; j++) { fprintf(f, "%s,%u,%s,", AE[j].t, AE[j].id, aev_name(AE[j].id)); csvq(f, AE[j].who); fprintf(f, ",%s,", AE[j].sid); csvq(f, AE[j].by); fputc(',', f); csvq(f, AE[j].from); fputc('\n', f); } fclose(f); } }
  char d[400]; snprintf(d, sizeof d, "accounts.csv, %d accounts, %d deleted accounts seen in the logs, %d notes to check; account-events.csv, %d events%s%s", NACC, del, nflag, NAE, AE_FIRST[0] ? "; the Security log starts at " : "; no Security log was read", AE_FIRST);
  if (IS_DC) { size_t k = strlen(d); snprintf(d + k, sizeof d - k, "; this is a domain controller: the accounts are domain accounts"); }
  free(rs); item("PARSE-ACC", what, NACC || del ? "OK" : "EMPTY", d); }
#undef MINE
#pragma GCC diagnostic pop
