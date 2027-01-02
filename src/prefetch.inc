/* prefetch.inc - parses the COPIED Prefetch files (*.pf) into parsed\prefetch.csv. Versions 17 (XP/2003), 23 (Vista/7), 26 (8.1), 30 (10/11).
 * Windows 10 and later store the file XPRESS-Huffman compressed ("MAM" header); it is expanded with ntdll's RtlDecompressBufferEx (present on exactly those systems). */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"

static void ft_iso(uint64_t ft, char *o, size_t on) {
  o[0] = 0; if (!ft) return; FILETIME f; f.dwLowDateTime = (DWORD)ft; f.dwHighDateTime = (DWORD)(ft >> 32); SYSTEMTIME st;
  if (FileTimeToSystemTime(&f, &st)) snprintf(o, on, "%04d-%02d-%02dT%02d:%02d:%02d.%07lluZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, (unsigned long long)(ft % 10000000ULL));
}
static unsigned char *pf_load(const char *path, uint32_t *len, int *compressed) {
  wchar_t w[PM]; u2wp(path, w, PM); HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return NULL;
  DWORD sz = GetFileSize(h, NULL); if (sz < 84 || sz > (64u << 20)) { CloseHandle(h); return NULL; } unsigned char *b = (unsigned char *)malloc(sz + 16); DWORD got = 0;
  if (!b || !ReadFile(h, b, sz, &got, NULL) || got != sz) { CloseHandle(h); free(b); return NULL; } CloseHandle(h); *compressed = 0;
  if (!memcmp(b, "MAM", 3)) {                                                                  /* compressed */
    *compressed = 1; uint32_t us = r32(b + 4); if (us < 84 || us > (64u << 20)) { free(b); return NULL; }
    typedef LONG (WINAPI *ws_t)(USHORT, PULONG, PULONG); typedef LONG (WINAPI *de_t)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);
    HMODULE nt = GetModuleHandleA("ntdll.dll"); ws_t wsf = (ws_t)(void *)GetProcAddress(nt, "RtlGetCompressionWorkSpaceSize"); de_t dec = (de_t)(void *)GetProcAddress(nt, "RtlDecompressBufferEx");
    if (!wsf || !dec) { free(b); return NULL; } ULONG wsz = 0, fws = 0; if (wsf(4, &wsz, &fws) != 0) { free(b); return NULL; }
    unsigned char *out = (unsigned char *)malloc(us + 16), *wk = (unsigned char *)malloc(wsz + 16); ULONG fin = 0; LONG rc = (out && wk) ? dec(4, out, us, b + 8, sz - 8, &fin, wk) : -1; free(wk); free(b);
    if (rc != 0 || fin < 84) { free(out); return NULL; } *len = fin; return out; }
  *len = sz; return b;
}
static int pf_one(const char *path, const char *name, FILE *out) {
  uint32_t n = 0; int comp = 0; unsigned char *b = pf_load(path, &n, &comp); if (!b) return 0; if (memcmp(b + 4, "SCCA", 4)) { free(b); return 0; }
  uint32_t ver = r32(b); char *exe = NULL; { uint32_t k = 0; while (k < 60 && r16(b + 16 + k) ) k += 2; u16_to_utf8(b + 16, k / 2, &exe); }
  uint32_t hash = r32(b + 76), fn_off = r32(b + 100), fn_sz = r32(b + 104), vol_off = r32(b + 108), vol_cnt = r32(b + 112), met_off = r32(b + 84);
  uint64_t runs[8]; memset(runs, 0, sizeof runs); uint32_t rc = 0; int nr = 1;
  if (ver == 17) { runs[0] = r64(b + 120); rc = r32(b + 144); }
  else if (ver == 23) { runs[0] = r64(b + 128); rc = r32(b + 144); }
  else if (ver == 26) { nr = 8; for (int i = 0; i < 8; i++) runs[i] = r64(b + 128 + i * 8); rc = r32(b + 208); }
  else if (ver == 30 || ver == 31) { nr = 8; for (int i = 0; i < 8; i++) runs[i] = r64(b + 128 + i * 8); rc = met_off >= 304 ? r32(b + 208) : r32(b + 200); }
  else { free(b); free(exe); return 0; }
  csv_text(out, name); fputc(',', out); csv_text(out, exe ? exe : ""); fprintf(out, ",%08X,%u,%lu,%s", (unsigned)hash, (unsigned)ver, (unsigned long)rc, comp ? "yes" : "no");
  for (int i = 0; i < 8; i++) { char t[48]; ft_iso(i < nr ? runs[i] : 0, t, sizeof t); fprintf(out, ",%s", t); }
  fputc(',', out); char *vols = NULL; uint32_t vsz = ver == 17 ? 40 : (ver >= 30 ? 96 : 104);
  if (vol_off && vol_off + vol_cnt * vsz <= n && vol_cnt < 64) for (uint32_t i = 0; i < vol_cnt; i++) { const unsigned char *v = b + vol_off + i * vsz; uint32_t po = r32(v), pc = r32(v + 4); char t[48], ser[24];
      ft_iso(r64(v + 8), t, sizeof t); snprintf(ser, sizeof ser, "%08X", (unsigned)r32(v + 16)); if (vols) sappend(&vols, " | ", 3); if (vol_off + po + pc * 2 <= n) u16_to_utf8(b + vol_off + po, pc, &vols);
      sappend(&vols, " serial=", 8); sappend(&vols, ser, strlen(ser)); sappend(&vols, " created=", 9); sappend(&vols, t, strlen(t)); }
  csv_text(out, vols ? vols : ""); free(vols); fputc(',', out);
  char *files = NULL; int nf = 0; if (fn_off && fn_off + fn_sz <= n) { uint32_t i = 0; while (i + 2 <= fn_sz) { uint32_t j = i; while (j + 2 <= fn_sz && r16(b + fn_off + j)) j += 2; if (j > i) { if (files) sappend(&files, " | ", 3); if (!files || strlen(files) < 60000) u16_to_utf8(b + fn_off + i, (j - i) / 2, &files); nf++; } i = j + 2; } }
  fprintf(out, "%d,", nf); csv_text(out, files ? files : ""); fputc('\n', out); free(files); free(exe); free(b); return 1;
}
static void pf_find(const char *dir, char (*names)[PM], int *n, int max) {
  wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; char nm[PM], sub[PM]; u2wp(dir, wd, PM); _snwprintf(w, PM, L"%ls\\*", wd); HANDLE h = FindFirstFileW(w, &fd); if (h == INVALID_HANDLE_VALUE) return;
  do { if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue; w2u(fd.cFileName, nm, sizeof nm); snprintf(sub, sizeof sub, "%s\\%s", dir, nm);
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) pf_find(sub, names, n, max); }
    else { size_t l = wcslen(fd.cFileName); if (l > 3 && !_wcsicmp(fd.cFileName + l - 3, L".pf") && *n < max) { snprintf(names[*n], PM, "%s", sub); (*n)++; } } } while (FindNextFileW(h, &fd));
  FindClose(h);
}
static unsigned char *file_all(const char *path, uint32_t *len);
static int pf_zero(const char *path) {   /* 1 = a 4096-byte block of the file is only zeros: Windows had written the file but its content was not (completely) on the disk yet */
  uint32_t n = 0; int z = 0; unsigned char *b = file_all(path, &n); if (!b) return 0;
  for (uint32_t i = 0; i < n && !z; i += 4096) { uint32_t e = n - i < 4096 ? n : i + 4096, k = i; while (k < e && !b[k]) k++; z = k == e; }
  free(b); return z; }
static int pf_recent(const char *copy) {   /* 1 = Windows wrote the original file in the 2 minutes before the copy, or later: the copy can hold a part of the old content */
  const char *r = strstr(copy, "\\raw\\files\\"); if (!r) return 0; r += 11; if (!r[0] || r[1] != '\\') return 0;
  char live[PM]; snprintf(live, sizeof live, "%c:%s", r[0], r + 1); wchar_t w[PM]; WIN32_FILE_ATTRIBUTE_DATA l, c;
  u2wp(live, w, PM); if (!GetFileAttributesExW(w, GetFileExInfoStandard, &l)) return 0;
  u2wp(copy, w, PM); if (!GetFileAttributesExW(w, GetFileExInfoStandard, &c)) return 0;
  uint64_t lt = ((uint64_t)l.ftLastWriteTime.dwHighDateTime << 32) | l.ftLastWriteTime.dwLowDateTime, ct = ((uint64_t)c.ftLastWriteTime.dwHighDateTime << 32) | c.ftLastWriteTime.dwLowDateTime;
  return lt + 1200000000ULL >= ct; }
static void parse_prefetch_all(void) {
  static char names[2000][PM]; int n = 0; char root[PM], od[PM], p[PM]; snprintf(root, sizeof root, "%s\\raw\\files", WORK); pf_find(root, names, &n, 2000);
  if (!n) { item("PARSE-PF", "Prefetch parsed to CSV", "NOT_FOUND", "no .pf copy to parse"); return; }
  snprintf(od, sizeof od, "%s\\parsed", WORK); dir_make(od); snprintf(p, sizeof p, "%s\\parsed\\prefetch.csv", WORK); FILE *o = fopen_u(p, L"wb"); if (!o) { item("PARSE-PF", "Prefetch parsed to CSV", "FAILED", "cannot write"); return; }
  static const char hd[] = "file,exe_name,prefetch_hash,version,run_count,compressed,last_run_1,last_run_2,last_run_3,last_run_4,last_run_5,last_run_6,last_run_7,last_run_8,volumes,files_loaded_count,files_loaded\n"; fputs(hd, o); int ok = 0, bad = 0, late = 0, prev = 0; FILE *o2 = NULL; char nm[400]; size_t nl = 0; nm[0] = 0;
  for (int i = 0; i < n && !STOP; i++) { const char *bn = strrchr(names[i], '\\'); bn = bn ? bn + 1 : names[i]; int ow = old_win(names[i]); prev += ow; if (ow && !o2) { snprintf(p, sizeof p, "%s\\parsed\\prefetch-windows-old.csv", WORK); o2 = fopen_u(p, L"wb"); if (o2) fputs(hd, o2); }
    FILE *to = ow ? o2 : o; if (!to) { bad++; continue; } if (pf_one(names[i], bn, to)) ok++; else { if (pf_zero(names[i]) || pf_recent(names[i])) late++; else bad++; if (nl < 240) nl += (size_t)snprintf(nm + nl, sizeof nm - nl, "%s%.120s", nl ? ", " : "", bn); } }
  fclose(o); if (o2) fclose(o2);
  char d[1000]; int k = snprintf(d, sizeof d, "parsed\\prefetch.csv, %d files parsed, %d not readable (unknown version or damaged)", ok, bad); if (late) snprintf(d + k, sizeof d - (size_t)k, "; %d written by Windows moments before the copy, content not completely on the disk yet", late);
  if (prev) { size_t q = strlen(d); snprintf(d + q, sizeof d - q, "; %d from Windows.old in prefetch-windows-old.csv", prev); }
  if (nl) { size_t q = strlen(d); snprintf(d + q, sizeof d - q, " (%s%s)", nm, bad + late > 1 && nl >= 240 ? ", ..." : ""); }
  item("PARSE-PF", "Prefetch files parsed to CSV (run counts, last 8 run times, volumes, files loaded)", ok ? (bad || late ? "PARTIAL" : "OK") : "FAILED", d);
}
#pragma GCC diagnostic pop
