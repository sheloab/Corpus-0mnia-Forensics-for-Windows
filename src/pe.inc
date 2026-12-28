/* pe.inc - facts about program files: sections with entropy, imports, exports, compile time. Included by visib.inc.
 * Works on the bytes of the file only; every offset is checked because the file can be hostile. */
#include <math.h>
typedef struct { const BYTE *b; DWORD n; DWORD sec; WORD ns; } pef;
static int pe_u16(const pef *p, DWORD o, WORD *v) { if (o > p->n || p->n - o < 2) return 0; memcpy(v, p->b + o, 2); return 1; }
static int pe_u32(const pef *p, DWORD o, DWORD *v) { if (o > p->n || p->n - o < 4) return 0; memcpy(v, p->b + o, 4); return 1; }
static DWORD pe_off(const pef *p, DWORD rva) {                       /* file offset of an address, 0 = not in the file */
  for (WORD i = 0; i < p->ns; i++) { DWORD va, rs, ro, s = p->sec + i * 40u; if (!pe_u32(p, s + 12, &va) || !pe_u32(p, s + 16, &rs) || !pe_u32(p, s + 20, &ro)) return 0; if (rva >= va && rva - va < rs) { DWORD o = ro + (rva - va); return o >= ro && o < p->n ? o : 0; } }
  return 0; }
static void pe_name(const pef *p, DWORD o, char *s, size_t n) { size_t k = 0; if (o) while (k + 1 < n && o + k < p->n && p->b[o + k]) { BYTE c = p->b[o + k]; s[k++] = c > 0x20 && c < 0x7f ? (char)c : '?'; } s[k] = 0; }
static double pe_entropy(const BYTE *b, DWORD n) { static DWORD c[256]; memset(c, 0, sizeof c); for (DWORD i = 0; i < n; i++) c[b[i]]++; double e = 0; for (int i = 0; i < 256; i++) if (c[i]) { double q = (double)c[i] / n; e -= q * log(q) / 0.69314718055994531; } return e; }
static FILE *PEF; static int NPEF;
static void pe_row(const char *path, const char *sha, int names) {
  if (!PEF) return;
  HANDLE h = open_ro(path); if (h == INVALID_HANDLE_VALUE) return;
  LARGE_INTEGER li; DWORD got = 0, n; if (!GetFileSizeEx(h, &li) || li.QuadPart < 256) { CloseHandle(h); return; }
  n = li.QuadPart > (64LL << 20) ? 64u << 20 : (DWORD)li.QuadPart; BYTE *b = (BYTE *)malloc(n); BOOL ok = b && ReadFile(h, b, n, &got, NULL); CloseHandle(h); if (!ok || got < 256) { free(b); return; }
  pef p = { b, got, 0, 0 }; DWORD nt = 0, sig = 0, ts = 0, ep = 0, isz = 0, end = 0, nd = 0; WORD mach = 0, so = 0, ch = 0, mg = 0, ss = 0;
  if (!pe_u32(&p, 0x3c, &nt) || nt > got - 200 || !pe_u32(&p, nt, &sig) || sig != 0x4550) { free(b); return; }
  pe_u16(&p, nt + 4, &mach); pe_u16(&p, nt + 6, &p.ns); pe_u32(&p, nt + 8, &ts); pe_u16(&p, nt + 20, &so); pe_u16(&p, nt + 22, &ch); pe_u16(&p, nt + 24, &mg); pe_u32(&p, nt + 40, &ep); pe_u32(&p, nt + 80, &isz); pe_u16(&p, nt + 92, &ss); p.sec = nt + 24 + so; if (p.ns > 96) p.ns = 96;
  int w64 = mg == 0x20b; DWORD dd = nt + 24 + (w64 ? 112u : 96u); pe_u32(&p, dd - 4, &nd); static char sec[8000], im[40000], ex[12000]; size_t k = 0; double mx = 0; sec[0] = im[0] = ex[0] = 0;
  for (WORD i = 0; i < p.ns; i++) { DWORD s = p.sec + i * 40u, vs = 0, rs = 0, ro = 0, fl = 0; if (s + 40 > got) break; char nm[9]; memcpy(nm, b + s, 8); nm[8] = 0; for (char *q = nm; *q; q++) if (*q < 0x21 || *q > 0x7e) *q = '?';
    pe_u32(&p, s + 8, &vs); pe_u32(&p, s + 16, &rs); pe_u32(&p, s + 20, &ro); pe_u32(&p, s + 36, &fl); double e = 0; if (ro < got && rs) { DWORD l = rs > got - ro ? got - ro : rs; e = pe_entropy(b + ro, l); } if (e > mx) mx = e;
    if (rs && ro < 0xffffffffu - rs && ro + rs > end) end = ro + rs;
    if (k + 80 < sizeof sec) k += (size_t)snprintf(sec + k, sizeof sec - k, "%s%s size=%lu entropy=%.2f %s%s%s", k ? " | " : "", nm, (unsigned long)rs, e, fl & 0x40000000u ? "r" : "-", fl & 0x80000000u ? "w" : "-", fl & 0x20000000u ? "x" : "-"); }
  DWORD r = 0; int ndll = 0, nfun = 0, net = 0; k = 0;
  if (nd > 14 && pe_u32(&p, dd + 14 * 8, &r) && r) net = 1;
  if (nd > 1 && pe_u32(&p, dd + 8, &r) && r) { DWORD o = pe_off(&p, r); for (int i = 0; o && i < 1000; i++) { DWORD oft = 0, nr = 0, ft = 0; if (!pe_u32(&p, o + i * 20u, &oft) || !pe_u32(&p, o + i * 20u + 12, &nr) || !pe_u32(&p, o + i * 20u + 16, &ft) || !nr) break;
      char dn[200]; pe_name(&p, pe_off(&p, nr), dn, sizeof dn); ndll++; if (names && k + 260 < sizeof im) k += (size_t)snprintf(im + k, sizeof im - k, "%s%s:", k ? " | " : "", dn);
      DWORD t = pe_off(&p, oft ? oft : ft); for (int j = 0; t && j < 20000; j++) { DWORD lo = 0, hi = 0; if (!pe_u32(&p, t + j * (w64 ? 8u : 4u), &lo) || (w64 && !pe_u32(&p, t + j * 8u + 4, &hi)) || (!lo && !hi)) break;
        nfun++; if (!names || k + 260 >= sizeof im) continue;
        char fn[200]; if ((w64 ? hi : lo) & 0x80000000u) snprintf(fn, sizeof fn, "#%u", (unsigned)(lo & 0xffff)); else { DWORD no = pe_off(&p, lo); pe_name(&p, no ? no + 2 : 0, fn, sizeof fn); }
        k += (size_t)snprintf(im + k, sizeof im - k, "%s%s", j ? "," : "", fn); } } }
  DWORD nex = 0, er = 0; if (nd > 0 && pe_u32(&p, dd, &er) && er) { DWORD o = pe_off(&p, er), an = 0; k = 0; if (o && pe_u32(&p, o + 24, &nex) && pe_u32(&p, o + 32, &an)) { DWORD t = pe_off(&p, an); if (names && t) for (DWORD i = 0; i < nex && i < 300 && k + 210 < sizeof ex; i++) { DWORD a = 0; if (!pe_u32(&p, t + i * 4, &a)) break; char fn[200]; pe_name(&p, pe_off(&p, a), fn, sizeof fn); k += (size_t)snprintf(ex + k, sizeof ex - k, "%s%s", k ? "," : "", fn); } } }
  char tb[40]; ULONGLONG t = ((ULONGLONG)ts + 11644473600ULL) * 10000000ULL; FILETIME f; f.dwLowDateTime = (DWORD)t; f.dwHighDateTime = (DWORD)(t >> 32); ft_str(&f, tb, sizeof tb);
  const char *mn = mach == 0x14c ? "x86" : mach == 0x8664 ? "x64" : mach == 0xaa64 ? "ARM64" : mach == 0x1c4 ? "ARM" : "other", *sn = ss == 1 ? "driver or native" : ss == 2 ? "window program" : ss == 3 ? "console program" : ss >= 10 && ss <= 13 ? "EFI" : "other";
  csvq(PEF, path); fprintf(PEF, ",%s,%s%s,%s,%s,%s,0x%lx,%.2f,%lld,%d,%d,%lu,", sha, mn, net ? " .NET" : "", ch & 0x2000 ? "library" : "program", sn, tb, (unsigned long)ep, mx, end && li.QuadPart > (LONGLONG)end ? (long long)(li.QuadPart - (LONGLONG)end) : 0LL, ndll, nfun, (unsigned long)nex);
  csvq(PEF, sec); fputc(',', PEF); csvq(PEF, names ? im : ""); fputc(',', PEF); csvq(PEF, names ? ex : ""); fprintf(PEF, ",%s\n", names ? li.QuadPart > (64LL << 20) ? "only the first 64 MB were read" : "" : "valid Microsoft signature: names are not listed"); NPEF++; free(b); (void)isz; }
static void pe_open(void) { char p[PM]; snprintf(p, sizeof p, "%s\\parsed\\program-files.csv", WORK); int nw = !exists(p); PEF = fopen_u(p, L"ab"); if (PEF && nw) fprintf(PEF, "path,sha256,machine,kind,subsystem,compile_time_utc,entry_point,highest_entropy,bytes_after_last_section,imported_libraries,imported_functions,exported_names,sections,imports,exports,note\n"); }
