/* image.inc - "c0f.exe --image E:": the Windows on drive E: is examined, not this computer. E: is a mounted disk image or a disk from another
 * computer. Files, $MFT, USN journal and the registry hives are read from that drive. Everything that asks the running Windows is skipped.
 * The facts of the examined system come from its own SYSTEM and SOFTWARE hives. Included by c0f.c after hive.inc. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"
typedef struct { const char *want; char *o; size_t n; uint64_t num; int ty; } ival;
static void ival_cb(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  ival *v = (ival *)a; if (v->ty || _stricmp(name, v->want)) return;
  v->ty = (int)type ? (int)type : -1; if (!d) return;
  if (type == 1 || type == 2 || type == 7) { wchar_t w[600]; uint32_t c = n / 2 < 599 ? n / 2 : 599; memcpy(w, d, c * 2u); w[c] = 0; if (v->o) w2u(w, v->o, (int)v->n); }   /* REG_MULTI_SZ: the first text */
  else if (type == 4 && n >= 4) v->num = r32(d); else if (n >= 8) v->num = (uint64_t)r32(d) | (uint64_t)r32(d + 4) << 32; }
/* a value of a loaded hive file: its type, 0 = not there */
static int hval(hive *h, uint32_t key, const char *name, char *o, size_t n, uint64_t *num) {
  ival v = { name, o, n, 0, 0 }; if (o) o[0] = 0;
  if (key == 0xFFFFFFFFu) return 0;
  hvalues(h, key, ival_cb, &v); if (num) *num = v.num;
  return v.ty; }

static hive IH[2]; static uint32_t IH_CS = 1;                         /* SYSTEM, SOFTWARE of the image */
static char IMG_ROOT = 'C';                                           /* the letter that the system drive had on the examined computer */
static uint32_t img_key(const char *sub, hive **h) {                  /* the same names as in the live registry */
  char p[500]; if (!_strnicmp(sub, "SYSTEM\\", 7)) { *h = &IH[0]; if (!_strnicmp(sub + 7, "CurrentControlSet", 17)) snprintf(p, sizeof p, "ControlSet%03u%s", (unsigned)IH_CS, sub + 24); else snprintf(p, sizeof p, "%s", sub + 7); } else if (!_strnicmp(sub, "SOFTWARE\\", 9)) { *h = &IH[1]; snprintf(p, sizeof p, "%s", sub + 9); } else return 0xFFFFFFFFu;
  return (*h)->d ? hfind(*h, r32((*h)->d + 0x24), p) : 0xFFFFFFFFu; }
static int img_get(const char *sub, const char *name, char *o, size_t n, uint64_t *num) { hive *h = NULL; uint32_t k = img_key(sub, &h); if (k == 0xFFFFFFFFu) { if (o) o[0] = 0; return 0; } return hval(h, k, name, o, n, num); }
static int img_dw(const char *sub, const char *name, DWORD *out) { uint64_t v = 0; if (img_get(sub, name, NULL, 0, &v) != 4) return 0; *out = (DWORD)v; return 1; }
static void cnt_cb(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) { (void)name; (void)type; (void)d; (void)n; ++*(int *)a; }
static int img_nvalues(const char *sub) { hive *h = NULL; uint32_t k = img_key(sub, &h); int c = 0; if (k == 0xFFFFFFFFu) return -1; hvalues(h, k, cnt_cb, &c); return c; }
/* account names: this computer does not know the accounts of the examined one, its list of profiles does */
static struct { char sid[190], name[200]; } IMGU[300]; static int NIMGU;
static void imgu_cb(hive *h, uint32_t child, void *a) { (void)a; uint32_t sz; const unsigned char *c = hnk(h, child, &sz); char p[600]; if (!c || NIMGU >= 300) return; nk_name(c, sz, IMGU[NIMGU].sid, sizeof IMGU[0].sid); hval(h, child, "ProfileImagePath", p, sizeof p, NULL); const char *b = strrchr(p, '\\'); if (!p[0]) return; snprintf(IMGU[NIMGU].name, sizeof IMGU[0].name, "%.199s", b ? b + 1 : p); NIMGU++; }
static int img_user(PSID sid, char *o, size_t n) {
  LPWSTR w = NULL; char s[200]; if (!NIMGU || !ConvertSidToStringSidW(sid, &w)) return 0;
  w2u(w, s, sizeof s); LocalFree(w); if (strncmp(s, "S-1-5-21-", 9)) return 0;                   /* the well-known accounts have the same SID everywhere */
  for (int i = 0; i < NIMGU; i++) if (!_stricmp(IMGU[i].sid, s)) { snprintf(o, n, "%s (profile of %s)", s, IMGU[i].name); return 1; }
  snprintf(o, n, "%s", s); return 1; }
#define NTCV "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
#define TCPP "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"
/* before anything else: is there a Windows on that drive, and whose is it? 0 = stop */
static int image_init(const char *arg) {
  char p[PM], nm[200], b[300], v[40]; uint64_t n = 0, maj = 0, min = 0; wchar_t sd[PM]; static const char *const win[] = { "Windows", "WINNT" };
  if (!isalpha((unsigned char)arg[0]) || (arg[1] && strcmp(arg + 1, ":") && strcmp(arg + 1, ":\\"))) { fprintf(stderr, "[C0F] ERROR: --image needs the drive letter of the mounted image, for example: c0f.exe --image E:\n"); return 0; }
  DRV[0] = (char)toupper((unsigned char)arg[0]); DRV[1] = ':'; DRV[2] = 0;
  if (GetSystemDirectoryW(sd, PM) && (wchar_t)DRV[0] == towupper(sd[0])) { fprintf(stderr, "[C0F] ERROR: %s is the system drive of this computer. --image is for a mounted image or a disk of another computer. For this computer start c0f.exe without it.\n", DRV); return 0; }
  int ok = 0; for (int i = 0; i < 2 && !ok; i++) { snprintf(p, sizeof p, "%s\\%s\\System32\\config\\SYSTEM", DRV, win[i]); if (!exists(p)) continue; ok = 1; if (!hive_load(p, &IH[0])) fprintf(stderr, "[C0F] WARNING: cannot read %s (damaged, or no administrator rights): the facts of the examined system will be missing\n", p); snprintf(p, sizeof p, "%s\\%s\\System32\\config\\SOFTWARE", DRV, win[i]); hive_load(p, &IH[1]); }
  if (!ok) { fprintf(stderr, "[C0F] ERROR: no Windows system on drive %s (%s\\Windows\\System32\\config\\SYSTEM not found). Mount the image with its Windows partition as a drive letter, read-only. A BitLocker partition must be unlocked first.\n", DRV, DRV); return 0; }
  snprintf(IMG_ON, sizeof IMG_ON, "%s", HOST_RAW); OPT_NORAM = 1;
  if (IH[0].d) { uint32_t cur = 1; uint32_t s = hfind(&IH[0], r32(IH[0].d + 0x24), "Select"); if (s != 0xFFFFFFFFu) hvalues(&IH[0], s, sel_val, &cur); IH_CS = cur && cur < 10 ? cur : 1; }
  if (!img_get(TCPP, "Hostname", nm, sizeof nm, NULL) || !nm[0]) img_get("SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName", nm, sizeof nm, NULL);
  size_t j = 0; snprintf(HOST_RAW, sizeof HOST_RAW, "%.63s", nm); for (const unsigned char *c = (const unsigned char *)nm; *c && *c != '.' && j < 60; c++) HOST[j++] = isalnum(*c) || *c == '_' || *c == '-' ? (char)*c : '-';
  HOST[j] = 0; if (!j) { snprintf(HOST, sizeof HOST, "image-%c", DRV[0]); snprintf(HOST_RAW, sizeof HOST_RAW, "%s", HOST); }
  strcpy(HOSTIP, "image");
  if (img_get(NTCV, "ProductName", b, sizeof b, NULL) && b[0]) snprintf(OSNAME, sizeof OSNAME, "%.250s", b); else strcpy(OSNAME, "Windows");
  if (!img_get(NTCV, "CurrentBuildNumber", b, sizeof b, NULL)) img_get(NTCV, "CurrentBuild", b, sizeof b, NULL);
  if (atoi(b) >= 22000 && !strncmp(OSNAME, "Windows 10", 10)) OSNAME[9] = '1';
  if (img_get(NTCV, "CurrentMajorVersionNumber", NULL, 0, &maj) == 4) { img_get(NTCV, "CurrentMinorVersionNumber", NULL, 0, &min); snprintf(v, sizeof v, "%u.%u", (unsigned)maj, (unsigned)min); } else if (!img_get(NTCV, "CurrentVersion", v, sizeof v, NULL)) strcpy(v, "?");
  snprintf(OSVER, sizeof OSVER, "%.20s.%.20s", v, b[0] ? b : "?");
  if (img_get("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", "PROCESSOR_ARCHITECTURE", b, sizeof b, NULL)) snprintf(ARCH, sizeof ARCH, "%s", !_stricmp(b, "AMD64") ? "x86_64" : !_stricmp(b, "ARM64") ? "arm64" : "x86");   /* IS64 stays that of this computer: it chooses the kit programs */
  if (img_get(NTCV, "SystemRoot", b, sizeof b, NULL) && b[1] == ':') IMG_ROOT = (char)toupper((unsigned char)b[0]);
  { hive *h = NULL; uint32_t k = img_key(NTCV "\\ProfileList", &h); if (k != 0xFFFFFFFFu) hsubs(h, k, imgu_cb, NULL); }
  (void)n; return 1; }
/* ---- live\image-facts.csv */
static FILE *IF; static int NIF;
static void ifact(const char *k, const char *v) { if (!v[0] || !IF) return; csvq(IF, k); fputc(',', IF); csvq(IF, v); fputc('\n', IF); NIF++; }
static void ifget(const char *k, const char *sub, const char *name) { char b[700]; uint64_t n = 0; int t = img_get(sub, name, b, sizeof b, &n); if (t == 4) snprintf(b, sizeof b, "%llu", (unsigned long long)n); if (t) ifact(k, b); }
static void iface_cb(hive *h, uint32_t child, void *a) {
  (void)a; char ip[200], sv[200], ns[300], gw[200], t[1000]; if ((hval(h, child, "DhcpIPAddress", ip, sizeof ip, NULL) && ip[0] && strcmp(ip, "0.0.0.0"))) { hval(h, child, "DhcpServer", sv, sizeof sv, NULL); hval(h, child, "DhcpNameServer", ns, sizeof ns, NULL); snprintf(t, sizeof t, "%s (DHCP server %s, DNS %s)", ip, sv, ns); ifact("ip_address", t); }
  if (hval(h, child, "IPAddress", ip, sizeof ip, NULL) && ip[0] && strcmp(ip, "0.0.0.0")) { hval(h, child, "DefaultGateway", gw, sizeof gw, NULL); hval(h, child, "NameServer", ns, sizeof ns, NULL); snprintf(t, sizeof t, "%s (fixed, gateway %s, DNS %s)", ip, gw, ns); ifact("ip_address", t); } }
static void image_facts(void) {
  const char *what = "facts of the examined Windows, from its registry"; char b[700], t[48]; uint64_t n = 0; FILETIME ft; wchar_t rt[8], lb[128] = L"", fs[64] = L""; DWORD ser = 0;
  IF = csvopen("image-facts.csv", "key,value"); if (!IF) { item("IMG-FACTS", what, "FAILED", "cannot write"); return; }
  ifact("drive", DRV); ifact("examined_on_computer", IMG_ON); _snwprintf(rt, 8, L"%hs\\", DRV); if (GetVolumeInformationW(rt, lb, 128, &ser, NULL, NULL, fs, 64)) { w2u(fs, b, sizeof b); ifact("file_system", b); w2u(lb, b, sizeof b); ifact("volume_label", b); snprintf(b, sizeof b, "%04lX-%04lX", (unsigned long)(ser >> 16), (unsigned long)(ser & 0xffff)); ifact("volume_serial", b); }
  int base = NIF; ifget("computer_name", "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", "ComputerName"); ifget("host_name", TCPP, "Hostname"); ifget("domain", TCPP, "Domain"); ifget("dhcp_domain", TCPP, "DhcpDomain");
  ifact("os_name", OSNAME); ifact("os_version", OSVER); ifact("architecture", ARCH); ifget("os_release", NTCV, "DisplayVersion"); ifget("os_release_id", NTCV, "ReleaseId"); ifget("update_revision", NTCV, "UBR"); ifget("service_pack", NTCV, "CSDVersion"); ifget("edition", NTCV, "EditionID"); ifget("product_type", "SYSTEM\\CurrentControlSet\\Control\\ProductOptions", "ProductType"); ifget("system_root", NTCV, "SystemRoot");
  if (img_get(NTCV, "InstallDate", NULL, 0, &n) == 4 && n) { uint64_t v = (n + 11644473600ULL) * 10000000ULL; ft.dwLowDateTime = (DWORD)v; ft.dwHighDateTime = (DWORD)(v >> 32); ft_str(&ft, t, sizeof t); ifact("installed_utc", t); }
  if (img_get("SYSTEM\\CurrentControlSet\\Control\\Windows", "ShutdownTime", NULL, 0, &n) && n) { ft.dwLowDateTime = (DWORD)n; ft.dwHighDateTime = (DWORD)(n >> 32); ft_str(&ft, t, sizeof t); ifact("last_shutdown_utc", t); }
  ifget("registered_owner", NTCV, "RegisteredOwner"); ifget("registered_organization", NTCV, "RegisteredOrganization");
  const char *tz = "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation"; char z[300]; if (!img_get(tz, "TimeZoneKeyName", z, sizeof z, NULL)) img_get(tz, "StandardName", z, sizeof z, NULL);
  ifact("time_zone", z); snprintf(b, sizeof b, NTCV "\\Time Zones\\%.200s", z); if (z[0] && z[0] != '@') ifget("time_zone_cities", b, "Display");
  if (img_get(tz, "ActiveTimeBias", NULL, 0, &n) == 4) { int m = -(int)(int32_t)(uint32_t)n; snprintf(b, sizeof b, "UTC%c%02d:%02d", m < 0 ? '-' : '+', abs(m) / 60, abs(m) % 60); ifact("utc_offset_at_last_use", b); }
  static const char *const hw[][2] = { { "SystemManufacturer", "computer_maker" }, { "SystemProductName", "computer_model" }, { "BIOSVersion", "bios_version" }, { "BIOSReleaseDate", "bios_date" } }; for (size_t i = 0; i < sizeof hw / sizeof hw[0]; i++) ifget(hw[i][1], "SYSTEM\\CurrentControlSet\\Control\\SystemInformation", hw[i][0]);
  { hive *h = NULL; uint32_t k = img_key(TCPP "\\Interfaces", &h); if (k != 0xFFFFFFFFu) hsubs(h, k, iface_cb, NULL); }
  for (int i = 0; i < NIMGU; i++) { snprintf(b, sizeof b, "%s = %s", IMGU[i].name, IMGU[i].sid); ifact("user_profile", b); }
  fclose(IF); IF = NULL; snprintf(b, sizeof b, "image-facts.csv, %d facts of %s, read from drive %s", NIF, HOST, DRV); item("IMG-FACTS", what, NIF > base + 3 ? "OK" : "PARTIAL", NIF > base + 3 ? b : "the registry of the examined Windows could not be read"); }
/* why an item is not run on an image; NULL = it runs */
static const char *img_skip(const char *id) {
  if (!strncmp(id, "LIVE-", 5)) return "disk image: live data of this computer is not collected";
  if (!strcmp(id, "PARSE-BKEYS")) return "disk image: Windows opens these keys only on the running computer for the signed-in user; the key files are in the raw copy";
  if (!strcmp(id, "PARSE-SIGN")) return "disk image: no running programs, services or loaded libraries to check; program files of the users are checked in user-files.csv";
  return NULL; }
#pragma GCC diagnostic pop
