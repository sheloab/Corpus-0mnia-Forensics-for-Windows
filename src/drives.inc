/* drives.inc - every drive attached now, and every drive that was connected before.
 * LIVE-DRV : live\drives.csv, live\volumes.csv, live\physical-disks.csv. Only information requests: every disk is opened with no read or write
 *            right, nothing is read from the disk content. The request structures are the same for 32-bit and 64-bit Windows, so this 32-bit
 *            program gets the same answers on both; only KERNEL32 is used (no library that exists in one bit width only).
 * PARSE-DRV: parsed\drive-history.csv from the COPIED registry hives of the computer and of every user, parsed\drive-events.csv from the copied
 *            event logs and the device setup logs. The hives are read by this kit's own reader: no registry view (32/64-bit) is involved. */
#include <winioctl.h>
/* the disk answers must have the same layout in a 32-bit program as in the 64-bit kernel; a difference stops the build */
_Static_assert(sizeof(STORAGE_PROPERTY_QUERY) == 12 && sizeof(STORAGE_DEVICE_NUMBER) == 12 && offsetof(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties) == 36, "storage query layout");
_Static_assert(offsetof(DISK_GEOMETRY_EX, DiskSize) == 24 && offsetof(DISK_GEOMETRY_EX, Data) == 32, "disk size layout");
_Static_assert(sizeof(PARTITION_INFORMATION_EX) == 144 && offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry) == 48 && offsetof(PARTITION_INFORMATION_EX, PartitionLength) == 16, "partition list layout");
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmisleading-indentation"

static const char *bus_name(unsigned b) { static const char *n[] = { "unknown", "SCSI", "ATAPI", "ATA", "FireWire", "SSA", "Fibre Channel", "USB", "RAID", "iSCSI", "SAS", "SATA", "SD card", "MMC", "virtual", "virtual disk file", "Storage Spaces", "NVMe", "SCM", "UFS" }; return b < sizeof n / sizeof n[0] ? n[b] : "unknown"; }
typedef struct { char bus[24], vendor[80], product[160], rev[40], serial[200]; int removable, ok; } sdesc;
static void sd_str(const BYTE *b, DWORD got, DWORD off, char *o, size_t on) {      /* text at an offset of the answer; padded with blanks by most disks */
  o[0] = 0; if (!off || off >= got) return; size_t n = 0; for (DWORD i = off; i < got && b[i] && n + 1 < on; i++) o[n++] = (b[i] >= 32 && b[i] < 127) ? (char)b[i] : '?'; o[n] = 0;
  while (n && o[n - 1] == ' ') o[--n] = 0; size_t s = 0; while (o[s] == ' ') s++; if (s) memmove(o, o + s, n - s + 1);
}
static void dev_desc(HANDLE h, sdesc *d) {
  memset(d, 0, sizeof *d); STORAGE_PROPERTY_QUERY q; memset(&q, 0, sizeof q); q.PropertyId = StorageDeviceProperty; q.QueryType = PropertyStandardQuery; static BYTE b[8192]; memset(b, 0, sizeof b); DWORD got = 0;
  if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q, b, sizeof b - 1, &got, NULL) || got < offsetof(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties)) return;
  const STORAGE_DEVICE_DESCRIPTOR *s = (const STORAGE_DEVICE_DESCRIPTOR *)(const void *)b; d->ok = 1; d->removable = s->RemovableMedia != 0; snprintf(d->bus, sizeof d->bus, "%s", bus_name((unsigned)s->BusType));
  sd_str(b, got, s->VendorIdOffset, d->vendor, sizeof d->vendor); sd_str(b, got, s->ProductIdOffset, d->product, sizeof d->product); sd_str(b, got, s->ProductRevisionOffset, d->rev, sizeof d->rev); sd_str(b, got, s->SerialNumberOffset, d->serial, sizeof d->serial);
}
static HANDLE dev_open(const wchar_t *p) { return CreateFileW(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); }   /* access 0: questions only */
/* The kit and the output are normally on an external disk of the collector. Other files on it (earlier cases, tools) do not belong to this system, so it is not searched.
 * Only a disk on a bus for external disks counts, and never the system drive: an internal data disk is searched also when the output goes there. */
static int own_drive(int d) {
  static signed char ext[26]; static int told; if (IMG || d < 0 || d > 25 || d == toupper((unsigned char)DRV[0]) - 'A') return 0;
  const char *const o[3] = { KIT, WORK, SUPPATH }; int mine = 0; for (int i = 0; i < 3; i++) if (o[i][0] && o[i][1] == ':' && toupper((unsigned char)o[i][0]) - 'A' == d) mine = 1;
  if (!mine) return 0;
  if (!ext[d]) { wchar_t v[16]; _snwprintf(v, 16, L"\\\\.\\%c:", 'A' + d); HANDLE h = dev_open(v); sdesc s; memset(&s, 0, sizeof s); if (h != INVALID_HANDLE_VALUE) { dev_desc(h, &s); CloseHandle(h); }
    ext[d] = s.ok && (s.removable || !strcmp(s.bus, "USB") || !strcmp(s.bus, "FireWire") || !strcmp(s.bus, "SD card") || !strcmp(s.bus, "MMC")) ? 1 : -1; }
  if (ext[d] == 1 && !(told & (1 << d))) { told |= 1 << d; say("Drive %c: is an external disk with the C0F kit or output: it is not searched, its files do not belong to this system.", 'A' + d); }
  return ext[d] == 1; }
static void vol_tail(FILE *f, const wchar_t *dev) {                                 /* disk number, bus, vendor, product, serial of the disk behind a volume */
  sdesc d; memset(&d, 0, sizeof d); char dn[16] = ""; HANDLE h = dev_open(dev);
  if (h != INVALID_HANDLE_VALUE) { STORAGE_DEVICE_NUMBER sn; DWORD got = 0; if (DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sn, sizeof sn, &got, NULL) && got >= sizeof sn && sn.DeviceType == FILE_DEVICE_DISK) snprintf(dn, sizeof dn, "%lu", (unsigned long)sn.DeviceNumber); dev_desc(h, &d); CloseHandle(h); }
  fprintf(f, ",%s,%s,", dn, d.bus); csvq(f, d.vendor); fputc(',', f); csvq(f, d.product); fputc(',', f); csvq(f, d.serial);
}
static void live_drives(void) {
  static const char *tn[] = { "unknown", "no_root", "removable", "fixed", "network", "cdrom", "ramdisk" };
  FILE *f = csvopen("drives.csv", "drive,type,filesystem,label,total_bytes,free_bytes,volume_serial,volume_id,network_path,disk_number,bus,vendor,product,device_serial"); if (!f) { item("LIVE-DRV", "drives", "FAILED", "cannot write"); return; }
  DWORD mask = GetLogicalDrives(); int n = 0, nv = 0, np = 0;
  for (int i = 0; i < 26; i++) if (mask & (1u << i)) { wchar_t root[8], dev[16], lab[128] = L"", fsn[64] = L"", vid[64] = L"", tgt[1200] = L""; _snwprintf(root, 8, L"%lc:\\", L'A' + i); _snwprintf(dev, 16, L"%lc:", L'A' + i); UINT ty = GetDriveTypeW(root); DWORD ser = 0; BOOL have = FALSE; char l8[400], f8[128], v8[128], net[2400] = "", sr[16] = "";
    if (ty == DRIVE_FIXED || ty == DRIVE_REMOVABLE || ty == DRIVE_REMOTE || ty == DRIVE_CDROM) have = GetVolumeInformationW(root, lab, 128, &ser, NULL, NULL, fsn, 64);
    if (have) snprintf(sr, sizeof sr, "%04lX-%04lX", (unsigned long)(ser >> 16), (unsigned long)(ser & 0xffff));
    if (ty != DRIVE_REMOTE) GetVolumeNameForVolumeMountPointW(root, vid, 64);
    else if (QueryDosDeviceW(dev, tgt, 1199)) { tgt[1199] = 0; const wchar_t *p = wcsrchr(tgt, L';'); if (p) { p = wcschr(p, L'\\'); if (p) { char t[2300]; w2u(p, t, sizeof t); snprintf(net, sizeof net, "\\%s", t); } } if (!net[0]) w2u(tgt, net, sizeof net); }   /* \Device\...\;Z:<logon>\server\share */
    w2u(lab, l8, sizeof l8); w2u(fsn, f8, sizeof f8); w2u(vid, v8, sizeof v8);
    ULARGE_INTEGER fr, tot, tf; tot.QuadPart = fr.QuadPart = 0; if (have && ty != DRIVE_CDROM) GetDiskFreeSpaceExW(root, &fr, &tot, &tf);
    fprintf(f, "%c:,%s,", 'A' + i, ty < 7 ? tn[ty] : "?"); csvq(f, f8); fputc(',', f); csvq(f, l8); fprintf(f, ",%llu,%llu,%s,", (unsigned long long)tot.QuadPart, (unsigned long long)fr.QuadPart, sr); csvq(f, v8); fputc(',', f); csvq(f, net);
    if (ty == DRIVE_REMOTE) fputs(",,network,\"\",\"\",\"\"", f); else { wchar_t dp[16]; _snwprintf(dp, 16, L"\\\\.\\%lc:", L'A' + i); vol_tail(f, dp); } fputc('\n', f); n++; }
  int bad = ferror(f) != 0; fclose(f);
  f = csvopen("volumes.csv", "volume_id,mounted_at,type,filesystem,label,volume_serial,total_bytes,free_bytes,disk_number,bus,vendor,product,device_serial");
  if (f) { wchar_t vn[MAX_PATH]; HANDLE fh = FindFirstVolumeW(vn, MAX_PATH); if (fh != INVALID_HANDLE_VALUE) { do {   /* also volumes without a drive letter: recovery, EFI, folders used as mount point */
      static wchar_t mp[4096]; char at[4096] = "", t[2048]; DWORD need = 0; memset(mp, 0, sizeof mp); if (GetVolumePathNamesForVolumeNameW(vn, mp, 4094, &need)) { size_t u = 0; for (const wchar_t *p = mp; *p; p += wcslen(p) + 1) { w2u(p, t, sizeof t); if (u + strlen(t) + 4 < sizeof at) u += (size_t)snprintf(at + u, sizeof at - u, "%s%s", u ? " | " : "", t); } }
      UINT ty = GetDriveTypeW(vn); wchar_t lab[128] = L"", fsn[64] = L""; DWORD ser = 0; char l8[400], f8[128], v8[800], sr[16] = ""; ULARGE_INTEGER fr, tot, tf; tot.QuadPart = fr.QuadPart = 0;
      if (GetVolumeInformationW(vn, lab, 128, &ser, NULL, NULL, fsn, 64)) { snprintf(sr, sizeof sr, "%04lX-%04lX", (unsigned long)(ser >> 16), (unsigned long)(ser & 0xffff)); GetDiskFreeSpaceExW(vn, &fr, &tot, &tf); }
      w2u(lab, l8, sizeof l8); w2u(fsn, f8, sizeof f8); w2u(vn, v8, sizeof v8); csvq(f, v8); fputc(',', f); csvq(f, at); fprintf(f, ",%s,", ty < 7 ? tn[ty] : "?"); csvq(f, f8); fputc(',', f); csvq(f, l8); fprintf(f, ",%s,%llu,%llu", sr, (unsigned long long)tot.QuadPart, (unsigned long long)fr.QuadPart);
      size_t vl = wcslen(vn); if (vl && vn[vl - 1] == L'\\') vn[vl - 1] = 0; vol_tail(f, vn); if (vl) { vn[vl - 1] = L'\\'; vn[vl] = 0; } fputc('\n', f); nv++; } while (FindNextVolumeW(fh, vn, MAX_PATH)); FindVolumeClose(fh); }
    if (ferror(f)) bad = 1; fclose(f); } else bad = 1;
  f = csvopen("physical-disks.csv", "disk_number,bus,vendor,product,revision,device_serial,size_bytes,removable_media,partition_style,disk_id,partitions");
  if (f) { static BYTE lb[65536]; for (int i = 0; i < 256; i++) { wchar_t p[40]; _snwprintf(p, 40, L"\\\\.\\PhysicalDrive%d", i); HANDLE h = dev_open(p); if (h == INVALID_HANDLE_VALUE) continue;
      sdesc d; dev_desc(h, &d); DWORD got = 0; unsigned long long size = 0; char id[48] = "", parts[16] = ""; const char *style = "";
      { static BYTE gb[1024]; memset(gb, 0, sizeof gb); if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, gb, sizeof gb, &got, NULL) && got >= offsetof(DISK_GEOMETRY_EX, Data)) size = (unsigned long long)((const DISK_GEOMETRY_EX *)(const void *)gb)->DiskSize.QuadPart; }
      memset(lb, 0, 64); got = 0; if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, lb, sizeof lb, &got, NULL) && got >= offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry)) { const DRIVE_LAYOUT_INFORMATION_EX *l = (const DRIVE_LAYOUT_INFORMATION_EX *)(const void *)lb; int c = 0;
        for (DWORD k = 0; k < l->PartitionCount && offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry) + (k + 1) * sizeof(PARTITION_INFORMATION_EX) <= got; k++) if (l->PartitionEntry[k].PartitionLength.QuadPart) c++;
        snprintf(parts, sizeof parts, "%d", c); if (l->PartitionStyle == PARTITION_STYLE_MBR) { style = "MBR"; snprintf(id, sizeof id, "%08lx", (unsigned long)l->Mbr.Signature); }
        else if (l->PartitionStyle == PARTITION_STYLE_GPT) { const GUID *g = &l->Gpt.DiskId; style = "GPT"; snprintf(id, sizeof id, "{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", (unsigned long)g->Data1, g->Data2, g->Data3, g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7]); } else style = "none"; }
      CloseHandle(h); fprintf(f, "%d,%s,", i, d.bus); csvq(f, d.vendor); fputc(',', f); csvq(f, d.product); fputc(',', f); csvq(f, d.rev); fputc(',', f); csvq(f, d.serial); fprintf(f, ",%llu,%s,%s,%s,%s\n", size, d.ok ? d.removable ? "yes" : "no" : "", style, id, parts); np++; }
    if (ferror(f)) bad = 1; fclose(f); } else bad = 1;
  char d[320]; snprintf(d, sizeof d, "drives.csv %d drive letters, volumes.csv %d volumes, physical-disks.csv %d disks attached now; network drives of other logon sessions are not visible here (see parsed\\drive-history.csv)", n, nv, np); item("LIVE-DRV", "drives, volumes and disks attached now", bad ? "PARTIAL" : n ? "OK" : "EMPTY", d);
}

/* ---------------------------------------------------------------- drives that were connected before */
#define MDMAX 4096
typedef struct { char letter[4], guid[48], dev[400]; uint32_t rawn; unsigned char raw[24]; } mdev;   /* one value of MountedDevices */
static mdev *MD; static int NMD; static FILE *DHF; static uint64_t NDH, NDE;
static void md_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  (void)type; (void)a; if (!d || !n || NMD >= MDMAX) return; mdev *m = &MD[NMD]; memset(m, 0, sizeof *m);
  if (!_strnicmp(name, "\\DosDevices\\", 12) && name[12] && name[13] == ':') snprintf(m->letter, sizeof m->letter, "%c:", name[12]); else { const char *g = strchr(name, '{'); if (!g) return; snprintf(m->guid, sizeof m->guid, "%.38s", g); }
  if (n == 12) snprintf(m->dev, sizeof m->dev, "MBR disk %08lx, partition at byte %llu", (unsigned long)r32(d), (unsigned long long)r64(d + 4));
  else if (n >= 24 && !memcmp(d, "DMIO:ID:", 8)) { const unsigned char *g = d + 8; snprintf(m->dev, sizeof m->dev, "GPT partition {%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", (unsigned long)r32(g), (unsigned)r16(g + 4), (unsigned)r16(g + 6), g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]); }
  else if (n >= 4) { char *t = NULL; u16_to_utf8(d, n / 2, &t); snprintf(m->dev, sizeof m->dev, "%s", t ? t : ""); free(t); }
  m->rawn = n; memcpy(m->raw, d, n < 24 ? n : 24); NMD++;
}
static int ci_has(const char *hay, const char *needle) { size_t n = strlen(needle); if (!n) return 0; for (; *hay; hay++) if (!_strnicmp(hay, needle, n)) return 1; return 0; }
static int md_same(const mdev *a, const mdev *b) { return a->rawn == b->rawn && !memcmp(a->raw, b->raw, a->rawn < 24 ? a->rawn : 24) && !strcmp(a->dev, b->dev); }
static const char *md_letter(const mdev *m) { if (m->letter[0]) return m->letter; for (int i = 0; i < NMD; i++) if (MD[i].letter[0] && md_same(&MD[i], m)) return MD[i].letter; return ""; }
static void md_for_device(const char *inst, const char *prefix, char *letter, size_t ln, char *guid, size_t gn) {   /* drive letter and volume id that Windows remembers for one device */
  char k1[340], k2[200]; letter[0] = guid[0] = 0; snprintf(k1, sizeof k1, "#%s#", inst); snprintf(k2, sizeof k2, "#%s&RM#", prefix);
  for (int i = 0; i < NMD; i++) if (ci_has(MD[i].dev, k1) || (prefix[0] && ci_has(MD[i].dev, k2))) { if (MD[i].letter[0] && !letter[0]) snprintf(letter, ln, "%s", MD[i].letter); if (MD[i].guid[0] && !guid[0]) snprintf(guid, gn, "%s", MD[i].guid); }
}
static void dh_row(const char *kind, const char *user, const char *drive, const char *device, const char *serial, const char *name, const char *t_first, const char *t_last, const char *t_gone, const char *t_key, const char *path, const char *detail, const char *src) {
  const char *c[] = { kind, user, drive, device, serial, name, t_first, t_last, t_gone, t_key, path, detail, src }; for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) { if (i) fputc(',', DHF); csv_text(DHF, c[i]); } fputc('\n', DHF); NDH++;
}
typedef struct { char friendly[300], desc[300], service[80], prefix[120], container[60], label[200], dtype[24], remote[1024], ruser[200], cls[60]; } devval;
static void dev_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) {
  devval *v = (devval *)a; char t[2100]; if (!d) return; reg_data(type, d, n, t, sizeof t); const char *x = strrchr(t, ';');
  if (!_stricmp(name, "FriendlyName")) snprintf(v->friendly, sizeof v->friendly, "%s", t[0] == '@' && x ? x + 1 : t); else if (!_stricmp(name, "DeviceDesc")) snprintf(v->desc, sizeof v->desc, "%s", x ? x + 1 : t); else if (!_stricmp(name, "Service")) snprintf(v->service, sizeof v->service, "%s", t);
  else if (!_stricmp(name, "ParentIdPrefix")) snprintf(v->prefix, sizeof v->prefix, "%s", t); else if (!_stricmp(name, "ContainerID")) snprintf(v->container, sizeof v->container, "%s", t); else if (!_stricmp(name, "VolumeLabel")) snprintf(v->label, sizeof v->label, "%s", t); else if (!_stricmp(name, "DriveType")) snprintf(v->dtype, sizeof v->dtype, "%s", t);
  else if (!_stricmp(name, "ClassGUID")) snprintf(v->cls, sizeof v->cls, "%s", t); else if (!_stricmp(name, "RemotePath")) snprintf(v->remote, sizeof v->remote, "%s", t); else if (!_stricmp(name, "UserName")) snprintf(v->ruser, sizeof v->ruser, "%s", t);
}
static void ft_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) { (void)type; if (d && n >= 8 && (!name[0] || !_stricmp(name, "Data"))) *(uint64_t *)a = r64(d); }
static void dev_time(hive *h, uint32_t inst, unsigned id, char *o, size_t on) {     /* device property 100..103 of the device key: 8.1 and later "0064", Windows 7 and 8 "00000064\00000000" */
  char p[120]; uint64_t ft = 0; o[0] = 0; snprintf(p, sizeof p, "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\%04x", id); uint32_t k = hfind(h, inst, p);
  if (k == 0xFFFFFFFFu) { snprintf(p, sizeof p, "Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\%08x\\00000000", id); k = hfind(h, inst, p); }
  if (k != 0xFFFFFFFFu) hvalues(h, k, ft_val, &ft); if (ft > 116444736000000000ULL && ft < 0x7fffffffffffffffULL) ft_iso(ft, o, on);
}
static void key_info(hive *h, uint32_t k, char *nm, size_t nn, char *ts, size_t tn) { uint32_t sz; nm[0] = ts[0] = 0; const unsigned char *c = hnk(h, k, &sz); if (!c) return; nk_name(c, sz, nm, nn); ft_iso(r64(c + 4), ts, tn); }
static void id_part(const char *s, const char *tag, char *o, size_t on) { o[0] = 0; for (const char *p = s; *p; p++) if (!_strnicmp(p, tag, strlen(tag))) { p += strlen(tag); size_t i = 0; while (*p && *p != '&' && *p != '#' && i + 1 < on) { o[i++] = *p == '_' ? ' ' : *p; p++; } while (i && o[i - 1] == ' ') i--; o[i] = 0; return; } }
typedef struct { const char *root, *kind; char model[300]; int only_storage; } devctx;
static void dev_inst_cb(hive *h, uint32_t child, void *a) {
  devctx *x = (devctx *)a; char inst[300], key[48], t1[48], t2[48], t3[48], let[8], guid[48], ven[80], prod[160], device[260], serial[300], det[700], src[700]; devval v; memset(&v, 0, sizeof v);
  key_info(h, child, inst, sizeof inst, key, sizeof key); hvalues(h, child, dev_val, &v);
  if (x->only_storage && _stricmp(v.service, "USBSTOR") && _stricmp(v.service, "UASPStor") && !ci_has(v.service, "Mtp") && _stricmp(v.cls, "{eec5ad98-8080-425f-922a-dabf3de3f69a}")) return;   /* that class = portable devices (phones, cameras, players); keyboards and so on stay in registry-offline.csv */
  dev_time(h, child, 0x65, t1, sizeof t1); if (!t1[0]) dev_time(h, child, 0x64, t1, sizeof t1); dev_time(h, child, 0x66, t2, sizeof t2); dev_time(h, child, 0x67, t3, sizeof t3); md_for_device(inst, v.prefix, let, sizeof let, guid, sizeof guid);
  id_part(x->model, "Ven_", ven, sizeof ven); id_part(x->model, "Prod_", prod, sizeof prod); if (ven[0] || prod[0]) snprintf(device, sizeof device, "%s%s%s", ven, ven[0] && prod[0] ? " " : "", prod); else snprintf(device, sizeof device, "%.250s", x->model);
  snprintf(serial, sizeof serial, "%s", inst); int own = !(inst[0] && inst[1] == '&'); if (own) { char *e = strrchr(serial, '&'); if (e && e != serial && strlen(e) <= 3) *e = 0; }   /* "&0" at the end is added by Windows */
  snprintf(det, sizeof det, "%s%s%s%s%s%s%s", v.service[0] ? "driver " : "", v.service, guid[0] ? "; volume " : "", guid, v.container[0] ? "; container " : "", v.container, own ? "" : "; the device has no serial number of its own, this one was made by Windows"); snprintf(src, sizeof src, "SYSTEM: Enum\\%s\\%s\\%s", x->root, x->model, inst);
  dh_row(x->kind, "", let, device, serial, v.friendly[0] ? v.friendly : v.desc, t1, t2, t3, key, "", det[0] == ';' ? det + 2 : det, src);
}
static void dev_model_cb(hive *h, uint32_t child, void *a) {
  devctx *x = (devctx *)a; char ts[48]; key_info(h, child, x->model, sizeof x->model, ts, sizeof ts); if (!strcmp(x->root, "SCSI") && _strnicmp(x->model, "Disk", 4) && _strnicmp(x->model, "CdRom", 5)) return; hsubs(h, child, dev_inst_cb, x);
}
static void wpd_cb(hive *h, uint32_t child, void *a) {                              /* Windows Portable Devices: the name or label Windows showed for the device */
  char id[300], ts[48], ven[80], prod[160], dev[260]; devval v; memset(&v, 0, sizeof v); key_info(h, child, id, sizeof id, ts, sizeof ts); hvalues(h, child, dev_val, &v); id_part(id, "Ven_", ven, sizeof ven); id_part(id, "Prod_", prod, sizeof prod); snprintf(dev, sizeof dev, "%s%s%s", ven, ven[0] && prod[0] ? " " : "", prod);
  char let[4] = ""; if (v.friendly[0] && v.friendly[1] == ':') snprintf(let, sizeof let, "%.2s", v.friendly); dh_row("portable device name", "", let, dev, "", v.friendly[0] ? v.friendly : v.desc, "", "", "", ts, "", id, (const char *)a);
}
static void emd_cb(hive *h, uint32_t child, void *a) {                              /* ReadyBoost test: the key name ends with LABEL_<volume serial in decimal> */
  char id[300], ts[48], lab[200] = "", ser[32] = "", ven[80], prod[160], dev[260]; key_info(h, child, id, sizeof id, ts, sizeof ts); const char *g = strrchr(id, '}'), *u = strrchr(id, '_'); if (u && u[1] >= '0' && u[1] <= '9' && (!g || u > g)) { unsigned long s = strtoul(u + 1, NULL, 10); snprintf(ser, sizeof ser, "%04lX-%04lX", (s >> 16) & 0xffff, s & 0xffff); const char *b = g ? g + 1 : id; size_t n = (size_t)(u - b); if (n >= sizeof lab) n = sizeof lab - 1; memcpy(lab, b, n); lab[n] = 0; }
  id_part(id, "Ven_", ven, sizeof ven); id_part(id, "Prod_", prod, sizeof prod); snprintf(dev, sizeof dev, "%s%s%s", ven, ven[0] && prod[0] ? " " : "", prod); dh_row("volume label and serial", "", "", dev, "", lab, "", "", "", ts, "", ser[0] ? ser : id, (const char *)a);
}
static void vic_cb(hive *h, uint32_t child, void *a) { static const char *dt[] = { "unknown", "no_root", "removable", "fixed", "network", "cdrom", "ramdisk" }; char id[300], ts[48]; devval v; memset(&v, 0, sizeof v); key_info(h, child, id, sizeof id, ts, sizeof ts); hvalues(h, child, dev_val, &v); int t = v.dtype[0] ? atoi(v.dtype) : -1; dh_row("drive letter and label", "", id, "", "", v.label, "", "", "", ts, "", t >= 0 && t < 7 ? dt[t] : "", (const char *)a); }
static void mp2_cb(hive *h, uint32_t child, void *a) {                              /* what this user opened in Explorer */
  char id[300], ts[48]; key_info(h, child, id, sizeof id, ts, sizeof ts); const char *user = (const char *)a, *src = "NTUSER.DAT: MountPoints2";
  if (id[0] == '#' && id[1] == '#') { for (char *p = id; *p; p++) if (*p == '#') *p = '\\'; dh_row("network share opened by user", user, "", "", "", "", "", "", "", ts, id, "", src); return; }
  if (id[0] == '{') { for (int i = 0; i < NMD; i++) if (!_stricmp(MD[i].guid, id)) { dh_row("drive used by user", user, md_letter(&MD[i]), MD[i].dev, "", "", "", "", "", ts, "", id, src); return; } dh_row("drive used by user", user, "", "", "", "", "", "", "", ts, "", id, src); return; }
  if (id[0] && !id[1]) { char l[4]; snprintf(l, sizeof l, "%c:", id[0]); dh_row("drive used by user", user, l, "", "", "", "", "", "", ts, "", "", src); }
}
static void net_cb(hive *h, uint32_t child, void *a) { char id[300], ts[48], l[8], det[260]; devval v; memset(&v, 0, sizeof v); key_info(h, child, id, sizeof id, ts, sizeof ts); hvalues(h, child, dev_val, &v); snprintf(l, sizeof l, "%.1s:", id); snprintf(det, sizeof det, "%s%s", v.ruser[0] && strcmp(v.ruser, "0") ? "connected as " : "", v.ruser[0] && strcmp(v.ruser, "0") ? v.ruser : ""); dh_row("mapped network drive", (const char *)a, l, "", "", "", "", "", "", ts, v.remote, det, "NTUSER.DAT: Network"); }
typedef struct { const char *user; char ts[48]; } mructx;
static void mru_val(const char *name, uint32_t type, const unsigned char *d, uint32_t n, void *a) { mructx *m = (mructx *)a; char t[2100]; if (!d || !name[0] || name[1]) return; reg_data(type, d, n, t, sizeof t); if (t[0]) dh_row("network drive typed by user", m->user, "", "", "", "", "", "", "", m->ts, t, "time = last change of the whole list", "NTUSER.DAT: Map Network Drive MRU"); }

static const char *kv(const char *data, const char *names, char *o, size_t on) {    /* value of the first of "A|B|C" in "Name=value | Name=value" */
  o[0] = 0; const char *n = names; while (*n) { size_t nl = strcspn(n, "|"); for (const char *p = data; p && *p; ) { if (!_strnicmp(p, n, nl) && p[nl] == '=') { p += nl + 1; const char *e = strstr(p, " | "); size_t l = e ? (size_t)(e - p) : strlen(p); while (l && p[l - 1] == ' ') l--; if (l >= on) l = on - 1; memcpy(o, p, l); o[l] = 0; if (!strcmp(o, "NULL")) o[0] = 0; if (o[0]) return o; break; } p = strstr(p, " | "); if (p) p += 3; } n += nl; if (*n) n++; }
  return o;
}
static void de_row(FILE *o, const char *t, const char *ev, const char *dev, const char *ser, const char *disk, const char *size, const char *det, const char *src) { fprintf(o, "%s,", t); const char *c[] = { ev, dev, ser, disk, size, det, src }; for (int i = 0; i < 7; i++) { if (i) fputc(',', o); csv_text(o, c[i]); } fputc('\n', o); NDE++; }
static int is_store(const char *s) { return ci_has(s, "USBSTOR") || ci_has(s, "SCSI\\Disk") || ci_has(s, "SCSI\\CdRom") || ci_has(s, "WPDBUSENUM") || ci_has(s, "STORAGE\\Volume") || ci_has(s, "STORAGE#Volume"); }
static int drive_log(FILE *o, const char *logf, const char *src, int what) {          /* what: 1 partition log, 2 storage service log, 3 device configuration log, 4 security log. 1 = log was read */
  char p[PM]; snprintf(p, sizeof p, "%s\\parsed\\evtx\\%s.evtx.csv", WORK, logf); FILE *f = fopen_u(p, L"rb"); if (!f) return 0; char *buf = NULL; size_t cap = 0; char *l = line_read(f, &buf, &cap); uint64_t rows = 0;
  while (l && (l = line_read(f, &buf, &cap)) != NULL) { if (STOP || rows >= 100000) break; if (what == 4 && !strstr(l, ",6416,")) continue; char *c[16]; if (csv_split(l, c, 16) < 14) continue; int id = atoi(c[2]); const char *d = c[13]; char a[200], b[200], s[300], k[40], z[40], dev[420], det[500];
    if (what == 1 && id == 1006) { kv(d, "Manufacturer", a, sizeof a); kv(d, "Model", b, sizeof b); kv(d, "SerialNumber", s, sizeof s); kv(d, "DiskNumber", k, sizeof k); kv(d, "Capacity", z, sizeof z); snprintf(dev, sizeof dev, "%s%s%s", a, a[0] && b[0] ? " " : "", b); kv(d, "ParentId", a, sizeof a); { char bt[16]; kv(d, "BusType", bt, sizeof bt); snprintf(det, sizeof det, "bus %s; attached to %s", bt[0] ? bus_name((unsigned)atoi(bt)) : "unknown", a); } int gone = z[0] && strtoull(z, NULL, 0) == 0; de_row(o, c[1], gone ? "disconnected (size reported as 0)" : "connected", dev, s, k, z, det, src); rows++; }
    else if (what == 2 && (id == 1001 || id == 1002)) { kv(d, "VendorId|Manufacturer", a, sizeof a); kv(d, "ProductId|Model", b, sizeof b); kv(d, "SerialNumber", s, sizeof s); kv(d, "DiskNumber", k, sizeof k); kv(d, "ParentId", det, sizeof det); snprintf(dev, sizeof dev, "%s%s%s", a, a[0] && b[0] ? " " : "", b); kv(d, "Size", z, sizeof z); de_row(o, c[1], "seen by the storage service", dev, s, k, z, det, src); rows++; }
    else if (what == 3 && (id == 400 || id == 410 || id == 420 || id == 430)) { kv(d, "DeviceInstanceId|DeviceInstanceID", dev, sizeof dev); if (!is_store(dev)) continue; de_row(o, c[1], id == 400 ? "device configured" : id == 410 ? "device started" : id == 420 ? "device removed from the system" : "device needs further setup", dev, "", "", "", "", src); rows++; }
    else if (what == 4 && id == 6416) { kv(d, "DeviceId", dev, sizeof dev); if (!is_store(dev) && !ci_has(dev, "USB\\VID")) continue; kv(d, "DeviceDescription", a, sizeof a); kv(d, "SubjectUserName", b, sizeof b); snprintf(det, sizeof det, "%s%s%s", a, b[0] ? "; account " : "", b); de_row(o, c[1], "new external device recognized", dev, "", "", "", det, src); rows++; } }
  fclose(f); free(buf); return 1;
}
static int setup_log(FILE *o, const char *path, const char *name) {                  /* setupapi.dev*.log: ">>>  [Device Install (...) - <device>]" or "[Delete Device - <device>]" and then ">>>  Section start 2026/12/27 10:11:12.123" (local time) */
  FILE *f = fopen_u(path, L"rb"); if (!f) return 0; char *buf = NULL; size_t cap = 0, k; char *l, dev[420] = "", act[100] = "";
  while ((l = line_read(f, &buf, &cap)) != NULL && !STOP) { if (strncmp(l, ">>>", 3)) continue; char *s = strstr(l, " - "), *b = strchr(l, '[');
    if (b) { dev[0] = 0; if (s && s > b && is_store(s)) { snprintf(act, sizeof act, "setup log: %.*s", (int)(s - b - 1 < 80 ? s - b - 1 : 80), b + 1); snprintf(dev, sizeof dev, "%s", s + 3); k = strlen(dev); if (k && dev[k - 1] == ']') dev[k - 1] = 0; } continue; }
    int y, mo, d, h, mi, se; char *t = strstr(l, "Section start "); if (!dev[0] || !t || sscanf(t + 14, "%d/%d/%d %d:%d:%d", &y, &mo, &d, &h, &mi, &se) != 6) continue;
    SYSTEMTIME loc, utc; memset(&loc, 0, sizeof loc); loc.wYear = (WORD)y; loc.wMonth = (WORD)mo; loc.wDay = (WORD)d; loc.wHour = (WORD)h; loc.wMinute = (WORD)mi; loc.wSecond = (WORD)se; char ts[40] = "", det[120]; if (TzSpecificLocalTimeToSystemTime(NULL, &loc, &utc)) snprintf(ts, sizeof ts, "%04d-%02d-%02dT%02d:%02d:%02dZ", utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute, utc.wSecond);
    snprintf(det, sizeof det, "local time in the log: %04d-%02d-%02d %02d:%02d:%02d, converted with the time zone set now", y, mo, d, h, mi, se); de_row(o, ts, act, dev, "", "", "", det, name); dev[0] = 0; }
  fclose(f); free(buf); return 1;
}
static void parse_drives(void) {
  const char *what = "drives connected in the past (computer and every user)"; static char names[1000][PM]; int n = 0, sys = 0, soft = 0, users = 0, bad = 0, logs = 0; char p[PM]; NDH = NDE = 0; NMD = 0; MD = (mdev *)calloc(MDMAX, sizeof *MD);
  snprintf(p, sizeof p, "%s\\raw\\files", WORK); hive_find(p, names, &n, 1000); if (!MD) { item("PARSE-DRV", what, "FAILED", "not enough memory"); return; }
  if (no_space("PARSE-DRV", what, 0)) { free(MD); MD = NULL; return; }
  snprintf(p, sizeof p, "%s\\parsed", WORK); dir_make(p); snprintf(p, sizeof p, "%s\\parsed\\drive-history.csv", WORK); DHF = fopen_u(p, L"wb"); if (!DHF) { free(MD); MD = NULL; item("PARSE-DRV", what, "FAILED", "cannot write"); return; }
  fprintf(DHF, "kind,user,drive,device,serial,name_or_label,first_connected_utc,last_connected_utc,last_removed_utc,record_time_utc,network_path,detail,source\n");
  for (int pass = 0; pass < 2; pass++) for (int i = 0; i < n && !STOP; i++) {         /* computer hives first: the user hives refer to their volume ids */
    const char *bn = strrchr(names[i], '\\'); bn = bn ? bn + 1 : names[i]; int is_sys = !_stricmp(bn, "SYSTEM"), is_soft = !_stricmp(bn, "SOFTWARE"), is_user = !_stricmp(bn, "NTUSER.DAT"); if ((pass ? !is_user : !(is_sys || is_soft)) || old_win(names[i])) continue;   /* the hives of Windows.old are in registry-offline.csv */
    hive h; memset(&h, 0, sizeof h); if (!hive_load(names[i], &h)) { bad++; continue; } uint32_t root = r32(h.d + 0x24), k;
    if (is_sys) { sys++; uint32_t cur = 1; k = hfind(&h, root, "Select"); if (k != 0xFFFFFFFFu) hvalues(&h, k, sel_val, &cur); if (!cur || cur > 9) cur = 1;
      k = hfind(&h, root, "MountedDevices"); int from = NMD; if (k != 0xFFFFFFFFu) { char nm[40], ts[48]; key_info(&h, k, nm, sizeof nm, ts, sizeof ts); hvalues(&h, k, md_val, NULL); for (int j = from; j < NMD; j++) { const char *l = md_letter(&MD[j]); dh_row(MD[j].letter[0] ? "drive letter given by Windows" : "volume known to Windows", "", l, MD[j].dev, "", "", "", "", "", "", "", MD[j].guid, "SYSTEM: MountedDevices"); } }
      static const struct { const char *root, *kind; int only; } R[] = { { "USBSTOR", "USB storage", 0 }, { "USB", "USB device (storage, phone, camera)", 1 }, { "SCSI", "disk (SATA, NVMe, SAS, USB 3, virtual)", 0 }, { "IDE", "disk (IDE, ATA)", 0 }, { "SD", "SD card", 0 } };
      for (size_t j = 0; j < sizeof R / sizeof R[0]; j++) { char kp[80]; snprintf(kp, sizeof kp, "ControlSet%03u\\Enum\\%s", (unsigned)cur, R[j].root); k = hfind(&h, root, kp); if (k == 0xFFFFFFFFu) continue; devctx x; memset(&x, 0, sizeof x); x.root = R[j].root; x.kind = R[j].kind; x.only_storage = R[j].only; hsubs(&h, k, dev_model_cb, &x); } }
    else if (is_soft) { soft++; static char s1[] = "SOFTWARE: Windows Portable Devices", s2[] = "SOFTWARE: EMDMgmt", s3[] = "SOFTWARE: Windows Search VolumeInfoCache";
      if ((k = hfind(&h, root, "Microsoft\\Windows Portable Devices\\Devices")) != 0xFFFFFFFFu) hsubs(&h, k, wpd_cb, s1); if ((k = hfind(&h, root, "Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt")) != 0xFFFFFFFFu) hsubs(&h, k, emd_cb, s2); if ((k = hfind(&h, root, "Microsoft\\Windows Search\\VolumeInfoCache")) != 0xFFFFFFFFu) hsubs(&h, k, vic_cb, s3); }
    else { users++; char u[300]; { static char lo[100000]; hive_name_of(long_orig(names[i], lo, sizeof lo) ? lo : names[i], u, sizeof u); } char *c = strrchr(u, ':'); if (c) *c = 0;
      if ((k = hfind(&h, root, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2")) != 0xFFFFFFFFu) hsubs(&h, k, mp2_cb, u); if ((k = hfind(&h, root, "Network")) != 0xFFFFFFFFu) hsubs(&h, k, net_cb, u);
      if ((k = hfind(&h, root, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Map Network Drive MRU")) != 0xFFFFFFFFu) { mructx m; char nm[60]; m.user = u; key_info(&h, k, nm, sizeof nm, m.ts, sizeof m.ts); hvalues(&h, k, mru_val, &m); } }
    free(h.d); }
  int werr = ferror(DHF) != 0; fclose(DHF); DHF = NULL; int full = NMD >= MDMAX; free(MD); MD = NULL; NMD = 0;
  snprintf(p, sizeof p, "%s\\parsed\\drive-events.csv", WORK); FILE *o = fopen_u(p, L"wb");
  if (o) { fprintf(o, "time_utc,event,device,serial,disk_number,size_bytes,detail,source\n");
    logs += drive_log(o, "Microsoft-Windows-Partition%4Diagnostic", "event log Partition/Diagnostic 1006", 1); logs += drive_log(o, "Microsoft-Windows-Storsvc%4Diagnostic", "event log Storsvc/Diagnostic 1001, 1002", 2); logs += drive_log(o, "Microsoft-Windows-Kernel-PnP%4Configuration", "event log Kernel-PnP/Configuration", 3); logs += drive_log(o, "Security", "event log Security 6416", 4);
    char dir[PM]; wchar_t w[PM], wd[PM]; WIN32_FIND_DATAW fd; snprintf(dir, sizeof dir, "%s\\raw\\files\\%c\\Windows\\INF", WORK, DRV[0]); u2wp(dir, wd, PM); _snwprintf(w, PM, L"%ls\\setupapi.dev*.log", wd); w[PM - 1] = 0; HANDLE hh = FindFirstFileW(w, &fd);
    if (hh != INVALID_HANDLE_VALUE) { do { char nm[800], fp[PM]; w2u(fd.cFileName, nm, sizeof nm); if ((size_t)snprintf(fp, sizeof fp, "%s\\%s", dir, nm) < sizeof fp) logs += setup_log(o, fp, nm); } while (FindNextFileW(hh, &fd)); FindClose(hh); }
    if (ferror(o)) werr = 1; fclose(o); } else werr = 1;
  char d[600]; snprintf(d, sizeof d, "drive-history.csv %llu rows from %d computer and %d user hives (%d not readable), drive-events.csv %llu rows from %d logs%s; record_time_utc is the last change of the registry key, not always the moment of use; on Windows XP and 2003 the first use is only in the raw file setupapi.log",
    (unsigned long long)NDH, sys + soft, users, bad, (unsigned long long)NDE, logs, full ? "; the list of drive letters was cut at 4096 entries" : "");
  item("PARSE-DRV", what, !sys && !soft && !users && !logs ? "NOT_FOUND" : (STOP || bad || werr || full || !sys) ? "PARTIAL" : "OK", d);
}
#pragma GCC diagnostic pop
