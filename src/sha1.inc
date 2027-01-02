/* sha1.inc - SHA-1, only for the file tables (many lists of known files use it). SHA-256 stays the hash of the evidence. */
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t n; } sha1_ctx;
static void sha1_block(sha1_ctx *c, const uint8_t *p) {
  uint32_t w[80], a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3], g = c->h[4];
#define R1(x, k) (((x) << (k)) | ((x) >> (32 - (k))))
  for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
  for (int i = 16; i < 80; i++) w[i] = R1(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  for (int i = 0; i < 80; i++) { uint32_t f, k; if (i < 20) { f = (b & d) | (~b & e); k = 0x5A827999; } else if (i < 40) { f = b ^ d ^ e; k = 0x6ED9EBA1; } else if (i < 60) { f = (b & d) | (b & e) | (d & e); k = 0x8F1BBCDC; } else { f = b ^ d ^ e; k = 0xCA62C1D6; }
    uint32_t t = R1(a, 5) + f + g + k + w[i]; g = e; e = d; d = R1(b, 30); b = a; a = t; }
#undef R1
  c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e; c->h[4] += g; }
static void sha1_init(sha1_ctx *c) { c->h[0] = 0x67452301; c->h[1] = 0xEFCDAB89; c->h[2] = 0x98BADCFE; c->h[3] = 0x10325476; c->h[4] = 0xC3D2E1F0; c->len = 0; c->n = 0; }
static void sha1_update(sha1_ctx *c, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data; c->len += len;
  if (c->n) { size_t k = 64 - c->n; if (k > len) k = len; memcpy(c->buf + c->n, p, k); c->n += k; p += k; len -= k; if (c->n == 64) { sha1_block(c, c->buf); c->n = 0; } }
  while (len >= 64) { sha1_block(c, p); p += 64; len -= 64; }
  if (len) { memcpy(c->buf, p, len); c->n = len; } }
static void sha1_final(sha1_ctx *c, char hex[41]) {
  uint64_t bits = c->len * 8; uint8_t pad = 0x80, z = 0, l[8]; sha1_update(c, &pad, 1); while (c->n != 56) sha1_update(c, &z, 1); for (int i = 0; i < 8; i++) l[i] = (uint8_t)(bits >> (56 - 8 * i)); sha1_update(c, l, 8);
  for (int i = 0; i < 5; i++) snprintf(hex + 8 * i, 9, "%08x", (unsigned)c->h[i]); }
