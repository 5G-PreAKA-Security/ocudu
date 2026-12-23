/*
 * presec_crypto.c - Pre-Security Initial Access (V13) crypto profile.
 * Canonical copy: presec/src/presec_crypto.c (see presec_crypto.h).
 */
#include "presec_crypto.h"
#include "presec_perf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static presec_timing_cb_t presec_timing_cb = NULL;
static void *presec_timing_ctx = NULL;
static presec_timing_ex_cb_t presec_timing_ex_cb = NULL;
static void *presec_timing_ex_ctx = NULL;

void presec_set_timing_cb(presec_timing_cb_t cb, void *ctx)
{
  presec_timing_cb = cb;
  presec_timing_ctx = ctx;
}

void presec_set_timing_ex_cb(presec_timing_ex_cb_t cb, void *ctx)
{
  presec_timing_ex_cb = cb;
  presec_timing_ex_ctx = ctx;
}

/* per-thread counter group, opened at the thread's first counted primitive (state 1 ok, -1 unavailable) */
static __thread presec_perf_t presec_tl_perf;
static __thread int presec_tl_perf_state;

static presec_perf_t *presec_thread_perf(void)
{
  if (presec_tl_perf_state == 0)
    presec_tl_perf_state = presec_perf_open(&presec_tl_perf) == 0 ? 1 : -1;
  return presec_tl_perf_state > 0 ? &presec_tl_perf : NULL;
}

static int presec_perf_now(presec_perf_val_t *v)
{
  presec_perf_t *p = presec_thread_perf();
  if (!p)
    return -1;
  return p->rdpmc_ok ? presec_perf_read_rdpmc(p, v) : presec_perf_read(p, v);
}

const char *presec_cycle_counting_method(void)
{
  presec_perf_t *p = presec_thread_perf();
  return !p ? "unavailable" : p->rdpmc_ok ? "rdpmc" : "read";
}

uint64_t presec_monotonic_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* start / end of a timed primitive. Without an extended callback this is the old behaviour (one clock
 * read at the start, the elapsed time to the plain callback if set). With it, the counters are read
 * right before the start time and right after the end time, so the counted range covers the primitive. */
typedef struct {
  uint64_t t0;
  presec_perf_val_t c0;
  int c_ok;
} presec_tm_t;

static void presec_tm_begin(presec_tm_t *tm)
{
  tm->c_ok = presec_timing_ex_cb && presec_perf_now(&tm->c0) == 0;
  tm->t0 = presec_monotonic_ns();
}

static void presec_tm_end(const char *name, const presec_tm_t *tm)
{
  uint64_t elapsed;
  presec_perf_val_t c1;
  if (presec_timing_ex_cb) {
    elapsed = presec_monotonic_ns() - tm->t0;
    if (tm->c_ok && presec_perf_now(&c1) == 0)
      presec_timing_ex_cb(name, elapsed, (int64_t)(c1.cycles - tm->c0.cycles),
                          (int64_t)(c1.instructions - tm->c0.instructions), presec_timing_ex_ctx);
    else
      presec_timing_ex_cb(name, elapsed, -1, -1, presec_timing_ex_ctx);
  } else if (presec_timing_cb) {
    presec_timing_cb(name, presec_monotonic_ns() - tm->t0, presec_timing_ctx);
  }
}

void presec_cleanse(void *buf, size_t len)
{
  if (buf && len)
    OPENSSL_cleanse(buf, len);
}

int presec_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
  return CRYPTO_memcmp(a, b, len) == 0 ? 1 : 0;
}

int presec_random(uint8_t *buf, size_t len)
{
  if (len > 0x7fffffff)
    return -1;
  return RAND_bytes(buf, (int)len) == 1 ? 0 : -1;
}

/* ---------------------------------------------------------------- X25519 */

int presec_ecdh_pub_from_priv(const uint8_t sk[PRESEC_ECDH_SK_LEN], uint8_t pk_out[PRESEC_ECDH_PK_LEN])
{
  EVP_PKEY *pkey;
  size_t pk_len = PRESEC_ECDH_PK_LEN;
  int rc = -1;

  pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sk, PRESEC_ECDH_SK_LEN);
  if (!pkey)
    return -1;
  if (EVP_PKEY_get_raw_public_key(pkey, pk_out, &pk_len) == 1 && pk_len == PRESEC_ECDH_PK_LEN)
    rc = 0;
  EVP_PKEY_free(pkey);
  return rc;
}

int presec_ecdh_keygen(uint8_t sk_out[PRESEC_ECDH_SK_LEN], uint8_t pk_out[PRESEC_ECDH_PK_LEN])
{
  presec_tm_t tm;

  presec_tm_begin(&tm);
  int rc;

  if (presec_random(sk_out, PRESEC_ECDH_SK_LEN) != 0)
    return -1;
  rc = presec_ecdh_pub_from_priv(sk_out, pk_out);
  if (rc != 0)
    presec_cleanse(sk_out, PRESEC_ECDH_SK_LEN);
  presec_tm_end("ecdh_keygen", &tm);
  return rc;
}

int presec_ecdh(const uint8_t sk[PRESEC_ECDH_SK_LEN],
                const uint8_t peer_pk[PRESEC_ECDH_PK_LEN],
                uint8_t shared_out[PRESEC_KEY_LEN])
{
  static const uint8_t zero[PRESEC_KEY_LEN] = {0};
  presec_tm_t tm;

  presec_tm_begin(&tm);
  EVP_PKEY *own = NULL, *peer = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  size_t out_len = PRESEC_KEY_LEN;
  int rc = -1;

  own = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sk, PRESEC_ECDH_SK_LEN);
  peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pk, PRESEC_ECDH_PK_LEN);
  if (!own || !peer)
    goto out;
  ctx = EVP_PKEY_CTX_new(own, NULL);
  if (!ctx || EVP_PKEY_derive_init(ctx) != 1 || EVP_PKEY_derive_set_peer(ctx, peer) != 1)
    goto out;
  if (EVP_PKEY_derive(ctx, shared_out, &out_len) != 1 || out_len != PRESEC_KEY_LEN)
    goto out;
  /* reject low-order peer keys */
  if (presec_ct_equal(shared_out, zero, PRESEC_KEY_LEN))
    goto out;
  rc = 0;
out:
  if (rc != 0)
    presec_cleanse(shared_out, PRESEC_KEY_LEN);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(own);
  EVP_PKEY_free(peer);
  presec_tm_end("ecdh", &tm);
  return rc;
}

/* --------------------------------------------------------------- Ed25519 */

int presec_sign_pub_from_priv(const uint8_t sk_sig[PRESEC_SIG_SK_LEN], uint8_t pk_out[PRESEC_SIG_PK_LEN])
{
  EVP_PKEY *pkey;
  size_t pk_len = PRESEC_SIG_PK_LEN;
  int rc = -1;

  pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk_sig, PRESEC_SIG_SK_LEN);
  if (!pkey)
    return -1;
  if (EVP_PKEY_get_raw_public_key(pkey, pk_out, &pk_len) == 1 && pk_len == PRESEC_SIG_PK_LEN)
    rc = 0;
  EVP_PKEY_free(pkey);
  return rc;
}

int presec_sign(const uint8_t sk_sig[PRESEC_SIG_SK_LEN],
                const uint8_t *msg, size_t msg_len,
                uint8_t sig_out[PRESEC_SIG_LEN])
{
  presec_tm_t tm;

  presec_tm_begin(&tm);
  EVP_PKEY *pkey;
  EVP_MD_CTX *md = NULL;
  size_t sig_len = PRESEC_SIG_LEN;
  int rc = -1;

  pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk_sig, PRESEC_SIG_SK_LEN);
  if (!pkey)
    goto out;
  md = EVP_MD_CTX_new();
  if (!md || EVP_DigestSignInit(md, NULL, NULL, NULL, pkey) != 1)
    goto out;
  if (EVP_DigestSign(md, sig_out, &sig_len, msg, msg_len) != 1 || sig_len != PRESEC_SIG_LEN)
    goto out;
  rc = 0;
out:
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  presec_tm_end("sign", &tm);
  return rc;
}

int presec_verify(const uint8_t pk_sig[PRESEC_SIG_PK_LEN],
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t sig[PRESEC_SIG_LEN])
{
  presec_tm_t tm;

  presec_tm_begin(&tm);
  EVP_PKEY *pkey;
  EVP_MD_CTX *md = NULL;
  int ok = 0;

  pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk_sig, PRESEC_SIG_PK_LEN);
  if (!pkey)
    goto out;
  md = EVP_MD_CTX_new();
  if (!md || EVP_DigestVerifyInit(md, NULL, NULL, NULL, pkey) != 1)
    goto out;
  ok = EVP_DigestVerify(md, sig, PRESEC_SIG_LEN, msg, msg_len) == 1 ? 1 : 0;
out:
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  presec_tm_end("verify", &tm);
  return ok;
}

/* ------------------------------------------------------- SHA-256 / HKDF / HMAC */
/*
 * HMAC and HKDF are built on EVP_Digest* only. The testbed compiles against
 * OpenSSL 3 headers while Open5GS links the OpenSSL 1.1.1 library; the HKDF
 * ctrl helpers and EVP_DigestSignUpdate are macros in 1.1.1 but functions in
 * 3.x, so they are avoided. Correctness is checked by the test vectors.
 */

/* ---- evidence lines (see presec_crypto.h) ---- */
static presec_evidence_cb_t presec_evidence_cb = NULL;
static void *presec_evidence_ctx = NULL;

void presec_set_evidence_cb(presec_evidence_cb_t cb, void *ctx)
{
  presec_evidence_cb = cb;
  presec_evidence_ctx = ctx;
}

int presec_evidence_on(void)
{
  return presec_evidence_cb != NULL;
}

void presec_evidence_value(const char *name, const uint8_t *v, size_t len)
{
  char hex[2 * 64 + 1];
  if (!presec_evidence_cb || !v || len > 64)
    return;
  presec_hex_encode(v, len, hex);
  presec_evidence_cb(name, "value", hex, presec_evidence_ctx);
}

void presec_evidence_key(const char *name, const uint8_t *k, size_t len)
{
  uint8_t h[PRESEC_HASH_LEN];
  unsigned int h_len = 0;
  char hex[2 * 8 + 1];
  if (!presec_evidence_cb || !k)
    return;
  /* plain EVP, not presec_hash(): no timing / cycle callback for the evidence fingerprint */
  if (EVP_Digest(k, len, h, &h_len, EVP_sha256(), NULL) != 1 || h_len != PRESEC_HASH_LEN)
    return;
  presec_hex_encode(h, 8, hex);
  presec_cleanse(h, sizeof(h));
  presec_evidence_cb(name, "fp", hex, presec_evidence_ctx);
}

int presec_hash(const uint8_t *msg, size_t len, uint8_t out[PRESEC_HASH_LEN])
{
  unsigned int out_len = 0;
  presec_tm_t tm;

  presec_tm_begin(&tm);
  if (EVP_Digest(msg, len, out, &out_len, EVP_sha256(), NULL) != 1 || out_len != PRESEC_HASH_LEN)
    return -1;
  presec_tm_end("hash", &tm);
  return 0;
}

#define PRESEC_SHA256_BLOCK 64

/* full 32-byte HMAC-SHA-256 over the concatenation of up to two parts */
static int presec_hmac_sha256(const uint8_t *key, size_t key_len,
                              const uint8_t *m1, size_t m1_len,
                              const uint8_t *m2, size_t m2_len,
                              uint8_t out[PRESEC_HASH_LEN])
{
  uint8_t k[PRESEC_SHA256_BLOCK], pad[PRESEC_SHA256_BLOCK], inner[PRESEC_HASH_LEN];
  unsigned int len = 0;
  EVP_MD_CTX *md;
  size_t i;
  int rc = -1;

  memset(k, 0, sizeof(k));
  if (key_len > PRESEC_SHA256_BLOCK) {
    if (presec_hash(key, key_len, k) != 0)
      return -1;
  } else if (key_len) {
    memcpy(k, key, key_len);
  }
  md = EVP_MD_CTX_new();
  if (!md)
    goto out;
  for (i = 0; i < PRESEC_SHA256_BLOCK; i++)
    pad[i] = (uint8_t)(k[i] ^ 0x36);
  if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 || EVP_DigestUpdate(md, pad, sizeof(pad)) != 1)
    goto out;
  if (m1_len && EVP_DigestUpdate(md, m1, m1_len) != 1)
    goto out;
  if (m2_len && EVP_DigestUpdate(md, m2, m2_len) != 1)
    goto out;
  if (EVP_DigestFinal_ex(md, inner, &len) != 1 || len != PRESEC_HASH_LEN)
    goto out;
  for (i = 0; i < PRESEC_SHA256_BLOCK; i++)
    pad[i] = (uint8_t)(k[i] ^ 0x5c);
  if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 || EVP_DigestUpdate(md, pad, sizeof(pad)) != 1
      || EVP_DigestUpdate(md, inner, sizeof(inner)) != 1 || EVP_DigestFinal_ex(md, out, &len) != 1
      || len != PRESEC_HASH_LEN)
    goto out;
  rc = 0;
out:
  presec_cleanse(k, sizeof(k));
  presec_cleanse(pad, sizeof(pad));
  presec_cleanse(inner, sizeof(inner));
  EVP_MD_CTX_free(md);
  return rc;
}

int presec_kdf(const uint8_t *ikm, size_t ikm_len,
               const uint8_t *info, size_t info_len,
               uint8_t out[PRESEC_KEY_LEN])
{
  static const uint8_t salt[PRESEC_HASH_LEN] = {0}; /* "no salt" = HashLen zeros (RFC 5869) */
  static const uint8_t counter = 0x01;
  presec_tm_t tm;

  presec_tm_begin(&tm);
  uint8_t prk[PRESEC_HASH_LEN];
  int rc = -1;

  if (ikm_len == 0)
    return -1;
  /* HKDF-Extract */
  if (presec_hmac_sha256(salt, sizeof(salt), ikm, ikm_len, NULL, 0, prk) != 0)
    goto out;
  /* HKDF-Expand, L = 32 = HashLen: T(1) = HMAC(PRK, info || 0x01) */
  if (presec_hmac_sha256(prk, sizeof(prk), info, info_len, &counter, 1, out) != 0)
    goto out;
  rc = 0;
out:
  presec_cleanse(prk, sizeof(prk));
  if (rc != 0)
    presec_cleanse(out, PRESEC_KEY_LEN);
  presec_tm_end("kdf", &tm);
  return rc;
}

int presec_mac(const uint8_t key[PRESEC_KEY_LEN],
               const uint8_t *msg, size_t len,
               uint8_t tag_out[PRESEC_TAG_LEN])
{
  presec_tm_t tm;

  presec_tm_begin(&tm);
  uint8_t full[PRESEC_HASH_LEN];
  int rc = presec_hmac_sha256(key, PRESEC_KEY_LEN, msg, len, NULL, 0, full);
  if (rc == 0)
    memcpy(tag_out, full, PRESEC_TAG_LEN);
  presec_cleanse(full, sizeof(full));
  presec_tm_end("mac", &tm);
  return rc;
}

/* ------------------------------------------------------------- key files */
/*
 * Ed25519 PEM files have a fixed DER layout (RFC 8410), so they are parsed
 * here instead of through PEM_read_* / EVP_PKEY_get_id (version-dependent).
 */
static const uint8_t presec_ed25519_sk_der_prefix[16] = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                                                         0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
static const uint8_t presec_ed25519_pk_der_prefix[12] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03,
                                                         0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

/* reads the base64 body between "-----BEGIN <label>-----" and "-----END" */
static int presec_read_pem_der(const char *path, const char *label, uint8_t *der, size_t der_cap,
                               size_t *der_len)
{
  char line[256], b64[512], begin[64];
  size_t b64_len = 0;
  int in_body = 0, n;
  FILE *f;

  snprintf(begin, sizeof(begin), "-----BEGIN %s-----", label);
  f = fopen(path, "r");
  if (!f)
    return -1;
  while (fgets(line, sizeof(line), f)) {
    size_t l = strlen(line);
    while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' '))
      line[--l] = '\0';
    if (!in_body) {
      if (strcmp(line, begin) == 0)
        in_body = 1;
      continue;
    }
    if (strncmp(line, "-----END", 8) == 0) {
      in_body = 2;
      break;
    }
    if (b64_len + l >= sizeof(b64)) {
      fclose(f);
      return -1;
    }
    memcpy(b64 + b64_len, line, l);
    b64_len += l;
  }
  fclose(f);
  if (in_body != 2 || b64_len == 0 || b64_len % 4 != 0 || (b64_len / 4) * 3 > der_cap)
    return -1;
  n = EVP_DecodeBlock(der, (const unsigned char *)b64, (int)b64_len);
  if (n < 0)
    return -1;
  /* EVP_DecodeBlock does not strip padding */
  if (b64[b64_len - 1] == '=')
    n--;
  if (b64[b64_len - 2] == '=')
    n--;
  *der_len = (size_t)n;
  return 0;
}

int presec_load_sig_sk_pem(const char *path, uint8_t sk_out[PRESEC_SIG_SK_LEN])
{
  uint8_t der[96];
  size_t der_len = 0;
  int rc = -1;

  if (presec_read_pem_der(path, "PRIVATE KEY", der, sizeof(der), &der_len) == 0
      && der_len == sizeof(presec_ed25519_sk_der_prefix) + PRESEC_SIG_SK_LEN
      && memcmp(der, presec_ed25519_sk_der_prefix, sizeof(presec_ed25519_sk_der_prefix)) == 0) {
    memcpy(sk_out, der + sizeof(presec_ed25519_sk_der_prefix), PRESEC_SIG_SK_LEN);
    rc = 0;
  }
  presec_cleanse(der, sizeof(der));
  return rc;
}

int presec_load_sig_pk_pem(const char *path, uint8_t pk_out[PRESEC_SIG_PK_LEN])
{
  uint8_t der[96];
  size_t der_len = 0;

  if (presec_read_pem_der(path, "PUBLIC KEY", der, sizeof(der), &der_len) != 0
      || der_len != sizeof(presec_ed25519_pk_der_prefix) + PRESEC_SIG_PK_LEN
      || memcmp(der, presec_ed25519_pk_der_prefix, sizeof(presec_ed25519_pk_der_prefix)) != 0)
    return -1;
  memcpy(pk_out, der + sizeof(presec_ed25519_pk_der_prefix), PRESEC_SIG_PK_LEN);
  return 0;
}

static int presec_hex_nibble(char c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

static int presec_is_space(char c)
{
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

int presec_hex_decode(const char *hex, uint8_t *out, size_t len)
{
  size_t i;
  if (!hex)
    return -1;
  while (presec_is_space(*hex))
    hex++;
  for (i = 0; i < len; i++) {
    int hi = presec_hex_nibble(hex[2 * i]);
    int lo = hi < 0 ? -1 : presec_hex_nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0)
      return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  hex += 2 * len;
  while (presec_is_space(*hex))
    hex++;
  return *hex == '\0' ? 0 : -1;
}

void presec_hex_encode(const uint8_t *in, size_t len, char *out)
{
  static const char digits[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < len; i++) {
    out[2 * i] = digits[in[i] >> 4];
    out[2 * i + 1] = digits[in[i] & 0x0f];
  }
  out[2 * len] = '\0';
}

/* ------------------------------------------------------------------- enc */

void presec_put_be(uint8_t *out, uint64_t value, size_t width)
{
  size_t i;
  for (i = 0; i < width; i++)
    out[width - 1 - i] = (uint8_t)(value >> (8 * i));
}

void presec_enc_init(presec_enc_t *e)
{
  e->buf = NULL;
  e->len = 0;
  e->cap = 0;
  e->err = 0;
}

void presec_enc_free(presec_enc_t *e)
{
  if (e->buf) {
    presec_cleanse(e->buf, e->cap);
    free(e->buf);
  }
  presec_enc_init(e);
}

static int presec_enc_reserve(presec_enc_t *e, size_t extra)
{
  size_t need, cap;
  uint8_t *nb;

  if (e->err)
    return -1;
  need = e->len + extra;
  if (need <= e->cap)
    return 0;
  cap = e->cap ? e->cap : 128;
  while (cap < need)
    cap *= 2;
  nb = (uint8_t *)malloc(cap);
  if (!nb) {
    e->err = 1;
    return -1;
  }
  if (e->buf) {
    memcpy(nb, e->buf, e->len);
    presec_cleanse(e->buf, e->cap);
    free(e->buf);
  }
  e->buf = nb;
  e->cap = cap;
  return 0;
}

void presec_enc_add(presec_enc_t *e, const void *x, size_t len)
{
  if (len > 0xffff) {
    e->err = 1;
    return;
  }
  if (presec_enc_reserve(e, 2 + len) != 0)
    return;
  presec_put_be(e->buf + e->len, (uint64_t)len, 2);
  if (len)
    memcpy(e->buf + e->len + 2, x, len);
  e->len += 2 + len;
}

void presec_enc_add_str(presec_enc_t *e, const char *label)
{
  presec_enc_add(e, label, strlen(label));
}

void presec_enc_add_uint(presec_enc_t *e, uint64_t value, size_t width)
{
  uint8_t tmp[8];
  if (width == 0 || width > 8 || (width < 8 && (value >> (8 * width)) != 0)) {
    e->err = 1;
    return;
  }
  presec_put_be(tmp, value, width);
  presec_enc_add(e, tmp, width);
}

void presec_enc_add_enc(presec_enc_t *e, const presec_enc_t *inner)
{
  if (inner->err) {
    e->err = 1;
    return;
  }
  presec_enc_add(e, inner->buf, inner->len);
}
