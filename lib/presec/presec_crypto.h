/*
 * presec_crypto.h - Pre-Security Initial Access (V13) crypto profile.
 *
 * Canonical copy: presec/src/presec_crypto.h. This file is copied verbatim
 * into Open5GS, OCUDU and OAI; do not edit the copies, edit the canonical file
 * and re-sync (presec/tools/presec_sync_src.sh).
 *
 * Profile: X25519, Ed25519, SHA-256, HKDF-SHA-256 (no salt), HMAC-SHA-256
 * truncated to PRESEC_TAG_LEN. Backend: OpenSSL libcrypto >= 1.1.1.
 *
 * All functions return 0 on success and -1 on failure, unless stated
 * otherwise. C89 (gnu89) compatible, usable from C++.
 */
#ifndef PRESEC_CRYPTO_H
#define PRESEC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PRESEC_ECDH_PK_LEN 32
#define PRESEC_ECDH_SK_LEN 32
#define PRESEC_SIG_PK_LEN 32
#define PRESEC_SIG_SK_LEN 32 /* Ed25519 seed */
#define PRESEC_SIG_LEN 64
#define PRESEC_HASH_LEN 32
#define PRESEC_KEY_LEN 32
#define PRESEC_NONCE_LEN 16
#define PRESEC_TAG_LEN 16 /* compile-time constant, keep for experiments */

/* Optional timing hook: called after every primitive with the elapsed
 * monotonic time. name is a static string ("ecdh_keygen", "sign", ...). */
typedef void (*presec_timing_cb_t)(const char *name, uint64_t elapsed_ns, void *ctx);
void presec_set_timing_cb(presec_timing_cb_t cb, void *ctx);
uint64_t presec_monotonic_ns(void);

/* Optional cycle counting (design doc A.6.1), off by default. With an extended callback set, every primitive
 * also counts the user-space cycles and retired instructions of the calling thread (Linux perf_event_open,
 * one counter group per thread, opened at the thread's first primitive; read with rdpmc where the kernel
 * allows it, else read()). cycles / instructions are -1 if the counters are unavailable (no perf rights,
 * other platform). The extended callback takes precedence over the plain one. */
typedef void (*presec_timing_ex_cb_t)(const char *name, uint64_t elapsed_ns, int64_t cycles, int64_t instructions,
                                      void *ctx);
void presec_set_timing_ex_cb(presec_timing_ex_cb_t cb, void *ctx);
/* counter read method in the calling thread (opens its counters if needed): "rdpmc", "read" or "unavailable" */
const char *presec_cycle_counting_method(void);

/* ---- primitives (spec section 3 API) ---- */
int presec_ecdh_keygen(uint8_t sk_out[PRESEC_ECDH_SK_LEN], uint8_t pk_out[PRESEC_ECDH_PK_LEN]);
int presec_ecdh_pub_from_priv(const uint8_t sk[PRESEC_ECDH_SK_LEN], uint8_t pk_out[PRESEC_ECDH_PK_LEN]);
int presec_ecdh(const uint8_t sk[PRESEC_ECDH_SK_LEN],
                const uint8_t peer_pk[PRESEC_ECDH_PK_LEN],
                uint8_t shared_out[PRESEC_KEY_LEN]);
int presec_sign(const uint8_t sk_sig[PRESEC_SIG_SK_LEN],
                const uint8_t *msg, size_t msg_len,
                uint8_t sig_out[PRESEC_SIG_LEN]);
int presec_sign_pub_from_priv(const uint8_t sk_sig[PRESEC_SIG_SK_LEN], uint8_t pk_out[PRESEC_SIG_PK_LEN]);
/* returns 1 if valid, 0 otherwise */
int presec_verify(const uint8_t pk_sig[PRESEC_SIG_PK_LEN],
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t sig[PRESEC_SIG_LEN]);
int presec_hash(const uint8_t *msg, size_t len, uint8_t out[PRESEC_HASH_LEN]);
int presec_kdf(const uint8_t *ikm, size_t ikm_len,
               const uint8_t *info, size_t info_len,
               uint8_t out[PRESEC_KEY_LEN]);
int presec_mac(const uint8_t key[PRESEC_KEY_LEN],
               const uint8_t *msg, size_t len,
               uint8_t tag_out[PRESEC_TAG_LEN]);
/* constant-time; returns 1 if equal, 0 otherwise */
int presec_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
int presec_random(uint8_t *buf, size_t len);
void presec_cleanse(void *buf, size_t len);

/* ---- evidence lines (PDU-logging runs only) ----
 * With a callback set, the derivations report their results by name: public values (transcript hashes)
 * in full hex, keys as a fingerprint (first 8 bytes of SHA-256, computed outside the timing and cycle
 * hooks, so no CRYPTO_ line and no counted op). Without a callback (the default, every timing run)
 * the report functions return at once: nothing is hashed, formatted or logged. kind is "value" or "fp". */
typedef void (*presec_evidence_cb_t)(const char *name, const char *kind, const char *hex, void *ctx);
void presec_set_evidence_cb(presec_evidence_cb_t cb, void *ctx);
int presec_evidence_on(void);
void presec_evidence_value(const char *name, const uint8_t *v, size_t len); /* len <= 64 */
void presec_evidence_key(const char *name, const uint8_t *k, size_t len);

/* ---- key files ---- */
/* Ed25519 private key in PEM (openssl genpkey -algorithm ed25519) */
int presec_load_sig_sk_pem(const char *path, uint8_t sk_out[PRESEC_SIG_SK_LEN]);
/* Ed25519 public key in PEM (openssl pkey -pubout) */
int presec_load_sig_pk_pem(const char *path, uint8_t pk_out[PRESEC_SIG_PK_LEN]);
/* hex string (exactly 2*len hex chars, optional surrounding whitespace) */
int presec_hex_decode(const char *hex, uint8_t *out, size_t len);
/* writes 2*len hex chars + NUL into out (size >= 2*len+1) */
void presec_hex_encode(const uint8_t *in, size_t len, char *out);

/* ---- canonical encoding enc(x1..xn) ---- */
typedef struct presec_enc_s {
  uint8_t *buf;
  size_t len;
  size_t cap;
  int err;
} presec_enc_t;

void presec_enc_init(presec_enc_t *e);
void presec_enc_free(presec_enc_t *e); /* cleanses before freeing */
void presec_enc_add(presec_enc_t *e, const void *x, size_t len);
void presec_enc_add_str(presec_enc_t *e, const char *label);
/* big-endian, right-aligned integer of width bytes (1..8) */
void presec_enc_add_uint(presec_enc_t *e, uint64_t value, size_t width);
/* adds a nested enc() as one element */
void presec_enc_add_enc(presec_enc_t *e, const presec_enc_t *inner);

/* big-endian helper */
void presec_put_be(uint8_t *out, uint64_t value, size_t width);

#ifdef __cplusplus
}
#endif

#endif /* PRESEC_CRYPTO_H */
