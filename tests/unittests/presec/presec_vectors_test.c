/*
 * presec_vectors_test.c - reproduces presec_vectors.json with the repo's
 * presec_crypto / presec_proto build. Canonical copy:
 * presec/src/tests/presec_vectors_test.c. Exit code 0 = all checks passed.
 */
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>

#include "presec_proto.h"
#include "presec_vectors.h"

static int failures = 0;
static int checks = 0;

/* A.6.1 timing hooks */
static int g_plain_calls, g_ex_calls, g_ex_bad;
static void plain_cb(const char *name, uint64_t ns, void *ctx)
{
  (void)name; (void)ns; (void)ctx;
  g_plain_calls++;
}
static void ex_cb(const char *name, uint64_t ns, int64_t cycles, int64_t instr, void *ctx)
{
  (void)ns; (void)ctx;
  g_ex_calls++;
  /* counters either unavailable (-1 / -1, e.g. no perf rights) or both positive */
  if (strcmp(name, "hash") != 0 || !((cycles == -1 && instr == -1) || (cycles > 0 && instr > 0)))
    g_ex_bad++;
}

/* evidence lines: the last report */
static int g_ev_calls;
static char g_ev_name[32], g_ev_kind[8], g_ev_hex[129];
static void ev_cb(const char *name, const char *kind, const char *hex, void *ctx)
{
  (void)ctx;
  g_ev_calls++;
  snprintf(g_ev_name, sizeof(g_ev_name), "%s", name);
  snprintf(g_ev_kind, sizeof(g_ev_kind), "%s", kind);
  snprintf(g_ev_hex, sizeof(g_ev_hex), "%s", hex);
}

static void check_bytes(const char *name, const uint8_t *got, const uint8_t *exp, size_t len)
{
  checks++;
  if (memcmp(got, exp, len) != 0) {
    char g[2 * 256 + 1], x[2 * 256 + 1];
    size_t n = len > 256 ? 256 : len;
    presec_hex_encode(got, n, g);
    presec_hex_encode(exp, n, x);
    printf("FAIL %-24s\n  got %s\n  exp %s\n", name, g, x);
    failures++;
  } else {
    printf("ok   %s\n", name);
  }
}

static void check_true(const char *name, int cond)
{
  checks++;
  if (!cond) {
    printf("FAIL %s\n", name);
    failures++;
  } else {
    printf("ok   %s\n", name);
  }
}

int main(void)
{
  uint8_t buf32[32], buf64[64], tag[PRESEC_TAG_LEN], plmn[3], bad[64];
  uint8_t sk[32], pk[32], pk2[32], s1[32], s2[32];
  char fp[PRESEC_FP_HEX_LEN + 1];
  presec_cell_t cell;
  presec_enc_t e;
  uint8_t th0[32], th1[32], th2[32], th3[32], th4[32], th5[32], th6[32];
  uint8_t kpreas[32], kprenas[32], akab[32], ck[32];
  const uint16_t rnti = (uint16_t)PV_RNTI;
  const uint64_t ue_rrc_id = PV_UE_RRC_ID;

  printf("presec vector test, runtime %s\n", OpenSSL_version(OPENSSL_VERSION));

  /* enc() and field encodings */
  check_true("plmn_bcd", presec_plmn_bcd(PV_MCC, PV_MNC, PV_MNC_LEN, plmn) == 0);
  check_bytes("plmn", plmn, PV_plmn, 3);
  memcpy(cell.plmn, plmn, 3);
  cell.tac = PV_TAC;
  cell.gnb_id = PV_GNB_ID;
  cell.nci = PV_NCI;
  presec_enc_init(&e);
  presec_enc_add_str(&e, "SIB1");
  presec_enc_add_uint(&e, cell.gnb_id, PRESEC_W_GNB_ID);
  presec_enc_add(&e, cell.plmn, PRESEC_W_PLMN);
  presec_enc_add_uint(&e, cell.tac, PRESEC_W_TAC);
  presec_enc_add_uint(&e, cell.nci, PRESEC_W_NCI);
  check_true("enc sib1 len", !e.err && e.len == sizeof(PV_sib1_msg));
  if (!e.err && e.len == sizeof(PV_sib1_msg))
    check_bytes("enc sib1_msg", e.buf, PV_sib1_msg, e.len);
  presec_enc_free(&e);
  presec_enc_init(&e);
  presec_enc_add_uint(&e, 0x1000000, 3); /* does not fit -> error */
  check_true("enc overflow rejected", e.err);
  presec_enc_free(&e);

  /* public keys from private keys */
  presec_sign_pub_from_priv(PV_sk_gnb_sig, buf32);
  check_bytes("pk_gnb_sig", buf32, PV_pk_gnb_sig, 32);
  presec_sign_pub_from_priv(PV_sk_amf_sig, buf32);
  check_bytes("pk_amf_sig", buf32, PV_pk_amf_sig, 32);
  presec_ecdh_pub_from_priv(PV_sk_gnb_eph_rrc, buf32);
  check_bytes("pk_gnb_eph_rrc", buf32, PV_pk_gnb_eph_rrc, 32);
  presec_ecdh_pub_from_priv(PV_sk_ue_eph_rrc, buf32);
  check_bytes("pk_ue_eph_rrc", buf32, PV_pk_ue_eph_rrc, 32);
  presec_ecdh_pub_from_priv(PV_sk_ue_eph_nas, buf32);
  check_bytes("pk_ue_eph_nas", buf32, PV_pk_ue_eph_nas, 32);
  presec_ecdh_pub_from_priv(PV_sk_amf_eph_nas, buf32);
  check_bytes("pk_amf_eph_nas", buf32, PV_pk_amf_eph_nas, 32);

  /* 4.2 SIB1 */
  check_true("sib1_sign", presec_sib1_sign(PV_sk_gnb_sig, &cell, buf64) == 0);
  check_bytes("sig_sib", buf64, PV_sig_sib, 64);
  check_true("sib1_verify", presec_sib1_verify(PV_pk_gnb_sig, &cell, PV_sig_sib) == 1);
  check_true("sib1_verify wrong pk", presec_sib1_verify(PV_pk_amf_sig, &cell, PV_sig_sib) == 0);
  cell.tac ^= 1;
  check_true("sib1_verify wrong tac", presec_sib1_verify(PV_pk_gnb_sig, &cell, PV_sig_sib) == 0);
  cell.tac ^= 1;

  /* 4.4 RRCSetup */
  presec_rrcsetup_sign(PV_sk_gnb_sig, rnti, ue_rrc_id, PV_pk_gnb_eph_rrc, PV_nonce_gnb_rrc, buf64);
  check_bytes("sig_gnb_rrc", buf64, PV_sig_gnb_rrc, 64);
  check_true("rrcsetup_verify",
             presec_rrcsetup_verify(PV_pk_gnb_sig, rnti, ue_rrc_id, PV_pk_gnb_eph_rrc, PV_nonce_gnb_rrc,
                                    PV_sig_gnb_rrc) == 1);
  memcpy(bad, PV_sig_gnb_rrc, 64);
  bad[10] ^= 0x01;
  check_true("rrcsetup_verify corrupted",
             presec_rrcsetup_verify(PV_pk_gnb_sig, rnti, ue_rrc_id, PV_pk_gnb_eph_rrc, PV_nonce_gnb_rrc, bad)
                 == 0);

  /* 4.5 / 4.6 */
  presec_ecdh(PV_sk_ue_eph_rrc, PV_pk_gnb_eph_rrc, s1);
  presec_ecdh(PV_sk_gnb_eph_rrc, PV_pk_ue_eph_rrc, s2);
  check_bytes("dh_rrc (UE)", s1, PV_dh_rrc, 32);
  check_bytes("dh_rrc (gNB)", s2, PV_dh_rrc, 32);
  presec_kpreas(s1, PV_pk_ue_eph_rrc, PV_nonce_ue_rrc, PV_pk_gnb_eph_rrc, PV_nonce_gnb_rrc, kpreas);
  check_bytes("kpreas", kpreas, PV_kpreas, 32);
  presec_th0(&cell, rnti, ue_rrc_id, th0);
  check_bytes("th0", th0, PV_th0, 32);
  presec_th_next(PV_m0, sizeof(PV_m0), th0, th1);
  check_bytes("th1", th1, PV_th1, 32);
  presec_rrc_complete_tag(kpreas, rnti, ue_rrc_id, plmn, PV_m0, sizeof(PV_m0), PV_pk_ue_eph_rrc, PV_nonce_ue_rrc,
                          th1, tag);
  check_bytes("auth_tag_rrc_complete", tag, PV_auth_tag_rrc_complete, PRESEC_TAG_LEN);
  /* TH0 mismatch (altered RNTI) must change the tag */
  presec_th0(&cell, (uint16_t)(rnti ^ 1), ue_rrc_id, buf32);
  presec_th_next(PV_m0, sizeof(PV_m0), buf32, buf32);
  presec_rrc_complete_tag(kpreas, rnti, ue_rrc_id, plmn, PV_m0, sizeof(PV_m0), PV_pk_ue_eph_rrc, PV_nonce_ue_rrc,
                          buf32, bad);
  check_true("rrc_complete_tag TH0 mismatch differs", !presec_ct_equal(bad, PV_auth_tag_rrc_complete, 16));

  /* 4.10 */
  presec_info_transfer_tag(kpreas, 0, rnti, ue_rrc_id, PV_m1_full, sizeof(PV_m1_full), tag);
  check_bytes("rrc_mac_dl", tag, PV_rrc_mac_dl, PRESEC_TAG_LEN);
  presec_info_transfer_tag(kpreas, 1, rnti, ue_rrc_id, PV_m2_full, sizeof(PV_m2_full), tag);
  check_bytes("rrc_mac_ul", tag, PV_rrc_mac_ul, PRESEC_TAG_LEN);

  /* 4.9 / 4.11 */
  presec_ecdh(PV_sk_amf_eph_nas, PV_pk_ue_eph_nas, s1);
  presec_ecdh(PV_sk_ue_eph_nas, PV_pk_amf_eph_nas, s2);
  check_bytes("dh_nas (AMF)", s1, PV_dh_nas, 32);
  check_bytes("dh_nas (UE)", s2, PV_dh_nas, 32);
  presec_kprenas(s1, th1, PV_pk_ue_eph_nas, PV_nonce_ue_nas, PV_pk_amf_eph_nas, PV_nonce_amf_nas, kprenas);
  check_bytes("kprenas", kprenas, PV_kprenas, 32);
  presec_th_next(PV_m1, sizeof(PV_m1), th1, th2);
  check_bytes("th2", th2, PV_th2, 32);
  presec_authreq_sign(PV_sk_amf_sig, PV_pk_ue_eph_nas, PV_nonce_ue_nas, PV_pk_amf_eph_nas, PV_nonce_amf_nas, th2,
                      buf64);
  check_bytes("sig_amf_nas", buf64, PV_sig_amf_nas, 64);
  check_true("authreq_verify", presec_authreq_verify(PV_pk_amf_sig, PV_pk_ue_eph_nas, PV_nonce_ue_nas,
                                                     PV_pk_amf_eph_nas, PV_nonce_amf_nas, th2, PV_sig_amf_nas)
                                   == 1);
  check_true("authreq_verify wrong pk", presec_authreq_verify(PV_pk_gnb_sig, PV_pk_ue_eph_nas, PV_nonce_ue_nas,
                                                              PV_pk_amf_eph_nas, PV_nonce_amf_nas, th2,
                                                              PV_sig_amf_nas)
                                            == 0);
  check_true("m1_full = m1 || 7F IE", sizeof(PV_m1_full) == sizeof(PV_m1) + 3 + 64
                                          && memcmp(PV_m1_full, PV_m1, sizeof(PV_m1)) == 0
                                          && PV_m1_full[sizeof(PV_m1)] == PRESEC_NAS_IEI_CRYPTO);
  presec_th_next(PV_m2, sizeof(PV_m2), th2, th3);
  check_bytes("th3", th3, PV_th3, 32);
  presec_authresp_tag(kprenas, th3, tag);
  check_bytes("auth_tag_ue_2", tag, PV_auth_tag_ue_2, PRESEC_TAG_LEN);

  /* 4.13 / 4.14 */
  presec_th_next(PV_m3, sizeof(PV_m3), th3, th4);
  check_bytes("th4", th4, PV_th4, 32);
  presec_th_next(PV_m4, sizeof(PV_m4), th4, th5);
  check_bytes("th5", th5, PV_th5, 32);
  presec_th_next(PV_m5, sizeof(PV_m5), th5, th6);
  check_bytes("th6", th6, PV_th6, 32);
  presec_aka_binding(PV_kseaf, PV_TAC, akab);
  check_bytes("aka_binding", akab, PV_aka_binding, 32);
  presec_ck_nas0(kprenas, akab, th6, ck);
  check_bytes("ck_nas_0", ck, PV_ck_nas_0, 32);
  presec_fingerprint(ck, fp);
  check_true("ck_nas_0_fp", strcmp(fp, PV_ck_nas_0_fp) == 0);

  /* RRC TLV containers (SPEC 4) */
  {
    presec_rrc_fields_t f, g;
    uint8_t ext[PRESEC_RRC_TLV_MAX_LEN], m[PRESEC_RRC_TLV_MAX_LEN];
    size_t n;

    memset(&f, 0, sizeof(f));
    f.sig = PV_sig_sib;
    n = presec_rrc_tlv_encode(&f, ext, sizeof(ext));
    check_true("ext_sib1 len", n == sizeof(PV_ext_sib1));
    check_bytes("ext_sib1", ext, PV_ext_sib1, sizeof(PV_ext_sib1));

    memset(&f, 0, sizeof(f));
    f.pk = PV_pk_gnb_eph_rrc;
    f.nonce = PV_nonce_gnb_rrc;
    f.sig = PV_sig_gnb_rrc;
    n = presec_rrc_tlv_encode(&f, ext, sizeof(ext));
    check_true("ext_rrcsetup len", n == sizeof(PV_ext_rrcsetup));
    check_bytes("ext_rrcsetup", ext, PV_ext_rrcsetup, sizeof(PV_ext_rrcsetup));
    check_true("ext_rrcsetup parse", presec_rrc_tlv_parse(PV_ext_rrcsetup, sizeof(PV_ext_rrcsetup), &g) == 0
                                         && g.pk && g.nonce && g.sig && !g.tag
                                         && memcmp(g.pk, PV_pk_gnb_eph_rrc, 32) == 0
                                         && memcmp(g.nonce, PV_nonce_gnb_rrc, 16) == 0
                                         && memcmp(g.sig, PV_sig_gnb_rrc, 64) == 0);
    check_true("ext_rrcsetup small cap", presec_rrc_tlv_encode(&f, ext, sizeof(PV_ext_rrcsetup) - 1) == 0);

    memset(&f, 0, sizeof(f));
    f.pk = PV_pk_ue_eph_rrc;
    f.nonce = PV_nonce_ue_rrc;
    f.tag = PV_auth_tag_rrc_complete;
    n = presec_rrc_tlv_encode(&f, ext, sizeof(ext));
    check_true("ext_rrcsetup_complete len", n == sizeof(PV_ext_rrcsetup_complete));
    check_bytes("ext_rrcsetup_complete", ext, PV_ext_rrcsetup_complete, sizeof(PV_ext_rrcsetup_complete));
    check_true("ext_rrcsetup_complete parse",
               presec_rrc_tlv_parse(PV_ext_rrcsetup_complete, sizeof(PV_ext_rrcsetup_complete), &g) == 0 && g.pk
                   && g.nonce && !g.sig && g.tag && memcmp(g.tag, PV_auth_tag_rrc_complete, 16) == 0);

    memset(&f, 0, sizeof(f));
    f.tag = PV_rrc_mac_dl;
    n = presec_rrc_tlv_encode(&f, ext, sizeof(ext));
    check_true("ext_dl_info", n == sizeof(PV_ext_dl_info) && memcmp(ext, PV_ext_dl_info, n) == 0);
    f.tag = PV_rrc_mac_ul;
    n = presec_rrc_tlv_encode(&f, ext, sizeof(ext));
    check_true("ext_ul_info", n == sizeof(PV_ext_ul_info) && memcmp(ext, PV_ext_ul_info, n) == 0);

    /* malformed containers must be rejected */
    check_true("tlv empty rejected", presec_rrc_tlv_parse(ext, 0, &g) != 0);
    check_true("tlv truncated rejected", presec_rrc_tlv_parse(PV_ext_rrcsetup, sizeof(PV_ext_rrcsetup) - 1, &g) != 0);
    memcpy(m, PV_ext_dl_info, sizeof(PV_ext_dl_info));
    memcpy(m + sizeof(PV_ext_dl_info), PV_ext_dl_info, sizeof(PV_ext_dl_info));
    check_true("tlv duplicate rejected", presec_rrc_tlv_parse(m, 2 * sizeof(PV_ext_dl_info), &g) != 0);
    memcpy(m, PV_ext_dl_info, sizeof(PV_ext_dl_info));
    m[0] = 0x05;
    check_true("tlv unknown type rejected", presec_rrc_tlv_parse(m, sizeof(PV_ext_dl_info), &g) != 0);
    m[0] = PRESEC_RRC_TLV_TAG;
    m[2] = 15;
    check_true("tlv wrong length rejected", presec_rrc_tlv_parse(m, sizeof(PV_ext_dl_info) - 1, &g) != 0);
    memcpy(m, PV_ext_rrcsetup + 3 + 32, 3 + 16);        /* nonce first */
    memcpy(m + 3 + 16, PV_ext_rrcsetup, 3 + 32);        /* then pk */
    check_true("tlv out of order rejected", presec_rrc_tlv_parse(m, 3 + 16 + 3 + 32, &g) != 0);
  }

  /* 3.1 pre-security rejects (D10) */
  {
    uint8_t g[64], t16[16], r[16];
    check_true("nas reject DL sig == vector",
               presec_nas_reject_sign(PV_sk_amf_sig, PV_th1, PV_rej_reg_r, sizeof(PV_rej_reg_r), g) == 0
                   && memcmp(g, PV_sig_rej_reg_dl, 64) == 0);
    check_true("nas reject DL sig verifies",
               presec_nas_reject_verify(PV_pk_amf_sig, PV_th1, PV_rej_reg_r, sizeof(PV_rej_reg_r), PV_sig_rej_reg_dl) == 1);
    check_true("nas reject DL sig: other session (TH2) rejected",
               presec_nas_reject_verify(PV_pk_amf_sig, PV_th2, PV_rej_reg_r, sizeof(PV_rej_reg_r), PV_sig_rej_reg_dl) == 0);
    memcpy(r, PV_rej_reg_r, sizeof(PV_rej_reg_r));
    r[3] ^= 1; /* other cause */
    check_true("nas reject DL sig: changed cause rejected",
               presec_nas_reject_verify(PV_pk_amf_sig, PV_th1, r, sizeof(PV_rej_reg_r), PV_sig_rej_reg_dl) == 0);
    check_true("nas reject DL tag == vector",
               presec_nas_reject_mac(PV_kprenas, 0, PV_th2, PV_rej_auth_r, sizeof(PV_rej_auth_r), t16) == 0
                   && memcmp(t16, PV_tag_rej_auth_dl, 16) == 0);
    check_true("nas reject UL tag (AuthFailure) == vector",
               presec_nas_reject_mac(PV_kprenas, 1, PV_th2, PV_rej_authfail_r, sizeof(PV_rej_authfail_r), t16) == 0
                   && memcmp(t16, PV_tag_rej_authfail_ul, 16) == 0);
    check_true("nas reject UL tag (SMR) == vector",
               presec_nas_reject_mac(PV_kprenas, 1, PV_th2, PV_rej_smr_r, sizeof(PV_rej_smr_r), t16) == 0
                   && memcmp(t16, PV_tag_rej_smr_ul, 16) == 0);
    presec_nas_reject_mac(PV_kprenas, 0, PV_th2, PV_rej_smr_r, sizeof(PV_rej_smr_r), t16);
    check_true("nas reject: DL label != UL label (no reflection)", memcmp(t16, PV_tag_rej_smr_ul, 16) != 0);
    check_true("rrc reject sig == vector",
               presec_rrc_reject_sign(PV_sk_gnb_sig, PV_RNTI, PV_UE_RRC_ID, PV_rrc_reject_r, sizeof(PV_rrc_reject_r), g) == 0
                   && memcmp(g, PV_sig_rrc_reject, 64) == 0);
    check_true("rrc reject sig verifies",
               presec_rrc_reject_verify(PV_pk_gnb_sig, PV_RNTI, PV_UE_RRC_ID, PV_rrc_reject_r, sizeof(PV_rrc_reject_r),
                                        PV_sig_rrc_reject) == 1);
    check_true("rrc reject sig: other UE_RRC_ID rejected",
               presec_rrc_reject_verify(PV_pk_gnb_sig, PV_RNTI, PV_UE_RRC_ID ^ 1, PV_rrc_reject_r,
                                        sizeof(PV_rrc_reject_r), PV_sig_rrc_reject) == 0);
    check_true("rrc release tag == vector",
               presec_rrc_release_mac(PV_kpreas, PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r, sizeof(PV_rrc_release_r), t16) == 0
                   && memcmp(t16, PV_tag_rrc_release, 16) == 0);
    check_true("rrc release sig == vector",
               presec_rrc_release_sign(PV_sk_gnb_sig, PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r, sizeof(PV_rrc_release_r), g) == 0
                   && memcmp(g, PV_sig_rrc_release, 64) == 0
                   && presec_rrc_release_verify(PV_pk_gnb_sig, PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r,
                                                sizeof(PV_rrc_release_r), g) == 1);
    check_true("rrc release sig is not an rrc reject sig",
               presec_rrc_reject_verify(PV_pk_gnb_sig, PV_RNTI, PV_UE_RRC_ID, PV_rrc_release_r, sizeof(PV_rrc_release_r),
                                        PV_sig_rrc_release) == 0);
  }

  /* T8 message names */
  {
    char hx[9];
    const uint8_t b[5] = {0x00, 0x7e, 0xab, 0x0f, 0xff};
    check_true("hex full", presec_hex(hx, sizeof(hx), b, 4) == 4 && strcmp(hx, "007eab0f") == 0);
    check_true("hex truncated", presec_hex(hx, sizeof(hx), b, 5) == 4 && strcmp(hx, "007eab0f") == 0);
    check_true("hex empty", presec_hex(hx, sizeof(hx), NULL, 3) == 0 && hx[0] == '\0');
  }
  check_true("nas name plain M0", strcmp(presec_nas_msg_name(PV_m0, sizeof(PV_m0)), "REGREQ") == 0);
  check_true("nas name plain M1", strcmp(presec_nas_msg_name(PV_m1_full, sizeof(PV_m1_full)), "AUTHREQ") == 0);
  {
    uint8_t prot[16] = {0x7e, 0x02, 1, 2, 3, 4, 5, 0x7e, 0x00, 0x42};
    check_true("nas name protected RegAccept", strcmp(presec_nas_msg_name(prot, 10), "REGACCEPT") == 0);
  }

  /* random keygen round trip */
  check_true("ecdh_keygen", presec_ecdh_keygen(sk, pk) == 0);
  presec_ecdh_pub_from_priv(sk, pk2);
  check_true("ecdh_keygen pk consistent", memcmp(pk, pk2, 32) == 0);
  memset(pk2, 0, 32);
  check_true("ecdh rejects zero pk", presec_ecdh(sk, pk2, s1) != 0);
  check_true("hex round trip", presec_hex_decode("0a0B ", s1, 2) == 0 && s1[0] == 0x0a && s1[1] == 0x0b);

  /* A.6.1: plain callback, extended callback (takes precedence), off again */
  {
    uint8_t h[PRESEC_HASH_LEN];
    const char *m;
    presec_set_timing_cb(plain_cb, NULL);
    presec_hash((const uint8_t *)"x", 1, h);
    check_true("timing cb called", g_plain_calls == 1);
    presec_set_timing_ex_cb(ex_cb, NULL);
    presec_hash((const uint8_t *)"x", 1, h);
    presec_hash((const uint8_t *)"y", 1, h);
    check_true("timing ex cb takes precedence", g_plain_calls == 1 && g_ex_calls == 2 && g_ex_bad == 0);
    m = presec_cycle_counting_method();
    check_true("cycle counting method", !strcmp(m, "rdpmc") || !strcmp(m, "read") || !strcmp(m, "unavailable"));
    printf("  (cycle counting method in this test: %s)\n", m);
    presec_set_timing_ex_cb(NULL, NULL);
    presec_set_timing_cb(NULL, NULL);
    presec_hash((const uint8_t *)"x", 1, h);
    check_true("timing hooks off", g_plain_calls == 1 && g_ex_calls == 2);
  }

  /* evidence lines (PDU-logging runs): off by default; values and fingerprints as specified; the
   * fingerprint hash is not timed; the derivations report by name */
  {
    uint8_t k[32], t[32];
    char hx[65];
    int plain0;
    g_ev_calls = 0;
    check_true("evidence off by default", !presec_evidence_on());
    presec_kpreas(PV_dh_rrc, PV_pk_ue_eph_rrc, PV_nonce_ue_rrc, PV_pk_gnb_eph_rrc, PV_nonce_gnb_rrc, k);
    check_true("evidence off: no report", g_ev_calls == 0);
    presec_set_evidence_cb(ev_cb, NULL);
    presec_set_timing_cb(plain_cb, NULL);
    plain0 = g_plain_calls;
    presec_evidence_key("K", PV_kpreas, 32);
    presec_fingerprint(PV_kpreas, fp);
    check_true("evidence fp = presec_fingerprint", g_ev_calls == 1 && !strcmp(g_ev_kind, "fp") && !strcmp(g_ev_hex, fp));
    check_true("evidence fp not timed", g_plain_calls == plain0 + 1); /* +1: presec_fingerprint itself */
    presec_set_timing_cb(NULL, NULL);
    presec_kpreas(PV_dh_rrc, PV_pk_ue_eph_rrc, PV_nonce_ue_rrc, PV_pk_gnb_eph_rrc, PV_nonce_gnb_rrc, k);
    check_true("evidence KpreAS", !strcmp(g_ev_name, "KpreAS") && !strcmp(g_ev_hex, fp));
    presec_th0(&cell, rnti, ue_rrc_id, t);
    presec_hex_encode(PV_th0, 32, hx);
    check_true("evidence TH0 value", !strcmp(g_ev_name, "TH0") && !strcmp(g_ev_kind, "value") && !strcmp(g_ev_hex, hx));
    presec_ck_nas0(PV_kprenas, PV_aka_binding, PV_th6, k);
    presec_fingerprint(PV_ck_nas_0, fp);
    check_true("evidence CK_NAS_0", !strcmp(g_ev_name, "CK_NAS_0") && !strcmp(g_ev_hex, fp));
    presec_set_evidence_cb(NULL, NULL);
    g_ev_calls = 0;
    presec_th0(&cell, rnti, ue_rrc_id, t);
    check_true("evidence off again", g_ev_calls == 0 && !presec_evidence_on());
  }

  printf("%d/%d checks passed\n", checks - failures, checks);
  return failures == 0 ? 0 : 1;
}
