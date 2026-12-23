/*
 * presec_proto.c - V13 SUCI-path derivations (presec/SPEC.md section 3).
 * Canonical copy: presec/src/presec_proto.c.
 */
#include "presec_proto.h"

#include <string.h>

int presec_plmn_bcd(uint16_t mcc, uint16_t mnc, int mnc_len, uint8_t out[PRESEC_W_PLMN])
{
  uint8_t mcc1, mcc2, mcc3, mnc1, mnc2, mnc3;

  if (mcc > 999 || (mnc_len != 2 && mnc_len != 3) || (mnc_len == 2 && mnc > 99) || mnc > 999)
    return -1;
  mcc1 = (uint8_t)(mcc / 100);
  mcc2 = (uint8_t)((mcc / 10) % 10);
  mcc3 = (uint8_t)(mcc % 10);
  if (mnc_len == 3) {
    mnc1 = (uint8_t)(mnc / 100);
    mnc2 = (uint8_t)((mnc / 10) % 10);
    mnc3 = (uint8_t)(mnc % 10);
  } else {
    mnc1 = (uint8_t)(mnc / 10);
    mnc2 = (uint8_t)(mnc % 10);
    mnc3 = 0x0f;
  }
  out[0] = (uint8_t)((mcc2 << 4) | mcc1);
  out[1] = (uint8_t)((mnc3 << 4) | mcc3);
  out[2] = (uint8_t)((mnc2 << 4) | mnc1);
  return 0;
}

static int presec_hash_enc(presec_enc_t *e, uint8_t out[PRESEC_HASH_LEN])
{
  int rc = e->err ? -1 : presec_hash(e->buf, e->len, out);
  presec_enc_free(e);
  return rc;
}

static int presec_mac_enc(const uint8_t key[PRESEC_KEY_LEN], presec_enc_t *e, uint8_t tag[PRESEC_TAG_LEN])
{
  int rc = e->err ? -1 : presec_mac(key, e->buf, e->len, tag);
  presec_enc_free(e);
  return rc;
}

static int presec_kdf_enc(const uint8_t ikm[PRESEC_KEY_LEN], presec_enc_t *info, uint8_t out[PRESEC_KEY_LEN])
{
  int rc = info->err ? -1 : presec_kdf(ikm, PRESEC_KEY_LEN, info->buf, info->len, out);
  presec_enc_free(info);
  return rc;
}

static void presec_enc_cell(presec_enc_t *e, const presec_cell_t *cell, int with_label)
{
  if (with_label) {
    /* SIB1 order: gNB_ID, PLMN, TAC, NCI */
    presec_enc_add_str(e, "SIB1");
    presec_enc_add_uint(e, cell->gnb_id, PRESEC_W_GNB_ID);
    presec_enc_add(e, cell->plmn, PRESEC_W_PLMN);
    presec_enc_add_uint(e, cell->tac, PRESEC_W_TAC);
    presec_enc_add_uint(e, cell->nci, PRESEC_W_NCI);
  } else {
    /* TH0 order: PLMN, TAC, gNB_ID, NCI */
    presec_enc_add(e, cell->plmn, PRESEC_W_PLMN);
    presec_enc_add_uint(e, cell->tac, PRESEC_W_TAC);
    presec_enc_add_uint(e, cell->gnb_id, PRESEC_W_GNB_ID);
    presec_enc_add_uint(e, cell->nci, PRESEC_W_NCI);
  }
}

/* ------------------------------------------------------------------ SIB1 */

int presec_sib1_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], const presec_cell_t *cell,
                     uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int rc;
  presec_enc_init(&e);
  presec_enc_cell(&e, cell, 1);
  rc = e.err ? -1 : presec_sign(sk_gnb_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return rc;
}

int presec_sib1_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], const presec_cell_t *cell,
                       const uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int ok;
  presec_enc_init(&e);
  presec_enc_cell(&e, cell, 1);
  ok = e.err ? 0 : presec_verify(pk_gnb_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return ok;
}

/* -------------------------------------------------------------- RRCSetup */

static void presec_enc_rrcsetup(presec_enc_t *e, uint16_t rnti, uint64_t ue_rrc_id, const uint8_t *pk,
                                const uint8_t *nonce)
{
  presec_enc_add_str(e, "RRCSetup");
  presec_enc_add_uint(e, rnti, PRESEC_W_RNTI);
  presec_enc_add_uint(e, ue_rrc_id, PRESEC_W_UE_RRC_ID);
  presec_enc_add(e, pk, PRESEC_ECDH_PK_LEN);
  presec_enc_add(e, nonce, PRESEC_NONCE_LEN);
}

int presec_rrcsetup_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                         const uint8_t pk_gnb_eph_rrc[PRESEC_ECDH_PK_LEN],
                         const uint8_t nonce_gnb_rrc[PRESEC_NONCE_LEN], uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int rc;
  presec_enc_init(&e);
  presec_enc_rrcsetup(&e, rnti, ue_rrc_id, pk_gnb_eph_rrc, nonce_gnb_rrc);
  rc = e.err ? -1 : presec_sign(sk_gnb_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return rc;
}

int presec_rrcsetup_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                           const uint8_t pk_gnb_eph_rrc[PRESEC_ECDH_PK_LEN],
                           const uint8_t nonce_gnb_rrc[PRESEC_NONCE_LEN], const uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int ok;
  presec_enc_init(&e);
  presec_enc_rrcsetup(&e, rnti, ue_rrc_id, pk_gnb_eph_rrc, nonce_gnb_rrc);
  ok = e.err ? 0 : presec_verify(pk_gnb_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return ok;
}

/* ---------------------------------------------------------- KpreAS / TH0 */

static void presec_enc_pair(presec_enc_t *e, const uint8_t *pk, const uint8_t *nonce)
{
  presec_enc_t inner;
  presec_enc_init(&inner);
  presec_enc_add(&inner, pk, PRESEC_ECDH_PK_LEN);
  presec_enc_add(&inner, nonce, PRESEC_NONCE_LEN);
  presec_enc_add_enc(e, &inner);
  presec_enc_free(&inner);
}

int presec_kpreas(const uint8_t dh_rrc[PRESEC_KEY_LEN],
                  const uint8_t pk_ue_eph_rrc[PRESEC_ECDH_PK_LEN], const uint8_t nonce_ue_rrc[PRESEC_NONCE_LEN],
                  const uint8_t pk_gnb_eph_rrc[PRESEC_ECDH_PK_LEN], const uint8_t nonce_gnb_rrc[PRESEC_NONCE_LEN],
                  uint8_t kpreas[PRESEC_KEY_LEN])
{
  presec_enc_t info;
  presec_enc_init(&info);
  presec_enc_add_str(&info, "KpreAS");
  presec_enc_pair(&info, pk_ue_eph_rrc, nonce_ue_rrc);
  presec_enc_pair(&info, pk_gnb_eph_rrc, nonce_gnb_rrc);
  {
    int rc = presec_kdf_enc(dh_rrc, &info, kpreas);
    if (rc == 0)
      presec_evidence_key("KpreAS", kpreas, PRESEC_KEY_LEN); /* evidence line (PDU-logging runs only) */
    return rc;
  }
}

int presec_th0(const presec_cell_t *cell, uint16_t rnti, uint64_t ue_rrc_id, uint8_t th0[PRESEC_HASH_LEN])
{
  presec_enc_t e;
  presec_enc_init(&e);
  presec_enc_cell(&e, cell, 0);
  presec_enc_add_uint(&e, rnti, PRESEC_W_RNTI);
  presec_enc_add_uint(&e, ue_rrc_id, PRESEC_W_UE_RRC_ID);
  {
    int rc = presec_hash_enc(&e, th0);
    if (rc == 0)
      presec_evidence_value("TH0", th0, PRESEC_HASH_LEN); /* evidence line (PDU-logging runs only) */
    return rc;
  }
}

int presec_th_next(const uint8_t *m, size_t m_len, const uint8_t th_prev[PRESEC_HASH_LEN],
                   uint8_t th_out[PRESEC_HASH_LEN])
{
  presec_enc_t e;
  presec_enc_init(&e);
  presec_enc_add(&e, m, m_len);
  presec_enc_add(&e, th_prev, PRESEC_HASH_LEN);
  return presec_hash_enc(&e, th_out);
}

/* ------------------------------------------------------ RRCSetupComplete */

int presec_rrc_complete_tag(const uint8_t kpreas[PRESEC_KEY_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                            const uint8_t plmn[PRESEC_W_PLMN], const uint8_t *m0, size_t m0_len,
                            const uint8_t pk_ue_eph_rrc[PRESEC_ECDH_PK_LEN],
                            const uint8_t nonce_ue_rrc[PRESEC_NONCE_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                            uint8_t tag[PRESEC_TAG_LEN])
{
  presec_enc_t std_part, add_part, body, outer;

  presec_enc_init(&std_part);
  presec_enc_add_str(&std_part, "RRCSetupComplete");
  presec_enc_add_uint(&std_part, rnti, PRESEC_W_RNTI);
  presec_enc_add_uint(&std_part, ue_rrc_id, PRESEC_W_UE_RRC_ID);
  presec_enc_add(&std_part, plmn, PRESEC_W_PLMN);

  presec_enc_init(&add_part);
  presec_enc_add(&add_part, m0, m0_len);
  presec_enc_add(&add_part, pk_ue_eph_rrc, PRESEC_ECDH_PK_LEN);
  presec_enc_add(&add_part, nonce_ue_rrc, PRESEC_NONCE_LEN);

  presec_enc_init(&body);
  presec_enc_add_enc(&body, &std_part);
  presec_enc_add_enc(&body, &add_part);

  presec_enc_init(&outer);
  presec_enc_add_enc(&outer, &body);
  presec_enc_add(&outer, th1, PRESEC_HASH_LEN);

  presec_enc_free(&std_part);
  presec_enc_free(&add_part);
  presec_enc_free(&body);
  return presec_mac_enc(kpreas, &outer, tag);
}

int presec_info_transfer_tag(const uint8_t kpreas[PRESEC_KEY_LEN], int is_ul, uint16_t rnti, uint64_t ue_rrc_id,
                             const uint8_t *nas_pdu, size_t nas_len, uint8_t tag[PRESEC_TAG_LEN])
{
  presec_enc_t e;
  presec_enc_init(&e);
  presec_enc_add_str(&e, is_ul ? "ULInformationTransfer" : "DLInformationTransfer");
  presec_enc_add_uint(&e, rnti, PRESEC_W_RNTI);
  presec_enc_add_uint(&e, ue_rrc_id, PRESEC_W_UE_RRC_ID);
  presec_enc_add(&e, nas_pdu, nas_len);
  return presec_mac_enc(kpreas, &e, tag);
}

/* ------------------------------------------------------------------- NAS */

int presec_kprenas(const uint8_t dh_nas[PRESEC_KEY_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                   const uint8_t pk_ue_eph_nas[PRESEC_ECDH_PK_LEN], const uint8_t nonce_ue_nas[PRESEC_NONCE_LEN],
                   const uint8_t pk_amf_eph_nas[PRESEC_ECDH_PK_LEN], const uint8_t nonce_amf_nas[PRESEC_NONCE_LEN],
                   uint8_t kprenas[PRESEC_KEY_LEN])
{
  presec_enc_t info;
  presec_enc_init(&info);
  presec_enc_add_str(&info, "KpreNAS");
  presec_enc_add(&info, th1, PRESEC_HASH_LEN);
  presec_enc_pair(&info, pk_ue_eph_nas, nonce_ue_nas);
  presec_enc_pair(&info, pk_amf_eph_nas, nonce_amf_nas);
  {
    int rc = presec_kdf_enc(dh_nas, &info, kprenas);
    if (rc == 0)
      presec_evidence_key("KpreNAS", kprenas, PRESEC_KEY_LEN); /* evidence line (PDU-logging runs only) */
    return rc;
  }
}

static void presec_enc_bootstrap(presec_enc_t *e, const uint8_t *pk_ue, const uint8_t *n_ue, const uint8_t *pk_amf,
                                 const uint8_t *n_amf, const uint8_t *th2)
{
  presec_enc_add_str(e, "Bootstrap");
  presec_enc_add(e, pk_ue, PRESEC_ECDH_PK_LEN);
  presec_enc_add(e, n_ue, PRESEC_NONCE_LEN);
  presec_enc_add(e, pk_amf, PRESEC_ECDH_PK_LEN);
  presec_enc_add(e, n_amf, PRESEC_NONCE_LEN);
  presec_enc_add(e, th2, PRESEC_HASH_LEN);
}

int presec_authreq_sign(const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN],
                        const uint8_t pk_ue_eph_nas[PRESEC_ECDH_PK_LEN], const uint8_t nonce_ue_nas[PRESEC_NONCE_LEN],
                        const uint8_t pk_amf_eph_nas[PRESEC_ECDH_PK_LEN],
                        const uint8_t nonce_amf_nas[PRESEC_NONCE_LEN], const uint8_t th2[PRESEC_HASH_LEN],
                        uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int rc;
  presec_enc_init(&e);
  presec_enc_bootstrap(&e, pk_ue_eph_nas, nonce_ue_nas, pk_amf_eph_nas, nonce_amf_nas, th2);
  rc = e.err ? -1 : presec_sign(sk_amf_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return rc;
}

int presec_authreq_verify(const uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN],
                          const uint8_t pk_ue_eph_nas[PRESEC_ECDH_PK_LEN],
                          const uint8_t nonce_ue_nas[PRESEC_NONCE_LEN],
                          const uint8_t pk_amf_eph_nas[PRESEC_ECDH_PK_LEN],
                          const uint8_t nonce_amf_nas[PRESEC_NONCE_LEN], const uint8_t th2[PRESEC_HASH_LEN],
                          const uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int ok;
  presec_enc_init(&e);
  presec_enc_bootstrap(&e, pk_ue_eph_nas, nonce_ue_nas, pk_amf_eph_nas, nonce_amf_nas, th2);
  ok = e.err ? 0 : presec_verify(pk_amf_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return ok;
}

int presec_authresp_tag(const uint8_t kprenas[PRESEC_KEY_LEN], const uint8_t th3[PRESEC_HASH_LEN],
                        uint8_t tag[PRESEC_TAG_LEN])
{
  return presec_mac(kprenas, th3, PRESEC_HASH_LEN, tag);
}

int presec_aka_binding(const uint8_t kseaf[PRESEC_KEY_LEN], uint32_t tac, uint8_t out[PRESEC_KEY_LEN])
{
  presec_enc_t info;
  presec_enc_init(&info);
  presec_enc_add_str(&info, "NAS-Continuity-Binding");
  presec_enc_add_uint(&info, tac, PRESEC_W_TAC);
  {
    int rc = presec_kdf_enc(kseaf, &info, out);
    if (rc == 0)
      presec_evidence_key("AKA_Binding", out, PRESEC_KEY_LEN); /* evidence line (PDU-logging runs only) */
    return rc;
  }
}

int presec_ck_nas0(const uint8_t kprenas[PRESEC_KEY_LEN], const uint8_t aka_binding[PRESEC_KEY_LEN],
                   const uint8_t th6[PRESEC_HASH_LEN], uint8_t ck_nas0[PRESEC_KEY_LEN])
{
  presec_enc_t info;
  presec_enc_init(&info);
  presec_enc_add_str(&info, "NAS-Continuity");
  presec_enc_add(&info, aka_binding, PRESEC_KEY_LEN);
  presec_enc_add(&info, th6, PRESEC_HASH_LEN);
  {
    int rc = presec_kdf_enc(kprenas, &info, ck_nas0);
    if (rc == 0)
      presec_evidence_key("CK_NAS_0", ck_nas0, PRESEC_KEY_LEN); /* evidence line (PDU-logging runs only) */
    return rc;
  }
}

int presec_fingerprint(const uint8_t key[PRESEC_KEY_LEN], char out[PRESEC_FP_HEX_LEN + 1])
{
  uint8_t h[PRESEC_HASH_LEN];
  if (presec_hash(key, PRESEC_KEY_LEN, h) != 0)
    return -1;
  presec_hex_encode(h, PRESEC_FP_HEX_LEN / 2, out);
  return 0;
}

/* ------------------------------------------------------- RRC TLV container */

static size_t presec_rrc_tlv_len(uint8_t type)
{
  switch (type) {
    case PRESEC_RRC_TLV_PK:
      return PRESEC_ECDH_PK_LEN;
    case PRESEC_RRC_TLV_NONCE:
      return PRESEC_NONCE_LEN;
    case PRESEC_RRC_TLV_SIG:
      return PRESEC_SIG_LEN;
    case PRESEC_RRC_TLV_TAG:
      return PRESEC_TAG_LEN;
    default:
      return 0;
  }
}

size_t presec_rrc_tlv_encode(const presec_rrc_fields_t *f, uint8_t *out, size_t cap)
{
  const uint8_t *vals[4];
  size_t pos = 0;
  int i;

  vals[0] = f->pk;
  vals[1] = f->nonce;
  vals[2] = f->sig;
  vals[3] = f->tag;
  for (i = 0; i < 4; i++) {
    uint8_t type = (uint8_t)(i + 1);
    size_t l = presec_rrc_tlv_len(type);
    if (!vals[i])
      continue;
    if (pos + 3 + l > cap)
      return 0;
    out[pos] = type;
    presec_put_be(out + pos + 1, (uint64_t)l, 2);
    memcpy(out + pos + 3, vals[i], l);
    pos += 3 + l;
  }
  return pos;
}

int presec_rrc_tlv_parse(const uint8_t *in, size_t len, presec_rrc_fields_t *out)
{
  size_t pos = 0;
  uint8_t last = 0;

  out->pk = out->nonce = out->sig = out->tag = NULL;
  if (len == 0)
    return -1;
  while (pos < len) {
    uint8_t type;
    size_t l, exp;
    if (len - pos < 3)
      return -1;
    type = in[pos];
    l = ((size_t)in[pos + 1] << 8) | in[pos + 2];
    exp = presec_rrc_tlv_len(type);
    if (exp == 0 || l != exp || type <= last || len - pos - 3 < l)
      return -1;
    switch (type) {
      case PRESEC_RRC_TLV_PK:
        out->pk = in + pos + 3;
        break;
      case PRESEC_RRC_TLV_NONCE:
        out->nonce = in + pos + 3;
        break;
      case PRESEC_RRC_TLV_SIG:
        out->sig = in + pos + 3;
        break;
      default:
        out->tag = in + pos + 3;
        break;
    }
    last = type;
    pos += 3 + l;
  }
  return 0;
}

/* ---------------- 3.1 pre-security rejects (D10) ---------------- */

static void enc_nas_reject(presec_enc_t *e, int is_ul, const uint8_t th[PRESEC_HASH_LEN], const uint8_t *r,
                           size_t r_len)
{
  presec_enc_add_str(e, is_ul ? "NAS-Reject-UL" : "NAS-Reject-DL");
  presec_enc_add(e, th, PRESEC_HASH_LEN);
  presec_enc_add(e, r, r_len);
}

int presec_nas_reject_sign(const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                           const uint8_t *r, size_t r_len, uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int rc;
  presec_enc_init(&e);
  enc_nas_reject(&e, 0, th1, r, r_len);
  rc = e.err ? -1 : presec_sign(sk_amf_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return rc;
}

int presec_nas_reject_verify(const uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                             const uint8_t *r, size_t r_len, const uint8_t sig[PRESEC_SIG_LEN])
{
  presec_enc_t e;
  int ok;
  presec_enc_init(&e);
  enc_nas_reject(&e, 0, th1, r, r_len);
  ok = e.err ? 0 : presec_verify(pk_amf_sig, e.buf, e.len, sig);
  presec_enc_free(&e);
  return ok;
}

int presec_nas_reject_mac(const uint8_t kprenas[PRESEC_KEY_LEN], int is_ul, const uint8_t th2[PRESEC_HASH_LEN],
                          const uint8_t *r, size_t r_len, uint8_t tag[PRESEC_TAG_LEN])
{
  presec_enc_t e;
  presec_enc_init(&e);
  enc_nas_reject(&e, is_ul, th2, r, r_len);
  return presec_mac_enc(kprenas, &e, tag);
}

static void enc_rrc_reject_release(presec_enc_t *e, const char *label, uint16_t rnti, uint64_t ue_rrc_id,
                                   const uint8_t *r, size_t r_len)
{
  presec_enc_add_str(e, label);
  presec_enc_add_uint(e, rnti, PRESEC_W_RNTI);
  presec_enc_add_uint(e, ue_rrc_id, PRESEC_W_UE_RRC_ID);
  presec_enc_add(e, r, r_len);
}

static int rrc_sign(const char *label, const uint8_t *sk, uint16_t rnti, uint64_t id, const uint8_t *r, size_t n,
                    uint8_t *sig)
{
  presec_enc_t e;
  int rc;
  presec_enc_init(&e);
  enc_rrc_reject_release(&e, label, rnti, id, r, n);
  rc = e.err ? -1 : presec_sign(sk, e.buf, e.len, sig);
  presec_enc_free(&e);
  return rc;
}

static int rrc_verify(const char *label, const uint8_t *pk, uint16_t rnti, uint64_t id, const uint8_t *r, size_t n,
                      const uint8_t *sig)
{
  presec_enc_t e;
  int ok;
  presec_enc_init(&e);
  enc_rrc_reject_release(&e, label, rnti, id, r, n);
  ok = e.err ? 0 : presec_verify(pk, e.buf, e.len, sig);
  presec_enc_free(&e);
  return ok;
}

int presec_rrc_reject_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                           const uint8_t *r, size_t r_len, uint8_t sig[PRESEC_SIG_LEN])
{
  return rrc_sign("RRCReject", sk_gnb_sig, rnti, ue_rrc_id, r, r_len, sig);
}

int presec_rrc_reject_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                             const uint8_t *r, size_t r_len, const uint8_t sig[PRESEC_SIG_LEN])
{
  return rrc_verify("RRCReject", pk_gnb_sig, rnti, ue_rrc_id, r, r_len, sig);
}

int presec_rrc_release_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                            const uint8_t *r, size_t r_len, uint8_t sig[PRESEC_SIG_LEN])
{
  return rrc_sign("RRCRelease", sk_gnb_sig, rnti, ue_rrc_id, r, r_len, sig);
}

int presec_rrc_release_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                              const uint8_t *r, size_t r_len, const uint8_t sig[PRESEC_SIG_LEN])
{
  return rrc_verify("RRCRelease", pk_gnb_sig, rnti, ue_rrc_id, r, r_len, sig);
}

int presec_rrc_release_mac(const uint8_t kpreas[PRESEC_KEY_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                           const uint8_t *r, size_t r_len, uint8_t tag[PRESEC_TAG_LEN])
{
  presec_enc_t e;
  presec_enc_init(&e);
  enc_rrc_reject_release(&e, "RRCRelease", rnti, ue_rrc_id, r, r_len);
  return presec_mac_enc(kpreas, &e, tag);
}

const char *presec_nas_msg_name(const uint8_t *pdu, size_t len)
{
  size_t i;
  if (!pdu || len < 3 || pdu[0] != 0x7e)
    return "OTHER";
  i = (pdu[1] & 0x0f) ? 9 : 2; /* security protected: header (7) + inner EPD + SHT */
  if (len <= i)
    return "OTHER";
  switch (pdu[i]) {
    case 0x41: return "REGREQ";
    case 0x42: return "REGACCEPT";
    case 0x43: return "REGCOMPLETE";
    case 0x44: return "REGREJECT";
    case 0x45: return "DEREGREQ_UE";
    case 0x46: return "DEREGACCEPT_UE";
    case 0x54: return "CONFIGUPDATE";
    case 0x56: return "AUTHREQ";
    case 0x57: return "AUTHRESP";
    case 0x58: return "AUTHREJECT";
    case 0x59: return "AUTHFAILURE";
    case 0x5d: return "SMC";
    case 0x5e: return "SMCCOMPLETE";
    case 0x5f: return "SMREJECT";
    case 0x67: return "ULNASTRANSPORT";
    case 0x68: return "DLNASTRANSPORT";
    default: return "OTHER";
  }
}

size_t presec_hex(char *out, size_t out_size, const uint8_t *in, size_t len)
{
  static const char digits[] = "0123456789abcdef";
  size_t i, n;
  if (!out || out_size == 0)
    return 0;
  n = (out_size - 1) / 2;
  if (!in)
    len = 0;
  if (len < n)
    n = len;
  for (i = 0; i < n; i++) {
    out[2 * i] = digits[in[i] >> 4];
    out[2 * i + 1] = digits[in[i] & 0x0f];
  }
  out[2 * n] = '\0';
  return n;
}
