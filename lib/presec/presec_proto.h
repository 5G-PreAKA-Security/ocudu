/*
 * presec_proto.h - V13 SUCI-path derivations (presec/SPEC.md section 3).
 * Canonical copy: presec/src/presec_proto.h. Copied verbatim into each repo.
 *
 * Return 0 on success / -1 on failure; *_verify return 1 if valid, else 0.
 */
#ifndef PRESEC_PROTO_H
#define PRESEC_PROTO_H

#include "presec_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* field widths (SPEC 2) */
#define PRESEC_W_PLMN 3
#define PRESEC_W_TAC 3
#define PRESEC_W_GNB_ID 4
#define PRESEC_W_NCI 5
#define PRESEC_W_RNTI 2
#define PRESEC_W_UE_RRC_ID 5

/* RRC TLV types (SPEC 4) */
#define PRESEC_RRC_TLV_PK 0x01
#define PRESEC_RRC_TLV_NONCE 0x02
#define PRESEC_RRC_TLV_SIG 0x03
#define PRESEC_RRC_TLV_TAG 0x04

/* NAS IEIs (SPEC 5) */
#define PRESEC_NAS_IEI_MODE 0x7A
#define PRESEC_NAS_IEI_PK 0x7C
#define PRESEC_NAS_IEI_NONCE 0x7D
#define PRESEC_NAS_IEI_TH0 0x7E
#define PRESEC_NAS_IEI_CRYPTO 0x7F /* signature or tag, always last */
#define PRESEC_NAS_MODE_BOOTSTRAP 0x01

/* NGAP (SPEC 6) */
#define PRESEC_NGAP_IE_ID_TH0 60000

#define PRESEC_FP_HEX_LEN 16

/* RRC TLV container (SPEC 4): type(1) || len(2, BE) || value. Present fields
 * are non-NULL; encode writes them in type order, parse requires type order,
 * no duplicates, no unknown types and the fixed length per type. */
typedef struct presec_rrc_fields_s {
  const uint8_t *pk;    /* PRESEC_ECDH_PK_LEN */
  const uint8_t *nonce; /* PRESEC_NONCE_LEN */
  const uint8_t *sig;   /* PRESEC_SIG_LEN */
  const uint8_t *tag;   /* PRESEC_TAG_LEN */
} presec_rrc_fields_t;

#define PRESEC_RRC_TLV_MAX_LEN (4 * 3 + PRESEC_ECDH_PK_LEN + PRESEC_NONCE_LEN + PRESEC_SIG_LEN + PRESEC_TAG_LEN)

/* returns the encoded length, or 0 on error (no field present / cap too small) */
size_t presec_rrc_tlv_encode(const presec_rrc_fields_t *f, uint8_t *out, size_t cap);
/* out fields point into in; returns 0 on success, -1 if malformed */
int presec_rrc_tlv_parse(const uint8_t *in, size_t len, presec_rrc_fields_t *out);

typedef struct presec_cell_s {
  uint8_t plmn[PRESEC_W_PLMN]; /* NGAP BCD */
  uint32_t tac;                /* 24 bit */
  uint32_t gnb_id;             /* right-aligned */
  uint64_t nci;                /* 36 bit */
} presec_cell_t;

/* MCC/MNC as integers (e.g. 999, 70, mnc_len 2) -> 3-byte BCD */
int presec_plmn_bcd(uint16_t mcc, uint16_t mnc, int mnc_len, uint8_t out[PRESEC_W_PLMN]);

/* 4.2 SIB1 */
int presec_sib1_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], const presec_cell_t *cell,
                     uint8_t sig[PRESEC_SIG_LEN]);
int presec_sib1_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], const presec_cell_t *cell,
                       const uint8_t sig[PRESEC_SIG_LEN]);

/* 4.4 RRCSetup signature */
int presec_rrcsetup_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                         const uint8_t pk_gnb_eph_rrc[PRESEC_ECDH_PK_LEN],
                         const uint8_t nonce_gnb_rrc[PRESEC_NONCE_LEN], uint8_t sig[PRESEC_SIG_LEN]);
int presec_rrcsetup_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                           const uint8_t pk_gnb_eph_rrc[PRESEC_ECDH_PK_LEN],
                           const uint8_t nonce_gnb_rrc[PRESEC_NONCE_LEN], const uint8_t sig[PRESEC_SIG_LEN]);

/* 4.5/4.6 KpreAS from DH_RRC */
int presec_kpreas(const uint8_t dh_rrc[PRESEC_KEY_LEN],
                  const uint8_t pk_ue_eph_rrc[PRESEC_ECDH_PK_LEN], const uint8_t nonce_ue_rrc[PRESEC_NONCE_LEN],
                  const uint8_t pk_gnb_eph_rrc[PRESEC_ECDH_PK_LEN], const uint8_t nonce_gnb_rrc[PRESEC_NONCE_LEN],
                  uint8_t kpreas[PRESEC_KEY_LEN]);

/* TH0 = H(enc(PLMN, TAC, gNB_ID, NCI, RNTI, UE_RRC_ID)) */
int presec_th0(const presec_cell_t *cell, uint16_t rnti, uint64_t ue_rrc_id, uint8_t th0[PRESEC_HASH_LEN]);

/* TH_i = H(enc(M_bytes, TH_{i-1})), used for TH1..TH6 */
int presec_th_next(const uint8_t *m, size_t m_len, const uint8_t th_prev[PRESEC_HASH_LEN],
                   uint8_t th_out[PRESEC_HASH_LEN]);

/* AuthTag_RRC_Complete */
int presec_rrc_complete_tag(const uint8_t kpreas[PRESEC_KEY_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                            const uint8_t plmn[PRESEC_W_PLMN], const uint8_t *m0, size_t m0_len,
                            const uint8_t pk_ue_eph_rrc[PRESEC_ECDH_PK_LEN],
                            const uint8_t nonce_ue_rrc[PRESEC_NONCE_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                            uint8_t tag[PRESEC_TAG_LEN]);

/* 4.10 rrc_mac; is_ul = 0 for DLInformationTransfer, 1 for ULInformationTransfer */
int presec_info_transfer_tag(const uint8_t kpreas[PRESEC_KEY_LEN], int is_ul, uint16_t rnti, uint64_t ue_rrc_id,
                             const uint8_t *nas_pdu, size_t nas_len, uint8_t tag[PRESEC_TAG_LEN]);

/* 4.9/4.11 KpreNAS from DH_NAS */
int presec_kprenas(const uint8_t dh_nas[PRESEC_KEY_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                   const uint8_t pk_ue_eph_nas[PRESEC_ECDH_PK_LEN], const uint8_t nonce_ue_nas[PRESEC_NONCE_LEN],
                   const uint8_t pk_amf_eph_nas[PRESEC_ECDH_PK_LEN], const uint8_t nonce_amf_nas[PRESEC_NONCE_LEN],
                   uint8_t kprenas[PRESEC_KEY_LEN]);

/* 4.9/4.11 Sig_AMF_NAS */
int presec_authreq_sign(const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN],
                        const uint8_t pk_ue_eph_nas[PRESEC_ECDH_PK_LEN], const uint8_t nonce_ue_nas[PRESEC_NONCE_LEN],
                        const uint8_t pk_amf_eph_nas[PRESEC_ECDH_PK_LEN],
                        const uint8_t nonce_amf_nas[PRESEC_NONCE_LEN], const uint8_t th2[PRESEC_HASH_LEN],
                        uint8_t sig[PRESEC_SIG_LEN]);
int presec_authreq_verify(const uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN],
                          const uint8_t pk_ue_eph_nas[PRESEC_ECDH_PK_LEN],
                          const uint8_t nonce_ue_nas[PRESEC_NONCE_LEN],
                          const uint8_t pk_amf_eph_nas[PRESEC_ECDH_PK_LEN],
                          const uint8_t nonce_amf_nas[PRESEC_NONCE_LEN], const uint8_t th2[PRESEC_HASH_LEN],
                          const uint8_t sig[PRESEC_SIG_LEN]);

/* 4.11 AuthTag_UE_2 = MAC(KpreNAS, TH3) */
int presec_authresp_tag(const uint8_t kprenas[PRESEC_KEY_LEN], const uint8_t th3[PRESEC_HASH_LEN],
                        uint8_t tag[PRESEC_TAG_LEN]);

/* 4.14 */
int presec_aka_binding(const uint8_t kseaf[PRESEC_KEY_LEN], uint32_t tac, uint8_t out[PRESEC_KEY_LEN]);
int presec_ck_nas0(const uint8_t kprenas[PRESEC_KEY_LEN], const uint8_t aka_binding[PRESEC_KEY_LEN],
                   const uint8_t th6[PRESEC_HASH_LEN], uint8_t ck_nas0[PRESEC_KEY_LEN]);
/* first 8 bytes of H(key) as 16 hex chars + NUL */
int presec_fingerprint(const uint8_t key[PRESEC_KEY_LEN], char out[PRESEC_FP_HEX_LEN + 1]);

/* 3.1 pre-security rejects (D10). r = message without the protection field.
 * *_verify return 1 if valid. */
int presec_nas_reject_sign(const uint8_t sk_amf_sig[PRESEC_SIG_SK_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                           const uint8_t *r, size_t r_len, uint8_t sig[PRESEC_SIG_LEN]);
int presec_nas_reject_verify(const uint8_t pk_amf_sig[PRESEC_SIG_PK_LEN], const uint8_t th1[PRESEC_HASH_LEN],
                             const uint8_t *r, size_t r_len, const uint8_t sig[PRESEC_SIG_LEN]);
int presec_nas_reject_mac(const uint8_t kprenas[PRESEC_KEY_LEN], int is_ul, const uint8_t th2[PRESEC_HASH_LEN],
                          const uint8_t *r, size_t r_len, uint8_t tag[PRESEC_TAG_LEN]);
int presec_rrc_reject_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                           const uint8_t *r, size_t r_len, uint8_t sig[PRESEC_SIG_LEN]);
int presec_rrc_reject_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                             const uint8_t *r, size_t r_len, const uint8_t sig[PRESEC_SIG_LEN]);
int presec_rrc_release_sign(const uint8_t sk_gnb_sig[PRESEC_SIG_SK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                            const uint8_t *r, size_t r_len, uint8_t sig[PRESEC_SIG_LEN]);
int presec_rrc_release_verify(const uint8_t pk_gnb_sig[PRESEC_SIG_PK_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                              const uint8_t *r, size_t r_len, const uint8_t sig[PRESEC_SIG_LEN]);
int presec_rrc_release_mac(const uint8_t kpreas[PRESEC_KEY_LEN], uint16_t rnti, uint64_t ue_rrc_id,
                           const uint8_t *r, size_t r_len, uint8_t tag[PRESEC_TAG_LEN]);

/* T8: name of a 5GMM message for PRESEC_TS lines ("REGREQ", "AUTHREQ", ...), from a plain PDU or
 * one with a 7-byte security header. "OTHER" if unknown. */
const char *presec_nas_msg_name(const uint8_t *pdu, size_t len);

/* PDU logging (log_pdus): lower-case hex of in[0..len) into out, NUL-terminated. Writes at most
 * (out_size - 1) / 2 bytes; returns the number of input bytes written. */
size_t presec_hex(char *out, size_t out_size, const uint8_t *in, size_t len);

/* PDU logging: the bytes per PRESEC_PDU line; longer PDUs are split into parts k/n. */
#define PRESEC_PDU_CHUNK 512

#ifdef __cplusplus
}
#endif

#endif /* PRESEC_PROTO_H */
