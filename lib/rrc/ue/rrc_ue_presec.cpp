// presec (V13) RRC procedures of the gNB CU-CP: spec 4.4, 4.6, 4.10.

#include "rrc_ue_presec.h"
#include "presec_gnb.h"
#include "ocudu/asn1/rrc_nr/dl_ccch_msg.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include <algorithm>
#include <array>
#include <vector>

using namespace ocudu;
using namespace ocucp;

/// byte_buffer (dyn_octstring) is segmented: copy to a flat buffer before hashing/MAC.
static std::vector<uint8_t> to_vec(const byte_buffer& b)
{
  return std::vector<uint8_t>(b.begin(), b.end());
}

static uint16_t presec_rnti(const rrc_ue_context_t& ctx)
{
  return static_cast<uint16_t>(ctx.c_rnti);
}

static bool set_ext(asn1::dyn_octstring& ext, const presec_rrc_fields_t& fields)
{
  std::array<uint8_t, PRESEC_RRC_TLV_MAX_LEN> buf{};
  size_t                                      len = presec_rrc_tlv_encode(&fields, buf.data(), buf.size());
  if (len == 0 || !ext.resize(len)) {
    return false;
  }
  std::copy(buf.begin(), buf.begin() + len, ext.begin());
  return true;
}

bool presec_rrc::add_rrc_setup_fields(rrc_ue_context_t& ctx, asn1::rrc_nr::rrc_setup_ies_s& ies, std::string& err)
{
  auto& p = ctx.presec;
  if (!std::holds_alternative<uint64_t>(ctx.setup_ue_id)) {
    err = "UNSUPPORTED_UE_ID (ng-5G-S-TMSI-Part1, GUTI path out of scope)";
    return false;
  }
  p.ue_rrc_id = std::get<uint64_t>(ctx.setup_ue_id);

  std::array<uint8_t, PRESEC_SIG_LEN> sig{};
  if (presec_ecdh_keygen(p.sk_gnb_eph_rrc.data(), p.pk_gnb_eph_rrc.data()) != 0 ||
      presec_random(p.nonce_gnb_rrc.data(), p.nonce_gnb_rrc.size()) != 0) {
    err = "keygen/random failed";
    return false;
  }
  if (presec_rrcsetup_sign(presec::gnb_cfg().sk_sig.data(),
                           presec_rnti(ctx),
                           p.ue_rrc_id,
                           p.pk_gnb_eph_rrc.data(),
                           p.nonce_gnb_rrc.data(),
                           sig.data()) != 0) {
    p.erase_eph();
    err = "sign failed";
    return false;
  }
  presec_rrc_fields_t fields{};
  fields.pk    = p.pk_gnb_eph_rrc.data();
  fields.nonce = p.nonce_gnb_rrc.data();
  fields.sig   = sig.data();
  if (!set_ext(ies.late_non_crit_ext, fields)) {
    p.erase_eph();
    err = "TLV encode failed";
    return false;
  }
  p.setup_sent = true;
  return true;
}

bool presec_rrc::verify_rrc_setup_complete(rrc_ue_context_t&                                ctx,
                                           const asn1::rrc_nr::rrc_setup_complete_ies_s& ies,
                                           const plmn_identity&                             plmn,
                                           std::string&                                     err)
{
  auto& p = ctx.presec;
  if (!p.setup_sent) {
    err = "no presec RRCSetup state";
    return false;
  }
  presec_rrc_fields_t f{};
  if (ies.late_non_crit_ext.size() == 0) {
    p.erase_eph();
    err = "missing extension (UE without presec?)";
    return false;
  }
  const std::vector<uint8_t> ext = to_vec(ies.late_non_crit_ext);
  const std::vector<uint8_t> m0  = to_vec(ies.ded_nas_msg);
  if (presec_rrc_tlv_parse(ext.data(), ext.size(), &f) != 0 || !f.pk ||
      !f.nonce || !f.tag || f.sig) {
    p.erase_eph();
    err = "malformed extension";
    return false;
  }

  std::array<uint8_t, PRESEC_KEY_LEN>  dh{};
  std::array<uint8_t, PRESEC_KEY_LEN>  kpreas{};
  std::array<uint8_t, PRESEC_HASH_LEN> th0{};
  std::array<uint8_t, PRESEC_HASH_LEN> th1{};
  std::array<uint8_t, PRESEC_TAG_LEN>  tag{};
  presec_cell_t                        cell = presec::make_cell(plmn, ctx.cell.tac, ctx.cell.cgi.nci);
  const uint16_t                       rnti = presec_rnti(ctx);

  bool ok = presec_ecdh(p.sk_gnb_eph_rrc.data(), f.pk, dh.data()) == 0 &&
            presec_kpreas(dh.data(), f.pk, f.nonce, p.pk_gnb_eph_rrc.data(), p.nonce_gnb_rrc.data(), kpreas.data()) ==
                0 &&
            presec_th0(&cell, rnti, p.ue_rrc_id, th0.data()) == 0 &&
            presec_th_next(m0.data(), m0.size(), th0.data(), th1.data()) == 0 &&
            // evidence line (presec.log_pdus only; a no-op otherwise)
            (presec_evidence_value("TH1_RRC", th1.data(), th1.size()), true) &&
            presec_rrc_complete_tag(kpreas.data(),
                                    rnti,
                                    p.ue_rrc_id,
                                    cell.plmn,
                                    m0.data(),
                                    m0.size(),
                                    f.pk,
                                    f.nonce,
                                    th1.data(),
                                    tag.data()) == 0;
  presec_cleanse(dh.data(), dh.size());
  p.erase_eph(); // single use, in both outcomes
  if (!ok) {
    presec_cleanse(kpreas.data(), kpreas.size());
    err = "crypto failure";
    return false;
  }
  if (!presec_ct_equal(tag.data(), f.tag, PRESEC_TAG_LEN)) {
    presec_cleanse(kpreas.data(), kpreas.size());
    err = "AuthTag_RRC_Complete mismatch";
    return false;
  }
  p.kpreas       = kpreas;
  p.kpreas_valid = true;
  p.th0_gnb      = th0;
  presec_cleanse(kpreas.data(), kpreas.size());
  return true;
}

bool presec_rrc::add_dl_info_transfer_tag(rrc_ue_context_t&                     ctx,
                                          asn1::rrc_nr::dl_info_transfer_ies_s& ies,
                                          std::string&                          err)
{
  std::array<uint8_t, PRESEC_TAG_LEN> tag{};
  const std::vector<uint8_t>          nas = to_vec(ies.ded_nas_msg);
  if (presec_info_transfer_tag(ctx.presec.kpreas.data(),
                               0,
                               presec_rnti(ctx),
                               ctx.presec.ue_rrc_id,
                               nas.data(),
                               nas.size(),
                               tag.data()) != 0) {
    err = "MAC failed";
    return false;
  }
  presec_rrc_fields_t fields{};
  fields.tag = tag.data();
  if (!set_ext(ies.late_non_crit_ext, fields)) {
    err = "TLV encode failed";
    return false;
  }
  return true;
}

bool presec_rrc::verify_ul_info_transfer_tag(rrc_ue_context_t&                             ctx,
                                             const asn1::rrc_nr::ul_info_transfer_ies_s& ies,
                                             std::string&                                  err)
{
  presec_rrc_fields_t        f{};
  const std::vector<uint8_t> ext = to_vec(ies.late_non_crit_ext);
  if (ext.empty() || presec_rrc_tlv_parse(ext.data(), ext.size(), &f) != 0 || !f.tag || f.pk ||
      f.nonce || f.sig) {
    err = "missing or malformed tag";
    return false;
  }
  std::array<uint8_t, PRESEC_TAG_LEN> tag{};
  const std::vector<uint8_t>          nas = to_vec(ies.ded_nas_msg);
  if (presec_info_transfer_tag(ctx.presec.kpreas.data(),
                               1,
                               presec_rnti(ctx),
                               ctx.presec.ue_rrc_id,
                               nas.data(),
                               nas.size(),
                               tag.data()) != 0) {
    err = "MAC failed";
    return false;
  }
  if (!presec_ct_equal(tag.data(), f.tag, PRESEC_TAG_LEN)) {
    err = "rrc_mac mismatch";
    return false;
  }
  return true;
}

void presec_rrc::on_as_security_active(rrc_ue_context_t& ctx)
{
  ctx.presec.as_active = true;
  ctx.presec.erase_kpreas();
}

// ---------------- D10 pre-security rejects ----------------

/// R = UPER of the whole message with the lateNonCriticalExtension absent.
template <typename Msg>
static bool pack_vec(const Msg& msg, std::vector<uint8_t>& out)
{
  byte_buffer   buf;
  asn1::bit_ref bref(buf);
  if (msg.pack(bref) != asn1::OCUDUASN_SUCCESS) {
    return false;
  }
  out = to_vec(buf);
  return true;
}

bool presec_rrc::protect_rrc_reject(rrc_ue_context_t& ctx, asn1::rrc_nr::dl_ccch_msg_s& msg, std::string& err)
{
  if (!std::holds_alternative<uint64_t>(ctx.setup_ue_id)) {
    err = "no UE_RRC_ID (ng-5G-S-TMSI-Part1 / GUTI path)";
    return false;
  }
  const uint64_t ue_rrc_id = std::get<uint64_t>(ctx.setup_ue_id);
  auto&          ies       = msg.msg.c1().rrc_reject().crit_exts.rrc_reject();
  ies.late_non_crit_ext.clear();
  std::vector<uint8_t> r;
  if (!pack_vec(msg, r)) {
    err = "packing failed";
    return false;
  }
  std::array<uint8_t, PRESEC_SIG_LEN> sig{};
  if (presec_rrc_reject_sign(presec::gnb_cfg().sk_sig.data(), presec_rnti(ctx), ue_rrc_id, r.data(), r.size(),
                             sig.data()) != 0) {
    err = "sign failed";
    return false;
  }
  presec_rrc_fields_t fields{};
  fields.sig = sig.data();
  if (!set_ext(ies.late_non_crit_ext, fields)) {
    err = "TLV encode failed";
    return false;
  }
  return true;
}

bool presec_rrc::protect_rrc_release(rrc_ue_context_t& ctx, asn1::rrc_nr::dl_dcch_msg_s& msg, std::string& err)
{
  auto& p   = ctx.presec;
  auto& ies = msg.msg.c1().rrc_release().crit_exts.rrc_release();
  ies.late_non_crit_ext.clear();
  std::vector<uint8_t> r;
  if (!pack_vec(msg, r)) {
    err = "packing failed";
    return false;
  }
  std::array<uint8_t, PRESEC_SIG_LEN> sig{};
  std::array<uint8_t, PRESEC_TAG_LEN> tag{};
  presec_rrc_fields_t                 fields{};
  if (p.kpreas_valid) {
    if (presec_rrc_release_mac(p.kpreas.data(), presec_rnti(ctx), p.ue_rrc_id, r.data(), r.size(), tag.data()) != 0) {
      err = "MAC failed";
      return false;
    }
    fields.tag = tag.data();
  } else {
    if (presec_rrc_release_sign(presec::gnb_cfg().sk_sig.data(), presec_rnti(ctx), p.ue_rrc_id, r.data(), r.size(),
                                sig.data()) != 0) {
      err = "sign failed";
      return false;
    }
    fields.sig = sig.data();
  }
  if (!set_ext(ies.late_non_crit_ext, fields)) {
    err = "TLV encode failed";
    return false;
  }
  return true;
}
