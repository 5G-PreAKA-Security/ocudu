// presec (V13) RRC procedures of the gNB CU-CP: spec 4.4, 4.6, 4.10.
// Every function is a no-op / not called when presec is disabled.

#pragma once

#include "rrc_ue_context.h"
#include "ocudu/asn1/rrc_nr/dl_ccch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg_ies.h"
#include <string>

namespace ocudu::ocucp::presec_rrc {

/// 4.4: generate (sk_gNB_eph_rrc, pk_gNB_eph_rrc), nonce_gNB_rrc, sign and fill lateNonCriticalExtension of
/// RRCSetup. Keeps sk/nonce in ctx.presec. Returns false (err set) on failure.
bool add_rrc_setup_fields(rrc_ue_context_t& ctx, asn1::rrc_nr::rrc_setup_ies_s& ies, std::string& err);

/// 4.6: derive KpreAS and TH0_gNB, verify AuthTag_RRC_Complete. On success KpreAS and TH0_gNB are stored and
/// sk_gNB_eph_rrc is erased. Returns false (err set) on failure.
bool verify_rrc_setup_complete(rrc_ue_context_t&                                ctx,
                               const asn1::rrc_nr::rrc_setup_complete_ies_s& ies,
                               const plmn_identity&                             plmn,
                               std::string&                                     err);

/// True while DL/UL InformationTransfer must carry a KpreAS tag (4.10).
inline bool info_transfer_tag_required(const rrc_ue_context_t& ctx)
{
  return ctx.presec.kpreas_valid && !ctx.presec.as_active;
}

/// 4.10 DL: add rrc_mac over the NAS PDU already set in ies.ded_nas_msg.
bool add_dl_info_transfer_tag(rrc_ue_context_t& ctx, asn1::rrc_nr::dl_info_transfer_ies_s& ies, std::string& err);

/// 4.10 UL: verify rrc_mac. Returns false (err set) if missing or wrong.
bool verify_ul_info_transfer_tag(rrc_ue_context_t&                             ctx,
                                 const asn1::rrc_nr::ul_info_transfer_ies_s& ies,
                                 std::string&                                  err);

/// RRC SecurityModeComplete received: stop tagging, erase KpreAS.
void on_as_security_active(rrc_ue_context_t& ctx);

/// D10: sign a UE-level RRCReject (Sig_RRCRej over RNTI, UE_RRC_ID and the message without the extension).
bool protect_rrc_reject(rrc_ue_context_t& ctx, asn1::rrc_nr::dl_ccch_msg_s& msg, std::string& err);

/// D10: protect an RRCRelease sent before AS security: Tag_RRCRel with KpreAS, else Sig_RRCRel.
bool protect_rrc_release(rrc_ue_context_t& ctx, asn1::rrc_nr::dl_dcch_msg_s& msg, std::string& err);

/// True if an RRCRelease to this UE must be protected (presec connection, AS security not active).
inline bool rrc_release_protection_required(const rrc_ue_context_t& ctx)
{
  return ctx.presec.setup_sent && !ctx.presec.as_active;
}

} // namespace ocudu::ocucp::presec_rrc
