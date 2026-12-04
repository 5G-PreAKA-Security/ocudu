// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "rrc_ue_logger.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg_ies.h"
#include "ocudu/ran/five_g_s_tmsi.h"
#include "ocudu/ran/plmn_identity.h"
#include "ocudu/rrc/coarse_ue_location.h"
#include "ocudu/rrc/rrc_cell_context.h"
#include "ocudu/rrc/rrc_du.h"
#include "ocudu/rrc/rrc_ue.h"
#include "ocudu/rrc/rrc_ue_capabilities.h"
#include "ocudu/rrc/rrc_ue_config.h"
#include "presec_crypto.h"
#include <array>

namespace ocudu::ocucp {

/// presec (V13) per-UE RRC state. Only used when presec is enabled.
struct rrc_ue_presec_context {
  /// RRCSetup with presec fields was sent; RRCSetupComplete must carry a valid tag.
  bool setup_sent = false;
  /// KpreAS derived and RRCSetupComplete verified: DL/UL InformationTransfer carry tags.
  bool kpreas_valid = false;
  /// RRC SecurityModeComplete received: PDCP integrity took over, KpreAS erased.
  bool as_active = false;
  /// Part B attack emulation: the injected RRCRelease was sent (once per UE).
  bool attack_release_injected = false;
  /// UE_RRC_ID = 39-bit randomValue of RRCSetupRequest.
  uint64_t                                ue_rrc_id = 0;
  std::array<uint8_t, PRESEC_ECDH_SK_LEN> sk_gnb_eph_rrc{};
  std::array<uint8_t, PRESEC_ECDH_PK_LEN> pk_gnb_eph_rrc{};
  std::array<uint8_t, PRESEC_NONCE_LEN>   nonce_gnb_rrc{};
  std::array<uint8_t, PRESEC_KEY_LEN>     kpreas{};
  /// TH0_gNB, sent to the AMF in InitialUEMessage.
  std::optional<std::array<uint8_t, PRESEC_HASH_LEN>> th0_gnb;

  void erase_eph() { presec_cleanse(sk_gnb_eph_rrc.data(), sk_gnb_eph_rrc.size()); }
  void erase_kpreas()
  {
    presec_cleanse(kpreas.data(), kpreas.size());
    kpreas_valid = false;
  }
  rrc_ue_presec_context() = default;
  rrc_ue_presec_context(const rrc_ue_presec_context&)            = delete;
  rrc_ue_presec_context& operator=(const rrc_ue_presec_context&) = delete;
  ~rrc_ue_presec_context()
  {
    erase_eph();
    erase_kpreas();
  }
};

/// Holds the RRC UE context used by the UE object and all its procedures.
class rrc_ue_context_t
{
public:
  rrc_ue_context_t(cu_cp_ue_index_t                       ue_index_,
                   rnti_t                                 c_rnti_,
                   const rrc_cell_context&                cell_,
                   const rrc_ue_cfg_t&                    cfg_,
                   std::optional<rrc_ue_transfer_context> rrc_context_,
                   std::optional<rrc_resume_context_t>    remote_resume_context_,
                   rrc_ue_srb_pdcp_manager&               pdcp_manager_,
                   rrc_ue_logger&                         logger_);

  const cu_cp_ue_index_t         ue_index; // UE index assigned by the DU processor
  rnti_t                         c_rnti;   // current C-RNTI
  rrc_cell_context               cell;     // current cell
  const rrc_ue_cfg_t             cfg;
  plmn_identity                  plmn_id = plmn_identity::test_value(); // PLMN identity of the UE
  rrc_state                      state   = rrc_state::idle;
  std::optional<rrc_meas_cfg>    meas_cfg;
  std::optional<uint8_t>         serving_cell_mo;
  std::optional<five_g_s_tmsi_t> five_g_s_tmsi;
  std::variant<uint64_t, asn1::fixed_bitstring<39>>
                                                  setup_ue_id; ///< this is either a random value or the 5G-S-TMSI-PART1
  establishment_cause_t                           connection_cause;
  rrc_ue_presec_context                           presec; ///< presec (V13) state
  rrc_ue_srb_pdcp_manager&                        pdcp_manager;
  std::array<rrc_ue_pdcp_notifier*, MAX_NOF_SRBS> pdcp_notifiers = {};

  rrc_ue_pdcp_notifier* get_pdcp_notifier(srb_id_t srb_id) const
  {
    unsigned idx = srb_id_to_uint(srb_id);
    return idx < MAX_NOF_SRBS ? pdcp_notifiers[idx] : nullptr;
  }
  std::optional<asn1::rrc_nr::ue_cap_rat_container_list_l> capabilities_list;
  rrc_ue_capabilities_t                                    capabilities;
  std::optional<rrc_ue_transfer_context> transfer_context; // Context of old UE when created through mobility.
  // Resume identity of a UE that resumed here without this node holding its context, so the context has to be
  // retrieved from the peer NG-RAN node that allocated the I-RNTI.
  std::optional<rrc_resume_context_t> remote_resume_context;
  byte_buffer                         cell_group_config;
  bool                                reestablishment_ongoing = false;
  /// Last coarse UE location reported by the UE.
  std::optional<coarse_ue_location> coarse_location;
  // NAS messages received while UE is in RRC Inactive, to be sent after successful resume.
  std::vector<byte_buffer> pending_dl_nas_transport_messages;
  rrc_ue_logger&           logger;
};

} // namespace ocudu::ocucp
