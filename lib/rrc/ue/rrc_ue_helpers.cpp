// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "rrc_ue_helpers.h"
#include "ocudu/asn1/rrc_nr/dl_ccch_msg.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_ccch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_ccch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg_ies.h"
#include "ocudu/lpp/reference_location.h"
#include "ocudu/rrc/rrc_ue.h"
#include "presec_gnb.h"
#include <type_traits>

using namespace ocudu;
using namespace ocucp;

namespace {

/// \brief Returns the name of the carried message, which a message class extension holds outside c1.
///
/// Reading c1 of a message class extension only logs an ASN.1 error and then reads the wrong member of the union, so
/// the alternative has to be checked before the name is taken.
template <class T>
const char* get_rrc_message_name(const T& msg)
{
  using msg_type_t = std::decay_t<decltype(msg.msg)>;
  if (msg.msg.type().value != msg_type_t::types_opts::c1) {
    return msg.msg.type().to_string();
  }
  return msg.msg.c1().type().to_string();
}

template <class T>
std::vector<uint8_t> presec_octets(const T& o)
{
  return std::vector<uint8_t>(o.begin(), o.end());
}

/// PDU logging (presec.log_pdus): the RRC PDU, then each NAS PDU it carries ("relayed" by the gNB).
template <class T>
void presec_log_rrc_pdu(const direction_t dir, byte_buffer_view pdu, const T& msg, const char* msg_type)
{
  using namespace asn1::rrc_nr;
  const char*                       dir_s = (dir == Rx) ? "UL" : "DL";
  // Tx: some callers pass the PDCP PDU (header + MAC-I, e.g. SecurityModeCommand, RRCRelease); pack the message
  // again to log the RRC bytes the UE sees after PDCP
  std::vector<uint8_t> rrc(pdu.begin(), pdu.end());
  if (dir == Tx) {
    byte_buffer   b;
    asn1::bit_ref bref{b};
    if (msg.pack(bref) == asn1::OCUDUASN_SUCCESS) {
      rrc.assign(b.begin(), b.end());
    }
  }
  const std::string                 chan = std::string(msg_type).substr(0, 4); // "CCCH" / "DCCH"
  std::vector<std::vector<uint8_t>> nas;
  presec::pdu("RRC", dir_s, chan + ":" + get_rrc_message_name(msg), rrc.data(), rrc.size());
  if (msg.msg.type().value != std::decay_t<decltype(msg.msg)>::types_opts::c1) {
    return;
  }
  const auto& c1 = msg.msg.c1();
  if constexpr (std::is_same_v<T, ul_dcch_msg_s>) {
    if (c1.type().value == ul_dcch_msg_type_c::c1_c_::types_opts::rrc_setup_complete &&
        c1.rrc_setup_complete().crit_exts.type().value ==
            rrc_setup_complete_s::crit_exts_c_::types_opts::rrc_setup_complete) {
      nas.push_back(presec_octets(c1.rrc_setup_complete().crit_exts.rrc_setup_complete().ded_nas_msg));
    } else if (c1.type().value == ul_dcch_msg_type_c::c1_c_::types_opts::ul_info_transfer &&
               c1.ul_info_transfer().crit_exts.type().value ==
                   ul_info_transfer_s::crit_exts_c_::types_opts::ul_info_transfer) {
      nas.push_back(presec_octets(c1.ul_info_transfer().crit_exts.ul_info_transfer().ded_nas_msg));
    }
  } else if constexpr (std::is_same_v<T, dl_dcch_msg_s>) {
    if (c1.type().value == dl_dcch_msg_type_c::c1_c_::types_opts::dl_info_transfer &&
        c1.dl_info_transfer().crit_exts.type().value ==
            dl_info_transfer_s::crit_exts_c_::types_opts::dl_info_transfer) {
      nas.push_back(presec_octets(c1.dl_info_transfer().crit_exts.dl_info_transfer().ded_nas_msg));
    } else if (c1.type().value == dl_dcch_msg_type_c::c1_c_::types_opts::rrc_recfg &&
               c1.rrc_recfg().crit_exts.type().value == rrc_recfg_s::crit_exts_c_::types_opts::rrc_recfg &&
               c1.rrc_recfg().crit_exts.rrc_recfg().non_crit_ext_present) {
      for (const auto& n : c1.rrc_recfg().crit_exts.rrc_recfg().non_crit_ext.ded_nas_msg_list) {
        nas.push_back(presec_octets(n));
      }
    }
  }
  for (const auto& n : nas) {
    if (!n.empty()) {
      presec::pdu("NAS", dir_s, presec_nas_msg_name(n.data(), n.size()), n.data(), n.size());
    }
  }
}

} // namespace

template <class T>
void ocudu::ocucp::log_rrc_message(rrc_ue_logger&    logger,
                                   const direction_t dir,
                                   byte_buffer_view  pdu,
                                   const T&          msg,
                                   srb_id_t          srb_id,
                                   const char*       msg_type)
{
  if (presec::log_pdus()) {
    presec_log_rrc_pdu(dir, pdu, msg, msg_type);
  }
  if (logger.get_basic_logger().debug.enabled()) {
    asn1::json_writer js;
    msg.to_json(js);
    logger.log_debug(pdu.begin(),
                     pdu.end(),
                     "{} {} {} {} ({} B)",
                     (dir == Rx) ? "Rx" : "Tx",
                     srb_id,
                     msg_type,
                     get_rrc_message_name(msg),
                     pdu.length());
    logger.log_debug("Containerized {}: {}", get_rrc_message_name(msg), js.to_string());
  } else if (logger.get_basic_logger().info.enabled()) {
    std::vector<uint8_t> bytes{pdu.begin(), pdu.end()};
    logger.log_info(pdu.begin(), pdu.end(), "{} {}", msg_type, get_rrc_message_name(msg));
  }
}

template void ocudu::ocucp::log_rrc_message<asn1::rrc_nr::ul_ccch_msg_s>(rrc_ue_logger&                     logger,
                                                                         const direction_t                  dir,
                                                                         byte_buffer_view                   pdu,
                                                                         const asn1::rrc_nr::ul_ccch_msg_s& msg,
                                                                         srb_id_t                           srb_id,
                                                                         const char*                        msg_type);

template void ocudu::ocucp::log_rrc_message<asn1::rrc_nr::ul_dcch_msg_s>(rrc_ue_logger&                     logger,
                                                                         const direction_t                  dir,
                                                                         byte_buffer_view                   pdu,
                                                                         const asn1::rrc_nr::ul_dcch_msg_s& msg,
                                                                         srb_id_t                           srb_id,
                                                                         const char*                        msg_type);

template void ocudu::ocucp::log_rrc_message<asn1::rrc_nr::dl_ccch_msg_s>(rrc_ue_logger&                     logger,
                                                                         const direction_t                  dir,
                                                                         byte_buffer_view                   pdu,
                                                                         const asn1::rrc_nr::dl_ccch_msg_s& msg,
                                                                         srb_id_t                           srb_id,
                                                                         const char*                        msg_type);

template void ocudu::ocucp::log_rrc_message<asn1::rrc_nr::dl_dcch_msg_s>(rrc_ue_logger&                     logger,
                                                                         const direction_t                  dir,
                                                                         byte_buffer_view                   pdu,
                                                                         const asn1::rrc_nr::dl_dcch_msg_s& msg,
                                                                         srb_id_t                           srb_id,
                                                                         const char*                        msg_type);

rrc_ue_capabilities_t ocudu::ocucp::get_capabilities(asn1::rrc_nr::ue_nr_cap_s& ue_capabilities, rrc_ue_logger& logger)
{
  rrc_ue_capabilities_t capabilities{};

  // Set RRC Inactive support.
  if (ue_capabilities.non_crit_ext_present and ue_capabilities.non_crit_ext.inactive_state_present) {
    capabilities.rrc_inactive_supported = true;
    logger.log_debug("RRC Inactive supported by UE");
  }

  // Set CHO support flags. Per TS 38.306 Section 4.2.7.2 each capability must be set consistently
  // across all bands in the same band group, so a single OR across all bands is sufficient.
  for (const auto& band : ue_capabilities.rf_params.supported_band_list_nr) {
    if (band.cond_ho_r16_present) {
      capabilities.conditional_handover_supported = true;
    }
    // TODO: parse condHandoverFailure-r16 (band.cond_ho_fail_r16_present)
    if (band.cond_ho_two_trigger_events_r16_present) {
      capabilities.conditional_handover_two_trigger_events_supported = true;
    }
    if (band.event_a4_based_cond_ho_r17_present) {
      capabilities.conditional_handover_event_a4_supported = true;
    }
    if (band.location_based_cond_ho_r17_present) {
      capabilities.conditional_handover_location_based_supported = true;
    }
    if (band.time_based_cond_ho_r17_present) {
      capabilities.conditional_handover_time_based_supported = true;
    }
  }
  // TODO: parse condHandoverFDD-TDD-r16 and condHandoverFR1-FR2-r16
  if (capabilities.conditional_handover_supported) {
    logger.log_debug("CHO (Rel-16) supported by UE");
  }
  if (capabilities.conditional_handover_two_trigger_events_supported) {
    logger.log_debug("CHO two-trigger-events (Rel-16) supported by UE");
  }
  if (capabilities.conditional_handover_event_a4_supported) {
    logger.log_debug("CHO event-A4-based (Rel-17) supported by UE");
  }
  if (capabilities.conditional_handover_location_based_supported) {
    logger.log_debug("CHO location-based (Rel-17) supported by UE");
  }
  if (capabilities.conditional_handover_time_based_supported) {
    logger.log_debug("CHO time-based (Rel-17) supported by UE");
  }

  return capabilities;
}

std::optional<rrc_ue_capabilities_t>
ocudu::ocucp::get_capabilities(asn1::rrc_nr::ue_cap_rat_container_list_l& capabilities_list, rrc_ue_logger& logger)
{
  // Parse UE capabilities list.
  for (const auto& asn1_ue_capability_rat_container : capabilities_list) {
    if (asn1_ue_capability_rat_container.rat_type != asn1::rrc_nr::rat_type_opts::options::nr) {
      logger.log_debug("Skipping non-NR RAT type in UE capabilities");
      continue;
    }

    asn1::rrc_nr::ue_nr_cap_s asn1_ue_nr_cap;
    {
      asn1::cbit_ref bref(asn1_ue_capability_rat_container.ue_cap_rat_container);
      if (asn1_ue_nr_cap.unpack(bref) != asn1::OCUDUASN_SUCCESS) {
        logger.log_error(asn1_ue_capability_rat_container.ue_cap_rat_container.begin(),
                         asn1_ue_capability_rat_container.ue_cap_rat_container.end(),
                         "Failed to unpack UE Capabilitiy RAT container PDU");
        return std::nullopt;
      }
    }

    return get_capabilities(asn1_ue_nr_cap, logger);
  }

  return rrc_ue_capabilities_t{};
}

void ocudu::ocucp::store_coarse_ue_location(std::optional<coarse_ue_location>& coarse_location,
                                            const asn1::dyn_octstring&         coarse_location_info,
                                            rrc_ue_context_update_notifier&    cu_cp_notifier,
                                            rrc_ue_logger&                     logger)
{
  // coarseLocationInfo has no presence flag of its own, so an empty octet string means "not available".
  if (coarse_location_info.size() == 0) {
    logger.log_debug("No coarse UE location reported. Cause: the UE does not have one available");
    return;
  }

  std::optional<reference_location> position = lpp::unpack_reference_location(coarse_location_info);
  if (not position.has_value()) {
    logger.log_warning("Failed to decode the reported coarse UE location");
    return;
  }

  // Only a position that moved can derive a new TAC.
  const bool moved = not coarse_location.has_value() or coarse_location->position.latitude != position->latitude or
                     coarse_location->position.longitude != position->longitude;

  coarse_location = coarse_ue_location{position.value(), std::chrono::steady_clock::now()};
  logger.log_debug("Stored coarse UE location lat={:.4f} lon={:.4f}", position->latitude, position->longitude);

  if (moved) {
    // A new position may mean a new derived TAC, so report it now rather than wait for the next message carrying one.
    cu_cp_notifier.on_ue_location_update();
  }
}
