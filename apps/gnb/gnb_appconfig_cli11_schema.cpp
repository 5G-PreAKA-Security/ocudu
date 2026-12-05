// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "gnb_appconfig_cli11_schema.h"
#include "apps/helpers/hal/hal_cli11_schema.h"
#include "apps/helpers/logger/logger_appconfig_cli11_schema.h"
#include "apps/helpers/tracing/tracer_appconfig_cli11_schema.h"
#include "apps/services/app_execution_metrics/executor_metrics_config_cli11_schema.h"
#include "apps/services/app_resource_usage/app_resource_usage_config_cli11_schema.h"
#include "apps/services/buffer_pool/buffer_pool_appconfig_cli11_schema.h"
#include "apps/services/metrics/metrics_config_cli11_schema.h"
#include "apps/services/remote_control/remote_control_appconfig_cli11_schema.h"
#include "apps/services/worker_manager/worker_manager_cli11_schema.h"
#include "apps/units/flexible_o_du/o_du_high/du_high/du_high_config.h"
#include "apps/units/o_cu_cp/cu_cp/cu_cp_unit_config.h"
#include "gnb_appconfig.h"
#include "ocudu/adt/format.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/support/cli11_utils.h"
#include "CLI/CLI11.hpp"

using namespace ocudu;

static void configure_cli11_metrics_args(CLI::App& app, metrics_appconfig& metrics_params)
{
  add_option(
      app, "--autostart_stdout_metrics", metrics_params.autostart_stdout_metrics, "Autostart stdout metrics reporting")
      ->capture_default_str();
}

#ifdef DPDK_FOUND
static void manage_hal_optional(CLI::App& app, gnb_appconfig& gnb_cfg)
{
  if (!is_hal_section_present(app)) {
    gnb_cfg.hal_config.reset();
  }
}
#endif

void ocudu::configure_cli11_with_gnb_appconfig_schema(CLI::App& app, gnb_appconfig& gnb_parsed_cfg)
{
  gnb_appconfig& gnb_cfg = gnb_parsed_cfg;
  app.add_flag("--dryrun", gnb_cfg.enable_dryrun, "Enable application dry run mode")->capture_default_str();

  add_option(app, "--gnb_id", gnb_cfg.gnb_id.id, "gNodeB identifier")->capture_default_str();
  add_option(app, "--gnb_id_bit_length", gnb_cfg.gnb_id.bit_length, "gNodeB identifier length in bits")
      ->capture_default_str()
      ->check(CLI::Range(22, 32));
  add_option(app, "--ran_node_name", gnb_cfg.ran_node_name, "RAN node name")->capture_default_str();

  // presec section (Pre-Security Initial Access, V13).
  CLI::App* presec_subcmd = add_subcommand(app, "presec", "presec configuration")->configurable();
  add_option(*presec_subcmd, "--enabled", gnb_cfg.presec_cfg.enabled, "Enable presec (SIB1/RRC signatures, KpreAS)")
      ->capture_default_str();
  add_option(*presec_subcmd, "--sk_sig_file", gnb_cfg.presec_cfg.sk_sig_file, "Ed25519 private key PEM (sk_gNB_sig)")
      ->capture_default_str();
  add_option(*presec_subcmd, "--measure", gnb_cfg.presec_cfg.measure, "PRESEC_TS timing lines (independent of enabled)")
      ->capture_default_str();
  add_option(*presec_subcmd, "--test_hook", gnb_cfg.presec_cfg.test_hook, "T9 negative-test hooks (comma list)")
      ->capture_default_str();
  add_option(*presec_subcmd,
             "--crypto_warmup",
             gnb_cfg.presec_cfg.crypto_warmup,
             "Run every presec primitive once at start-up (OpenSSL one-time set-up off the first attach)")
      ->capture_default_str();
  add_option(*presec_subcmd,
             "--measure_cycles",
             gnb_cfg.presec_cfg.measure_cycles,
             "Cycles / instructions per crypto primitive in the PRESEC_TS CRYPTO_ lines (with measure)")
      ->capture_default_str();
  add_option(*presec_subcmd,
             "--log_pdus",
             gnb_cfg.presec_cfg.log_pdus,
             "PRESEC_PDU lines: hex of every RRC message and the NAS messages it carries (independent of enabled)")
      ->capture_default_str();
  add_option(*presec_subcmd,
             "--sib1_auth_only",
             gnb_cfg.presec_cfg.sib1_auth_only,
             "Part B SOTA comparison mode: sign SIB1 only, RRC / NGAP standard (excludes enabled)")
      ->capture_default_str();

  // presec Part B attack emulation (branch presec-v13-attacks): downlink injection of an attacker's message.
  CLI::App* attack_subcmd = add_subcommand(app, "attack", "presec Part B attack emulation")->configurable();
  add_option(*attack_subcmd, "--inject", gnb_cfg.attack_cfg.inject, "rrcrelease | rrcreject (empty = off)")
      ->capture_default_str();
  add_option(*attack_subcmd, "--rogue", gnb_cfg.attack_cfg.rogue, "rogue gNB: serve UEs without presec as plain UEs")
      ->capture_default_str();
  add_option(*attack_subcmd, "--sib1_sig", gnb_cfg.attack_cfg.sib1_sig, "replayed SIB1 signature (128 hex chars)")
      ->capture_default_str();

  // Loggers section.
  configure_cli11_with_logger_appconfig_schema(app, gnb_cfg.log_cfg);

  // Tracers section.
  configure_cli11_with_tracer_appconfig_schema(app, gnb_cfg.trace_cfg);

  // Buffer pool section.
  configure_cli11_with_buffer_pool_appconfig_schema(app, gnb_cfg.buffer_pool_config);

  // Expert execution section.
  configure_cli11_with_worker_manager_appconfig_schema(app, gnb_cfg.expert_execution_cfg);

  // Metrics section.
  CLI::App* metrics_subcmd = add_subcommand(app, "metrics", "Metrics configuration")->configurable();
  configure_cli11_metrics_args(*metrics_subcmd, gnb_cfg.metrics_cfg);
  app_services::configure_cli11_with_executor_metrics_appconfig_schema(app, gnb_cfg.metrics_cfg.executors_metrics_cfg);
  app_services::configure_cli11_with_app_resource_usage_config_schema(app, gnb_cfg.metrics_cfg.rusage_config);
  app_services::configure_cli11_with_metrics_appconfig_schema(app, gnb_cfg.metrics_cfg.metrics_service_cfg);

#ifdef DPDK_FOUND
  // HAL section.
  gnb_cfg.hal_config.emplace();
  configure_cli11_with_hal_appconfig_schema(app, *gnb_cfg.hal_config);
#else
  app.failure_message([](const CLI::App* application, const CLI::Error& e) -> std::string {
    if (std::string(e.what()).find("INI was not able to parse hal.++") == std::string::npos) {
      return CLI::FailureMessage::simple(application, e);
    }

    return "Invalid configuration detected, 'hal' section is present but the application was built without DPDK "
           "support\n" +
           CLI::FailureMessage::simple(application, e);
  });
#endif

  // Remote control section.
  configure_cli11_with_remote_control_appconfig_schema(app, gnb_cfg.remote_control_config);
}

void ocudu::autoderive_gnb_parameters_after_parsing(CLI::App& app, gnb_appconfig& config)
{
#ifdef DPDK_FOUND
  manage_hal_optional(app, config);
#endif
}

void ocudu::autoderive_supported_tas_for_amf_from_du_cells(const du_high_unit_config& du_hi_cfg,
                                                           cu_cp_unit_config&         cu_cp_cfg)
{
  // If no cells are found in DU configuration.
  if (du_hi_cfg.cells_cfg.empty()) {
    return;
  }

  // Clear supported TAs.
  cu_cp_cfg.amf_config.amf.supported_tas.clear();
  cu_cp_cfg.amf_config.amf.is_default_supported_tas = false;

  // Derive supported TAs from DU cell configuration: one entry per broadcast TAC.
  for (const auto& cell : du_hi_cfg.cells_cfg) {
    auto add_supported_ta = [&](tac_t tac) {
      cu_cp_unit_supported_ta_item supported_ta;
      supported_ta.tac = tac;
      supported_ta.plmn_list.push_back({cell.cell.plmn, {cu_cp_unit_plmn_item::tai_slice_t{1}}});
      cu_cp_cfg.amf_config.amf.supported_tas.push_back(supported_ta);
    };

    add_supported_ta(cell.cell.tac);
    for (tac_t tac : cell.cell.additional_tacs) {
      add_supported_ta(tac);
    }
  }
}
