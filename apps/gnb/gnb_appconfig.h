// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/helpers/hal/hal_appconfig.h"
#include "apps/helpers/logger/logger_appconfig.h"
#include "apps/helpers/tracing/tracer_appconfig.h"
#include "apps/services/app_execution_metrics/executor_metrics_config.h"
#include "apps/services/app_resource_usage/app_resource_usage_config.h"
#include "apps/services/buffer_pool/buffer_pool_appconfig.h"
#include "apps/services/metrics/metrics_appconfig.h"
#include "apps/services/remote_control/remote_control_appconfig.h"
#include "apps/services/worker_manager/worker_manager_appconfig.h"
#include "ocudu/ran/gnb_id.h"
#include <string>

namespace ocudu {

struct cu_up_appconfig {
  bool warn_on_drop = false;
};

/// Metrics report configuration.
struct metrics_appconfig {
  app_services::app_resource_usage_config rusage_config;
  app_services::metrics_appconfig         metrics_service_cfg;
  app_services::executor_metrics_config   executors_metrics_cfg;
  bool                                    autostart_stdout_metrics = false;
};

/// Monolithic gnb application configuration.
/// presec (Pre-Security Initial Access, V13) configuration. Default: disabled.
struct presec_appconfig {
  bool        enabled = false;
  /// Ed25519 private key (PEM) of the gNB = sk_gNB_sig.
  std::string sk_sig_file;
  /// T8: PRESEC_TS timing lines (independent of enabled).
  bool measure = false;
  /// T9: negative-test hooks (comma list), never set in normal operation.
  std::string test_hook;
  /// Run every presec primitive once at start-up on throw-away keys (OpenSSL one-time set-up off the first
  /// attach). Only with enabled.
  bool crypto_warmup = false;
  /// A.6.1: cycles / instructions per crypto primitive in the CRYPTO_ lines (with measure).
  bool measure_cycles = false;
  /// PRESEC_PDU lines: hex of every RRC message and of the NAS messages it carries (independent of enabled).
  bool log_pdus = false;
  /// Part B SOTA comparison mode (baseline + SIB1 authentication): sign SIB1 with sk_sig_file, everything else
  /// standard. Excludes enabled.
  bool sib1_auth_only = false;
};

/// presec Part B: attack emulation (never in normal operation; branch presec-v13-attacks only).
struct attack_appconfig {
  /// Downlink injection: "" (off), "rrcrelease" (unprotected RRCRelease right before the first DLInformationTransfer,
  /// i.e. between RRCSetup and AS security) or "rrcreject" (unprotected RRCReject right before the RRCSetup).
  std::string inject;
  /// Rogue gNB (A1 / A2): serve a UE that sends no presec extension in RRCSetupComplete as a plain UE (an attacker
  /// serves every UE it can), instead of failing closed.
  bool rogue = false;
  /// A2: SIB1 signature captured from the legitimate cell (128 hex chars), broadcast instead of a signature
  /// computed with this gNB's key.
  std::string sib1_sig;
};

struct gnb_appconfig {
  /// Default constructor to update the log filename.
  gnb_appconfig() { log_cfg.filename = "/tmp/gnb.log"; }
  /// Loggers configuration.
  logger_appconfig log_cfg;
  /// Tracers configuration.
  tracer_appconfig trace_cfg;
  /// Metrics configuration.
  metrics_appconfig metrics_cfg;
  /// gNodeB identifier.
  gnb_id_t gnb_id = {411, 22};
  /// Node name.
  std::string ran_node_name = "gnb01";
  /// Buffer pool configuration.
  app_services::buffer_pool_appconfig buffer_pool_config;
  /// Expert configuration.
  expert_execution_appconfig expert_execution_cfg;
  /// HAL configuration.
  std::optional<hal_appconfig> hal_config;
  /// Remote control configuration.
  remote_control_appconfig remote_control_config;
  /// Dry run mode enabled flag.
  bool enable_dryrun = false;
  /// presec configuration.
  presec_appconfig presec_cfg;
  /// presec Part B attack emulation.
  attack_appconfig attack_cfg;
};

} // namespace ocudu
