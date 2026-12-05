// presec: gNB-side glue for the Pre-Security Initial Access (V13) design.
// OCUDU-specific (not synced from the presec project repo).
//
// The presec settings are process-wide and read-only after start-up: the gNB
// application calls presec::gnb_init() once, before the DU and CU-CP are
// created; the DU (SIB1) and the CU-CP (RRC) read them through presec::gnb_cfg().
// With enabled == false nothing else in this module is used.

#pragma once

#include "presec_proto.h"
#include "ocudu/ran/nr_cell_identity.h"
#include "ocudu/ran/plmn_identity.h"
#include "ocudu/ran/tac.h"
#include <array>
#include <cstdint>
#include <string>

namespace ocudu::presec {

struct gnb_config {
  bool enabled = false;
  /// SIB1 signing on: enabled, or the Part B SOTA comparison mode (sib1_auth_only: baseline + SIB1 authentication,
  /// enabled stays false, so RRC / NGAP run the standard procedures).
  bool sib1_auth = false;
  /// Path to the Ed25519 private key (PEM) = sk_gNB_sig.
  std::string sk_sig_file;
  /// gNB-ID length in bits (testbed default 22). gNB_ID = NCI >> (36 - len).
  unsigned gnb_id_bit_length = 22;
  /// Loaded sk_gNB_sig (Ed25519 seed). Valid only when enabled.
  std::array<uint8_t, PRESEC_SIG_SK_LEN> sk_sig{};
  /// Public key derived from sk_sig, logged at start-up for cross-checking with the UE key store.
  std::array<uint8_t, PRESEC_SIG_PK_LEN> pk_sig{};
};

/// Initialise the process-wide presec settings. Loads the key when enabled or sib1_auth_only.
/// Returns false (and sets err) if the key cannot be loaded, or if enabled and sib1_auth_only are both set.
bool gnb_init(bool               enabled,
              const std::string& sk_sig_file,
              unsigned           gnb_id_bit_length,
              std::string&       err,
              bool               sib1_auth_only = false);

/// Process-wide presec settings (defaults to disabled).
const gnb_config& gnb_cfg();

/// Shortcut: presec enabled in this gNB.
inline bool enabled()
{
  return gnb_cfg().enabled;
}

/// SIB1 signature on (presec, or the SOTA mode sib1_auth_only).
inline bool sib1_auth()
{
  return gnb_cfg().sib1_auth;
}

/// Cell fields used in SIB1 signature and TH0 (SPEC 2).
presec_cell_t make_cell(const plmn_identity& plmn, tac_t tac, nr_cell_identity nci);

/// Hex string of a byte buffer (for logging public values only, never keys).
std::string to_hex(const uint8_t* data, size_t len);

/// T9: negative-test hooks: "rrc_reject" (answer RRCSetupRequest with RRCReject), "strip_release_protection"
/// (send the pre-AS RRCRelease unprotected), "corrupt_ngap_th0" (flip a bit of TH0_gNB in InitialUEMessage).
/// Comma list; unknown names -> false.
bool set_test_hooks(const std::string& list, std::string& err);
bool test_hook(const char* name);

/// Part B (branch presec-v13-attacks): downlink injection emulating an attacker: "" (off), "rrcrelease", "rrcreject".
/// Unknown values -> false. Independent of enabled(): the same injection runs against baseline and presec.
bool set_attack(const std::string& inject, bool rogue, const std::string& sib1_sig_hex, std::string& err);
const std::string& attack_inject();
/// Rogue gNB: a UE without presec extension in RRCSetupComplete is served as a plain UE.
bool attack_rogue();
/// A2: replayed SIB1 signature (nullptr if not set).
const uint8_t* attack_sib1_sig();

/// Run every presec primitive once on throw-away keys, so that OpenSSL's one-time set-up (algorithm fetch,
/// random generator) is not paid by the first attach. Call before set_measure() (no CRYPTO_ lines) and
/// before the DU and CU-CP are created. Returns false if a primitive fails; elapsed_ns = wall time.
bool crypto_warmup(uint64_t& elapsed_ns);

/// T8: enable PRESEC_TS lines (independent of enabled) and crypto timing; A.6.1: with cycles, the CRYPTO_ lines
/// also carry the user-space cycles and instructions of the primitive. Returns the counter method of the
/// calling thread ("rdpmc", "read", "unavailable"; "off" without cycles).
const char* set_measure(bool on, bool cycles = false);
bool measure();

/// T8: "PRESEC_TS gNB <event> <monotonic_ns> <key> <bytes>" (RRC logger, info), only when measure() is on.
void ts(const char* event, unsigned key, size_t bytes);

/// PDU logging (presec.log_pdus, any mode): "PRESEC_PDU gNB <RRC|NAS> <UL|DL> <message> <monotonic_ns> - <bytes>
/// <k>/<n> <hex>" (RRC logger, info), PDUs over PRESEC_PDU_CHUNK bytes in n lines.
void set_log_pdus(bool on);
bool log_pdus();
void pdu(const char* layer, const char* dir, const std::string& msg, const uint8_t* data, size_t len);

} // namespace ocudu::presec
