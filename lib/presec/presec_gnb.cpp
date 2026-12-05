// presec: gNB-side glue for the Pre-Security Initial Access (V13) design.

#include "presec_gnb.h"
#include "ocudu/ocudulog/ocudulog.h"
#include <atomic>
#include <set>
#include <sstream>

using namespace ocudu;

static presec::gnb_config g_presec_cfg;

bool presec::gnb_init(bool enabled, const std::string& sk_sig_file, unsigned gnb_id_bit_length, std::string& err)
{
  g_presec_cfg                   = gnb_config{};
  g_presec_cfg.sk_sig_file       = sk_sig_file;
  g_presec_cfg.gnb_id_bit_length = gnb_id_bit_length;
  if (!enabled) {
    return true;
  }
  if (gnb_id_bit_length < 22 || gnb_id_bit_length > 32) {
    err = "invalid gNB-ID bit length";
    return false;
  }
  if (sk_sig_file.empty()) {
    err = "presec enabled but presec.sk_sig_file is not set";
    return false;
  }
  if (presec_load_sig_sk_pem(sk_sig_file.c_str(), g_presec_cfg.sk_sig.data()) != 0) {
    err = "cannot load Ed25519 private key from " + sk_sig_file;
    return false;
  }
  if (presec_sign_pub_from_priv(g_presec_cfg.sk_sig.data(), g_presec_cfg.pk_sig.data()) != 0) {
    presec_cleanse(g_presec_cfg.sk_sig.data(), g_presec_cfg.sk_sig.size());
    err = "cannot derive public key from " + sk_sig_file;
    return false;
  }
  g_presec_cfg.enabled = true;
  return true;
}

const presec::gnb_config& presec::gnb_cfg()
{
  return g_presec_cfg;
}

presec_cell_t presec::make_cell(const plmn_identity& plmn, tac_t tac, nr_cell_identity nci)
{
  presec_cell_t cell{};
  auto          bytes = plmn.to_bytes();
  for (unsigned i = 0; i != PRESEC_W_PLMN; ++i) {
    cell.plmn[i] = bytes[i];
  }
  cell.tac    = tac;
  cell.nci    = nci.value();
  cell.gnb_id = static_cast<uint32_t>(nci.value() >> (36U - g_presec_cfg.gnb_id_bit_length));
  return cell;
}

std::string presec::to_hex(const uint8_t* data, size_t len)
{
  std::string out(2 * len, '0');
  presec_hex_encode(data, len, out.data());
  return out;
}

static std::atomic<bool> g_presec_measure{false};

static void presec_gnb_crypto_ts(const char* name, uint64_t elapsed_ns, void* /*ctx*/)
{
  static ocudulog::basic_logger& log = ocudulog::fetch_basic_logger("RRC");
  log.info("PRESEC_TS gNB CRYPTO_{} {} - {}", name, presec_monotonic_ns(), elapsed_ns);
}

void presec::set_measure(bool on)
{
  g_presec_measure = on;
  presec_set_timing_cb(on ? presec_gnb_crypto_ts : nullptr, nullptr);
}

bool presec::measure()
{
  return g_presec_measure;
}

void presec::ts(const char* event, unsigned key, size_t bytes)
{
  if (!g_presec_measure) {
    return;
  }
  static ocudulog::basic_logger& log = ocudulog::fetch_basic_logger("RRC");
  log.info("PRESEC_TS gNB {} {} {:#x} {}", event, presec_monotonic_ns(), key, bytes);
}

static std::set<std::string> g_presec_hooks;

bool presec::set_test_hooks(const std::string& list, std::string& err)
{
  static const std::set<std::string> known = {"rrc_reject", "strip_release_protection", "corrupt_ngap_th0"};
  g_presec_hooks.clear();
  std::stringstream ss(list);
  std::string       h;
  while (std::getline(ss, h, ',')) {
    if (h.empty()) {
      continue;
    }
    if (known.count(h) == 0) {
      err = "unknown presec.test_hook '" + h + "'";
      g_presec_hooks.clear();
      return false;
    }
    g_presec_hooks.insert(h);
  }
  return true;
}

bool presec::test_hook(const char* name)
{
  return !g_presec_hooks.empty() && g_presec_hooks.count(name) != 0;
}

// Part B attack emulation (branch presec-v13-attacks)
static std::string                         g_attack_inject;
static bool                                g_attack_rogue = false;
static bool                                g_attack_sib1_set = false;
static std::array<uint8_t, PRESEC_SIG_LEN> g_attack_sib1_sig{};

bool presec::set_attack(const std::string& inject, bool rogue, const std::string& sib1_sig_hex, std::string& err)
{
  if (!inject.empty() && inject != "rrcrelease" && inject != "rrcreject") {
    err = "unknown attack.inject '" + inject + "' (rrcrelease | rrcreject)";
    return false;
  }
  if (!sib1_sig_hex.empty() &&
      presec_hex_decode(sib1_sig_hex.c_str(), g_attack_sib1_sig.data(), g_attack_sib1_sig.size()) != 0) {
    err = "attack.sib1_sig must be 128 hex characters";
    return false;
  }
  g_attack_inject   = inject;
  g_attack_rogue    = rogue;
  g_attack_sib1_set = !sib1_sig_hex.empty();
  return true;
}

bool presec::attack_rogue()
{
  return g_attack_rogue;
}

const uint8_t* presec::attack_sib1_sig()
{
  return g_attack_sib1_set ? g_attack_sib1_sig.data() : nullptr;
}

const std::string& presec::attack_inject()
{
  return g_attack_inject;
}
