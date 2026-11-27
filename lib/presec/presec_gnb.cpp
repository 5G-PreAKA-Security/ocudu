// presec: gNB-side glue for the Pre-Security Initial Access (V13) design.

#include "presec_gnb.h"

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
