// presec (V13) spec 4.2: SIB1 carries Sig_sib in lateNonCriticalExtension.

#include "lib/du/du_high/du_manager/converters/asn1_sys_info_packer.h"
#include "presec_gnb.h"
#include "ocudu/asn1/rrc_nr/bcch_dl_sch_msg.h"
#include "ocudu/asn1/rrc_nr/sys_info.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/pcap/mac_pcap.h"
#include <cstdio>
#include <fstream>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <unistd.h>

using namespace ocudu;
using namespace odu;

bool             g_enable_pcap = false;
ocudu::mac_pcap* g_pcap        = nullptr;

namespace {

std::string write_test_key(const std::array<uint8_t, 32>& seed)
{
  static const uint8_t prefix[16] = {
      0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
  uint8_t der[48];
  std::copy(std::begin(prefix), std::end(prefix), der);
  std::copy(seed.begin(), seed.end(), der + 16);
  unsigned char b64[80] = {};
  EVP_EncodeBlock(b64, der, sizeof(der));
  char path[] = "/tmp/presec_sib1_key_XXXXXX";
  int  fd     = mkstemp(path);
  EXPECT_GE(fd, 0);
  close(fd);
  std::ofstream f(path);
  f << "-----BEGIN PRIVATE KEY-----\n" << reinterpret_cast<char*>(b64) << "\n-----END PRIVATE KEY-----\n";
  return path;
}

asn1::rrc_nr::sib1_s unpack_sib1(const byte_buffer& buf)
{
  asn1::rrc_nr::sib1_s sib1;
  asn1::cbit_ref       bref{buf};
  EXPECT_EQ(sib1.unpack(bref), asn1::OCUDUASN_SUCCESS);
  return sib1;
}

} // namespace

class asn1_sib1_presec_test : public ::testing::Test
{
protected:
  void SetUp() override
  {
    presec_random(sk.data(), sk.size());
    presec_sign_pub_from_priv(sk.data(), pk.data());
    key_file = write_test_key(sk);
  }
  void TearDown() override
  {
    std::string err;
    presec::gnb_init(false, "", 22, err);
    std::remove(key_file.c_str());
  }
  std::array<uint8_t, 32> sk{}, pk{};
  std::string             key_file;
};

TEST_F(asn1_sib1_presec_test, sib1_has_no_extension_when_presec_disabled)
{
  ASSERT_FALSE(presec::enabled());
  du_cell_config cfg  = config_helpers::make_default_du_cell_config();
  auto           sib1 = unpack_sib1(asn1_packer::pack_sib1(cfg));
  ASSERT_EQ(sib1.late_non_crit_ext.size(), 0U);
}

TEST_F(asn1_sib1_presec_test, sib1_signature_verifies_and_is_deterministic)
{
  std::string err;
  ASSERT_TRUE(presec::gnb_init(true, key_file, 22, err)) << err;

  du_cell_config cfg     = config_helpers::make_default_du_cell_config();
  byte_buffer    off_buf = [&]() {
    std::string e;
    presec::gnb_init(false, "", 22, e);
    byte_buffer b = asn1_packer::pack_sib1(cfg);
    presec::gnb_init(true, key_file, 22, e);
    return b;
  }();
  byte_buffer buf1 = asn1_packer::pack_sib1(cfg);
  byte_buffer buf2 = asn1_packer::pack_sib1(cfg);
  ASSERT_EQ(buf1, buf2) << "Ed25519 is deterministic: SIB1 must not change between packings";
  // 3 B TLV header + 64 B signature, plus the octet-string length prefix in ASN.1
  ASSERT_GE(buf1.length(), off_buf.length() + 67);

  auto sib1 = unpack_sib1(buf1);
  ASSERT_EQ(sib1.late_non_crit_ext.size(), 67U);
  std::vector<uint8_t> ext(sib1.late_non_crit_ext.begin(), sib1.late_non_crit_ext.end());
  presec_rrc_fields_t  f{};
  ASSERT_EQ(presec_rrc_tlv_parse(ext.data(), ext.size(), &f), 0);
  ASSERT_TRUE(f.sig && !f.pk && !f.nonce && !f.tag);

  presec_cell_t cell = presec::make_cell(cfg.nr_cgi.plmn_id, cfg.tac, cfg.nr_cgi.nci);
  ASSERT_EQ(presec_sib1_verify(pk.data(), &cell, f.sig), 1);
  cell.tac ^= 1;
  ASSERT_EQ(presec_sib1_verify(pk.data(), &cell, f.sig), 0);
}

TEST_F(asn1_sib1_presec_test, sib1_auth_only_signs_sib1_like_presec_and_leaves_presec_off)
{
  // Part B SOTA comparison mode: the same Sig_sib bytes as presec, but presec::enabled() stays false.
  std::string err;
  ASSERT_TRUE(presec::gnb_init(true, key_file, 22, err)) << err;
  du_cell_config cfg        = config_helpers::make_default_du_cell_config();
  byte_buffer    presec_buf = asn1_packer::pack_sib1(cfg);

  ASSERT_TRUE(presec::gnb_init(false, key_file, 22, err, true)) << err;
  ASSERT_FALSE(presec::enabled());
  ASSERT_TRUE(presec::sib1_auth());
  ASSERT_EQ(asn1_packer::pack_sib1(cfg), presec_buf);

  auto                 sib1 = unpack_sib1(presec_buf);
  std::vector<uint8_t> ext(sib1.late_non_crit_ext.begin(), sib1.late_non_crit_ext.end());
  presec_rrc_fields_t  f{};
  ASSERT_EQ(presec_rrc_tlv_parse(ext.data(), ext.size(), &f), 0);
  presec_cell_t cell = presec::make_cell(cfg.nr_cgi.plmn_id, cfg.tac, cfg.nr_cgi.nci);
  ASSERT_EQ(presec_sib1_verify(pk.data(), &cell, f.sig), 1);
}

TEST_F(asn1_sib1_presec_test, sib1_auth_only_fails_closed)
{
  std::string err;
  ASSERT_FALSE(presec::gnb_init(true, key_file, 22, err, true)) << "enabled and sib1_auth_only exclude each other";
  ASSERT_FALSE(presec::gnb_init(false, "", 22, err, true)) << "sib1_auth_only needs the key";
  ASSERT_FALSE(presec::gnb_init(false, "/nonexistent.pem", 22, err, true));
  ASSERT_FALSE(presec::sib1_auth());
}

TEST_F(asn1_sib1_presec_test, bcch_dl_sch_path_used_by_du_cell_manager_works)
{
  // The DU packs SIB1 through pack_all_bcch_dl_sch_msgs() (the path that crashed in the first T2 lab run).
  std::string err;
  ASSERT_TRUE(presec::gnb_init(true, key_file, 22, err)) << err;
  du_cell_config cfg  = config_helpers::make_default_du_cell_config();
  auto           msgs = asn1_packer::pack_all_bcch_dl_sch_msgs(cfg);
  ASSERT_FALSE(msgs.empty());
  ASSERT_FALSE(msgs.front().empty());

  asn1::rrc_nr::bcch_dl_sch_msg_s msg;
  asn1::cbit_ref                  bref{msgs.front().front()};
  ASSERT_EQ(msg.unpack(bref), asn1::OCUDUASN_SUCCESS);
  ASSERT_EQ(msg.msg.c1().sib_type1().late_non_crit_ext.size(), 67U);
}
