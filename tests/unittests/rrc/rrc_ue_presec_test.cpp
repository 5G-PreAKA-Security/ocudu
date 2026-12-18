// presec (V13) gNB RRC tests: spec 4.4, 4.6, 4.10.
// The test plays the UE side with the presec primitives (presec_proto.h).

#include "rrc_ue_test_helpers.h"
#include "presec_gnb.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_ccch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include <cstdio>
#include <fstream>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <unistd.h>

using namespace ocudu;
using namespace ocucp;

namespace {

constexpr uint16_t test_rnti = 0x1234;
constexpr uint64_t test_nci  = 0x66c000; // gNB_ID 411 with a 22-bit gNB-ID
constexpr tac_t    test_tac  = 1;

/// Writes an Ed25519 private key PEM (RFC 8410 layout) for the given seed.
std::string write_test_key(const std::array<uint8_t, 32>& seed)
{
  static const uint8_t prefix[16] = {
      0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
  uint8_t der[48];
  std::copy(std::begin(prefix), std::end(prefix), der);
  std::copy(seed.begin(), seed.end(), der + 16);
  unsigned char b64[80] = {};
  EVP_EncodeBlock(b64, der, sizeof(der));
  char path[] = "/tmp/presec_test_key_XXXXXX";
  int  fd     = mkstemp(path);
  EXPECT_GE(fd, 0);
  close(fd);
  std::ofstream f(path);
  f << "-----BEGIN PRIVATE KEY-----\n" << reinterpret_cast<char*>(b64) << "\n-----END PRIVATE KEY-----\n";
  return path;
}

/// Strip the 2-byte PDCP SRB header and the 4-byte MAC-I.
byte_buffer pdcp_payload(const byte_buffer& pdu)
{
  std::vector<uint8_t> v(pdu.begin(), pdu.end());
  EXPECT_GE(v.size(), 6U);
  return byte_buffer::create(v.begin() + 2, v.end() - 4).value();
}

/// Wrap an RRC PDU into a PDCP SRB PDU (no security yet: MAC-I = 0).
byte_buffer pdcp_wrap(const byte_buffer& rrc, uint8_t sn)
{
  std::vector<uint8_t> v = {0x00, sn};
  v.insert(v.end(), rrc.begin(), rrc.end());
  v.insert(v.end(), {0x00, 0x00, 0x00, 0x00});
  return byte_buffer::create(v).value();
}

std::vector<uint8_t> to_vec(const byte_buffer& b)
{
  return std::vector<uint8_t>(b.begin(), b.end());
}

} // namespace

class rrc_ue_presec : public rrc_ue_test_helper, public ::testing::Test
{
protected:
  static void SetUpTestSuite() { ocudulog::init(); }

  void SetUp() override
  {
    presec_random(sk_gnb_sig.data(), sk_gnb_sig.size());
    presec_sign_pub_from_priv(sk_gnb_sig.data(), pk_gnb_sig.data());
    key_file = write_test_key(sk_gnb_sig);
    std::string err;
    ASSERT_TRUE(presec::gnb_init(true, key_file, 22, err)) << err;
    ASSERT_EQ(presec::gnb_cfg().pk_sig, pk_gnb_sig);

    rrc_ue_test_cell_params params;
    params.cgi.plmn_id = plmn_identity::test_value();
    params.cgi.nci     = nr_cell_identity::create(test_nci).value();
    params.tac         = test_tac;
    init(params);

    // UE_RRC_ID = randomValue of the RRCSetupRequest the harness injects.
    asn1::rrc_nr::ul_ccch_msg_s req;
    byte_buffer                 req_pdu = byte_buffer::create(rrc_setup_pdu).value();
    asn1::cbit_ref              bref(req_pdu);
    ASSERT_EQ(req.unpack(bref), asn1::OCUDUASN_SUCCESS);
    ue_rrc_id = req.msg.c1().rrc_setup_request().rrc_setup_request.ue_id.random_value().to_number();

    cell = presec::make_cell(plmn_identity::test_value(), test_tac, nr_cell_identity::create(test_nci).value());
  }

  void TearDown() override
  {
    std::string err;
    presec::gnb_init(false, "", 22, err);
    std::remove(key_file.c_str());
    ocudulog::flush();
  }

  /// Receive RRCSetupRequest, check RRCSetup signature, derive the UE side KpreAS.
  void setup_and_check_rrc_setup()
  {
    receive_setup_request();
    asn1::rrc_nr::dl_ccch_msg_s dl = get_srb0_pdu();
    ASSERT_EQ(dl.msg.c1().type(), asn1::rrc_nr::dl_ccch_msg_type_c::c1_c_::types::rrc_setup);
    const auto& ies = dl.msg.c1().rrc_setup().crit_exts.rrc_setup();
    ASSERT_EQ(ies.late_non_crit_ext.size(), 3U * 3 + 32 + 16 + 64);

    presec_rrc_fields_t f{};
    const auto          ext = to_vec(ies.late_non_crit_ext);
    ASSERT_EQ(presec_rrc_tlv_parse(ext.data(), ext.size(), &f), 0);
    ASSERT_TRUE(f.pk && f.nonce && f.sig && !f.tag);
    std::copy(f.pk, f.pk + 32, pk_gnb_eph.begin());
    std::copy(f.nonce, f.nonce + 16, nonce_gnb.begin());
    ASSERT_EQ(presec_rrcsetup_verify(pk_gnb_sig.data(), test_rnti, ue_rrc_id, f.pk, f.nonce, f.sig), 1);

    // UE side (4.5)
    std::array<uint8_t, 32> dh{};
    ASSERT_EQ(presec_ecdh_keygen(sk_ue_eph.data(), pk_ue_eph.data()), 0);
    ASSERT_EQ(presec_random(nonce_ue.data(), nonce_ue.size()), 0);
    ASSERT_EQ(presec_ecdh(sk_ue_eph.data(), pk_gnb_eph.data(), dh.data()), 0);
    ASSERT_EQ(presec_kpreas(dh.data(), pk_ue_eph.data(), nonce_ue.data(), pk_gnb_eph.data(), nonce_gnb.data(),
                            kpreas.data()),
              0);
    ASSERT_EQ(presec_th0(&cell, test_rnti, ue_rrc_id, th0.data()), 0);
  }

  /// Build the harness RRCSetupComplete with the presec extension; corrupt flips a tag bit.
  void receive_presec_setup_complete(bool corrupt, bool with_ext = true)
  {
    asn1::rrc_nr::ul_dcch_msg_s ul;
    {
      byte_buffer    pdu = pdcp_payload(byte_buffer::create(rrc_setup_complete_pdu).value());
      asn1::cbit_ref bref(pdu);
      ASSERT_EQ(ul.unpack(bref), asn1::OCUDUASN_SUCCESS);
    }
    auto& ies = ul.msg.c1().rrc_setup_complete().crit_exts.rrc_setup_complete();
    if (with_ext) {
      std::array<uint8_t, 32> th1{};
      std::array<uint8_t, 16> tag{};
      auto                    plmn = plmn_identity::test_value().to_bytes();
      const auto              m0   = to_vec(ies.ded_nas_msg);
      ASSERT_EQ(presec_th_next(m0.data(), m0.size(), th0.data(), th1.data()), 0);
      ASSERT_EQ(presec_rrc_complete_tag(kpreas.data(),
                                        test_rnti,
                                        ue_rrc_id,
                                        plmn.data(),
                                        m0.data(),
                                        m0.size(),
                                        pk_ue_eph.data(),
                                        nonce_ue.data(),
                                        th1.data(),
                                        tag.data()),
                0);
      if (corrupt) {
        tag[0] ^= 0x01;
      }
      presec_rrc_fields_t f{};
      f.pk    = pk_ue_eph.data();
      f.nonce = nonce_ue.data();
      f.tag   = tag.data();
      uint8_t ext[PRESEC_RRC_TLV_MAX_LEN];
      size_t  n = presec_rrc_tlv_encode(&f, ext, sizeof(ext));
      ASSERT_TRUE(ies.late_non_crit_ext.resize(n));
      std::copy(ext, ext + n, ies.late_non_crit_ext.begin());
    }
    byte_buffer   rrc;
    asn1::bit_ref bref(rrc);
    ASSERT_EQ(ul.pack(bref), asn1::OCUDUASN_SUCCESS);
    pdcp_ctx->handle_ul_dcch_pdu(srb_id_t::srb1, pdcp_wrap(rrc, 0));
  }

  void receive_ul_info_transfer(const byte_buffer& nas, bool corrupt, uint8_t sn)
  {
    asn1::rrc_nr::ul_dcch_msg_s ul;
    auto& ies       = ul.msg.set_c1().set_ul_info_transfer().crit_exts.set_ul_info_transfer();
    ies.ded_nas_msg = nas.copy();
    std::array<uint8_t, 16> tag{};
    const auto              nas_v = to_vec(nas);
    ASSERT_EQ(presec_info_transfer_tag(kpreas.data(), 1, test_rnti, ue_rrc_id, nas_v.data(), nas_v.size(), tag.data()),
              0);
    if (corrupt) {
      tag[15] ^= 0x80;
    }
    presec_rrc_fields_t f{};
    f.tag = tag.data();
    uint8_t ext[PRESEC_RRC_TLV_MAX_LEN];
    size_t  n = presec_rrc_tlv_encode(&f, ext, sizeof(ext));
    ASSERT_TRUE(ies.late_non_crit_ext.resize(n));
    std::copy(ext, ext + n, ies.late_non_crit_ext.begin());
    byte_buffer   rrc;
    asn1::bit_ref bref(rrc);
    ASSERT_EQ(ul.pack(bref), asn1::OCUDUASN_SUCCESS);
    pdcp_ctx->handle_ul_dcch_pdu(srb_id_t::srb1, pdcp_wrap(rrc, sn));
  }

  asn1::rrc_nr::dl_info_transfer_ies_s last_dl_info_transfer()
  {
    asn1::rrc_nr::dl_dcch_msg_s dl;
    byte_buffer                 pdu = pdcp_payload(get_srb1_pdu());
    asn1::cbit_ref              bref(pdu);
    EXPECT_EQ(dl.unpack(bref), asn1::OCUDUASN_SUCCESS);
    return dl.msg.c1().dl_info_transfer().crit_exts.dl_info_transfer();
  }

  std::array<uint8_t, 32> sk_gnb_sig{}, pk_gnb_sig{};
  std::string             key_file;
  uint64_t                ue_rrc_id = 0;
  presec_cell_t           cell{};
  std::array<uint8_t, 32> pk_gnb_eph{}, sk_ue_eph{}, pk_ue_eph{}, kpreas{}, th0{};
  std::array<uint8_t, 16> nonce_gnb{}, nonce_ue{};
};

TEST(rrc_ue_presec_disabled, rrc_setup_has_no_extension_when_presec_disabled)
{
  class t : public rrc_ue_test_helper
  {
  public:
    void run()
    {
      ocudulog::init();
      init();
      receive_setup_request();
      asn1::rrc_nr::dl_ccch_msg_s dl = get_srb0_pdu();
      ASSERT_EQ(dl.msg.c1().rrc_setup().crit_exts.rrc_setup().late_non_crit_ext.size(), 0U);
    }
  } test;
  ASSERT_FALSE(presec::enabled());
  test.run();
}

TEST(rrc_ue_presec_warmup, crypto_warmup_runs_every_primitive_and_is_repeatable)
{
  // crypto_warmup() does not depend on the presec settings: it only runs the primitives on throw-away keys.
  uint64_t first_ns = 0, second_ns = 0;
  ASSERT_TRUE(presec::crypto_warmup(first_ns));
  ASSERT_TRUE(presec::crypto_warmup(second_ns));
  EXPECT_GT(first_ns, 0U);
  EXPECT_GT(second_ns, 0U);
}

TEST_F(rrc_ue_presec, rrc_setup_signature_verifies_with_pk_gnb_sig)
{
  setup_and_check_rrc_setup();
}

TEST_F(rrc_ue_presec, valid_setup_complete_tag_sends_initial_ue_message)
{
  setup_and_check_rrc_setup();
  receive_presec_setup_complete(false);
  check_initial_ue_message_sent();
  check_ue_release_not_requested();
}

TEST_F(rrc_ue_presec, corrupted_setup_complete_tag_releases_ue)
{
  setup_and_check_rrc_setup();
  receive_presec_setup_complete(true);
  ASSERT_FALSE(rrc_ue_ngap_notifier.initial_ue_msg_received);
  check_ue_release_requested();
}

TEST_F(rrc_ue_presec, setup_complete_without_extension_releases_ue)
{
  setup_and_check_rrc_setup();
  receive_presec_setup_complete(false, false);
  ASSERT_FALSE(rrc_ue_ngap_notifier.initial_ue_msg_received);
  check_ue_release_requested();
}

TEST_F(rrc_ue_presec, th0_mismatch_releases_ue)
{
  setup_and_check_rrc_setup();
  // UE computes TH0 with a different RNTI (spec 7 negative test "TH0 mismatch").
  ASSERT_EQ(presec_th0(&cell, test_rnti ^ 1, ue_rrc_id, th0.data()), 0);
  receive_presec_setup_complete(false);
  ASSERT_FALSE(rrc_ue_ngap_notifier.initial_ue_msg_received);
  check_ue_release_requested();
}

TEST_F(rrc_ue_presec, dl_info_transfer_carries_valid_tag)
{
  setup_and_check_rrc_setup();
  receive_presec_setup_complete(false);
  check_initial_ue_message_sent();

  send_dl_info_transfer(byte_buffer::create({0x7e, 0x00, 0x56, 0x01, 0x02}).value());
  auto ies = last_dl_info_transfer();
  ASSERT_EQ(ies.late_non_crit_ext.size(), 3U + 16);
  presec_rrc_fields_t f{};
  const auto          ext = to_vec(ies.late_non_crit_ext);
  const auto          nas = to_vec(ies.ded_nas_msg);
  ASSERT_EQ(presec_rrc_tlv_parse(ext.data(), ext.size(), &f), 0);
  std::array<uint8_t, 16> exp{};
  ASSERT_EQ(presec_info_transfer_tag(kpreas.data(), 0, test_rnti, ue_rrc_id, nas.data(), nas.size(), exp.data()), 0);
  ASSERT_TRUE(f.tag && std::equal(exp.begin(), exp.end(), f.tag));
}

TEST_F(rrc_ue_presec, ul_info_transfer_good_tag_accepted_bad_tag_releases_ue)
{
  setup_and_check_rrc_setup();
  receive_presec_setup_complete(false);
  check_initial_ue_message_sent();

  receive_ul_info_transfer(byte_buffer::create({0x7e, 0x00, 0x57, 0x2d, 0x10}).value(), false, 1);
  ASSERT_EQ(rrc_ue_ngap_notifier.ul_nas_count, 1U);
  check_ue_release_not_requested();

  receive_ul_info_transfer(byte_buffer::create({0x7e, 0x00, 0x57, 0x2d, 0x10}).value(), true, 2);
  ASSERT_EQ(rrc_ue_ngap_notifier.ul_nas_count, 1U); // dropped
  check_ue_release_requested();
}
