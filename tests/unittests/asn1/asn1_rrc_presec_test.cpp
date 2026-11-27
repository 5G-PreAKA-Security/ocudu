// presec (V13) T7b / D10: RRCReject and pre-AS RRCRelease protection over R = the UPER message without the
// lateNonCriticalExtension. Prints the encoded messages, used as the cross-implementation vector for OAI
// (openair3/presec/tests/presec_rrc_reencode_test.c).

#include "ocudu/asn1/rrc_nr/dl_ccch_msg.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/dl_ccch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg_ies.h"
#include "ocudu/support/test_utils.h"
#include "presec_proto.h"
#include "presec_vectors.h"
#include <gtest/gtest.h>

using namespace asn1;
using namespace asn1::rrc_nr;

namespace {

template <typename Msg>
std::vector<uint8_t> pack_vec(const Msg& msg)
{
  ocudu::byte_buffer buf;
  bit_ref            bref(buf);
  EXPECT_EQ(msg.pack(bref), OCUDUASN_SUCCESS);
  return std::vector<uint8_t>(buf.begin(), buf.end());
}

void set_ext(dyn_octstring& ext, const uint8_t* b, size_t n)
{
  ASSERT_TRUE(ext.resize(n));
  std::copy(b, b + n, ext.begin());
}

std::string hex(const std::vector<uint8_t>& v)
{
  std::string s;
  for (uint8_t b : v) {
    s += fmt::format("{:02x}", b);
  }
  return s;
}

} // namespace

TEST(asn1_rrc_presec_test, rrc_reject_sig)
{
  dl_ccch_msg_s     msg;
  rrc_reject_ies_s& ies = msg.msg.set_c1().set_rrc_reject().crit_exts.set_rrc_reject();
  ies.wait_time_present = true;
  ies.wait_time         = 10;
  const auto r          = pack_vec(msg);

  std::array<uint8_t, PRESEC_SIG_LEN> sig{};
  ASSERT_EQ(presec_rrc_reject_sign(PV_sk_gnb_sig, PV_RNTI, PV_UE_RRC_ID, r.data(), r.size(), sig.data()), 0);
  presec_rrc_fields_t f{};
  f.sig = sig.data();
  std::array<uint8_t, PRESEC_RRC_TLV_MAX_LEN> tlv{};
  const size_t                                n = presec_rrc_tlv_encode(&f, tlv.data(), tlv.size());
  ASSERT_EQ(n, 3U + PRESEC_SIG_LEN);
  set_ext(ies.late_non_crit_ext, tlv.data(), n);
  const auto full = pack_vec(msg);
  ASSERT_GT(full.size(), r.size());

  // receiver view: unpack, clear the extension, re-pack -> R, verify
  dl_ccch_msg_s       rx;
  ocudu::byte_buffer  fb = ocudu::byte_buffer::create(full).value();
  cbit_ref            bref(fb);
  ASSERT_EQ(rx.unpack(bref), OCUDUASN_SUCCESS);
  auto& rx_ies = rx.msg.c1().rrc_reject().crit_exts.rrc_reject();
  ASSERT_EQ(rx_ies.late_non_crit_ext.size(), n);
  std::vector<uint8_t> ext(rx_ies.late_non_crit_ext.begin(), rx_ies.late_non_crit_ext.end());
  rx_ies.late_non_crit_ext.clear();
  ASSERT_EQ(pack_vec(rx), r);
  presec_rrc_fields_t g{};
  ASSERT_EQ(presec_rrc_tlv_parse(ext.data(), ext.size(), &g), 0);
  ASSERT_EQ(presec_rrc_reject_verify(PV_pk_gnb_sig, PV_RNTI, PV_UE_RRC_ID, r.data(), r.size(), g.sig), 1);
  ASSERT_EQ(presec_rrc_reject_verify(PV_pk_gnb_sig, PV_RNTI, PV_UE_RRC_ID ^ 1, r.data(), r.size(), g.sig), 0);
  printf("PRESEC_RRC_REJECT_FULL=%s\nPRESEC_RRC_REJECT_R=%s\n", hex(full).c_str(), hex(r).c_str());
}

TEST(asn1_rrc_presec_test, rrc_release_tag)
{
  dl_dcch_msg_s      msg;
  rrc_release_s&     rel = msg.msg.set_c1().set_rrc_release();
  rel.rrc_transaction_id = 1;
  rrc_release_ies_s& ies  = rel.crit_exts.set_rrc_release();
  ies.non_crit_ext_present           = true;
  ies.non_crit_ext.wait_time_present = true;
  ies.non_crit_ext.wait_time         = 5;
  const auto r                       = pack_vec(msg);

  std::array<uint8_t, PRESEC_TAG_LEN> tag{};
  ASSERT_EQ(presec_rrc_release_mac(PV_kpreas, PV_RNTI, PV_UE_RRC_ID, r.data(), r.size(), tag.data()), 0);
  presec_rrc_fields_t f{};
  f.tag = tag.data();
  std::array<uint8_t, PRESEC_RRC_TLV_MAX_LEN> tlv{};
  const size_t                                n = presec_rrc_tlv_encode(&f, tlv.data(), tlv.size());
  set_ext(ies.late_non_crit_ext, tlv.data(), n);
  const auto full = pack_vec(msg);

  dl_dcch_msg_s      rx;
  ocudu::byte_buffer fb = ocudu::byte_buffer::create(full).value();
  cbit_ref           bref(fb);
  ASSERT_EQ(rx.unpack(bref), OCUDUASN_SUCCESS);
  auto& rx_ies = rx.msg.c1().rrc_release().crit_exts.rrc_release();
  ASSERT_EQ(rx_ies.late_non_crit_ext.size(), n);
  ASSERT_TRUE(rx_ies.non_crit_ext_present && rx_ies.non_crit_ext.wait_time == 5);
  rx_ies.late_non_crit_ext.clear();
  ASSERT_EQ(pack_vec(rx), r);
  printf("PRESEC_RRC_RELEASE_FULL=%s\nPRESEC_RRC_RELEASE_R=%s\n", hex(full).c_str(), hex(r).c_str());
}
