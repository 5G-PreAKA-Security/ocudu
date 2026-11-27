// presec (V13) T5: NGAP InitialUEMessage IE id-PreSecTH0 (60000, criticality ignore, OCTET STRING (SIZE(32))).

#include "ocudu/asn1/ngap/ngap.h"
#include "ocudu/asn1/ngap/ngap_pdu_contents.h"
#include "ocudu/support/test_utils.h"
#include "presec_vectors.h"
#include <gtest/gtest.h>

using namespace asn1;
using namespace asn1::ngap;

namespace {

// Standard InitialUEMessage (same message as asn1_ngap_test.init_ue_msg_pack_and_unpack).
const uint8_t std_init_ue_msg[] = {
    0x00, 0x0f, 0x40, 0x80, 0xa2, 0x00, 0x00, 0x04, 0x00, 0x55, 0x00, 0x02, 0x00, 0x01, 0x00, 0x26, 0x00, 0x7d, 0x7c,
    0x7e, 0x00, 0x41, 0x71, 0x00, 0x76, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, 0x01, 0x4d, 0x43, 0x6f, 0x77, 0x42,
    0x51, 0x59, 0x44, 0x4b, 0x32, 0x56, 0x75, 0x41, 0x79, 0x45, 0x41, 0x6e, 0x36, 0x36, 0x48, 0x39, 0x6b, 0x7a, 0x48,
    0x54, 0x61, 0x46, 0x5a, 0x4b, 0x30, 0x35, 0x37, 0x41, 0x49, 0x72, 0x37, 0x41, 0x2b, 0x6e, 0x6c, 0x73, 0x61, 0x49,
    0x58, 0x78, 0x52, 0x33, 0x4e, 0x69, 0x73, 0x36, 0x4c, 0x56, 0x6f, 0x75, 0x46, 0x69, 0x42, 0x34, 0x3d, 0xdf, 0xab,
    0xf5, 0xcd, 0x65, 0x2e, 0xb2, 0x54, 0x14, 0x91, 0x48, 0x4d, 0x41, 0x43, 0x2d, 0x53, 0x48, 0x41, 0x00, 0x85, 0x8b,
    0xbb, 0x1f, 0x42, 0xf1, 0x25, 0x6f, 0x9a, 0x37, 0x53, 0x1a, 0x77, 0x2a, 0x2c, 0xf2, 0xb7, 0x8f, 0xf1, 0x60, 0x48,
    0x84, 0x02, 0xed, 0x48, 0x93, 0x99, 0xb6, 0xb7, 0x37, 0x42, 0x00, 0x79, 0x00, 0x0f, 0x40, 0x00, 0xf1, 0x10, 0x00,
    0x00, 0x00, 0x00, 0x10, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x75, 0x00, 0x5a, 0x40, 0x01, 0x18};

std::vector<uint8_t> to_vec(const ocudu::byte_buffer& b)
{
  return std::vector<uint8_t>(b.begin(), b.end());
}

std::vector<uint8_t> pack_pdu(const ngap_pdu_c& pdu)
{
  ocudu::byte_buffer buf;
  bit_ref            bref(buf);
  EXPECT_EQ(pdu.pack(bref), OCUDUASN_SUCCESS);
  return to_vec(buf);
}

bool unpack_pdu(const std::vector<uint8_t>& bytes, ngap_pdu_c& pdu)
{
  const ocudu::byte_buffer b = ocudu::byte_buffer::create(bytes).value();
  cbit_ref                 bref(b);
  return pdu.unpack(bref) == OCUDUASN_SUCCESS && bref.distance_bytes() == (int)bytes.size();
}

} // namespace

TEST(asn1_ngap_presec_test, standard_init_ue_msg_unchanged_and_has_no_th0)
{
  const std::vector<uint8_t> in(std::begin(std_init_ue_msg), std::end(std_init_ue_msg));
  ngap_pdu_c                 pdu;
  ASSERT_TRUE(unpack_pdu(in, pdu));
  ASSERT_FALSE(pdu.init_msg().value.init_ue_msg()->presec_th0_present);
  ASSERT_EQ(pack_pdu(pdu), in);
}

TEST(asn1_ngap_presec_test, th0_ie_pack_and_unpack)
{
  const std::vector<uint8_t> in(std::begin(std_init_ue_msg), std::end(std_init_ue_msg));
  ngap_pdu_c                 pdu;
  ASSERT_TRUE(unpack_pdu(in, pdu));
  auto& msg              = pdu.init_msg().value.init_ue_msg();
  msg->presec_th0_present = true;
  std::copy(std::begin(PV_th0), std::end(PV_th0), msg->presec_th0.begin());

  const std::vector<uint8_t> out = pack_pdu(pdu);
  // + IE: id (2) + criticality (1) + open type length (1) + 32 octets
  ASSERT_EQ(out.size(), in.size() + 36);
  // 5 IEs instead of 4
  ASSERT_EQ(out[7], 0x05);
  // the IE is appended last: ea 60 | 40 (ignore) | 20 | TH0
  const std::vector<uint8_t> tail(out.end() - 36, out.end());
  std::vector<uint8_t>       exp = {0xea, 0x60, 0x40, 0x20};
  exp.insert(exp.end(), std::begin(PV_th0), std::end(PV_th0));
  ASSERT_EQ(tail, exp);

  ngap_pdu_c pdu2;
  ASSERT_TRUE(unpack_pdu(out, pdu2));
  const auto& msg2 = pdu2.init_msg().value.init_ue_msg();
  ASSERT_TRUE(msg2->presec_th0_present);
  ASSERT_TRUE(std::equal(std::begin(PV_th0), std::end(PV_th0), msg2->presec_th0.begin()));
  ASSERT_EQ(msg2->nas_pdu.size(), 124U);
  ASSERT_EQ(pack_pdu(pdu2), out);

  // print the encoded message: used as the cross-implementation vector for the Open5GS decoder test
  std::string hex;
  for (uint8_t b : out) {
    hex += fmt::format("{:02x}", b);
  }
  printf("PRESEC_NGAP_INIT_UE_MSG_TH0=%s\n", hex.c_str());
}

TEST(asn1_ngap_presec_test, ie_lookup_tables)
{
  ASSERT_TRUE(init_ue_msg_ies_o::is_id_valid(60000));
  ASSERT_EQ(init_ue_msg_ies_o::get_crit(60000).value, crit_e::ignore);
  ASSERT_EQ(init_ue_msg_ies_o::get_presence(60000).value, presence_e::optional);
  ASSERT_EQ(init_ue_msg_ies_o::get_value(60000).type().value, init_ue_msg_ies_o::value_c::types_opts::presec_th0);
  ASSERT_EQ(init_ue_msg_ies_o::idx_to_id(22), 60000U);
}
