/**
 * @file        tests/unit/kernel/ldi_stream_test.cpp
 * @brief       The block-at-a-time LZX stream behind the LDI decompression exports.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <vector>

#include "kernel/xboxkrnl/ldi_stream.h"

using rex::kernel::xboxkrnl::LdiStream;

namespace {

/**
 * Builds an LZX block that stores data uncompressed. The bitstream is 16-bit little-endian
 * words read from the top bit; an uncompressed block's header is padded to a word, followed by
 * the repeat offsets R0-R2 and the data.
 */
std::vector<u8> StoredBlock(const std::vector<u8>& data, bool first) {
  std::vector<bool> bits;
  auto put=[&](u32 value, int count) {
    for (int i=count-1; i>=0; --i) bits.push_back((value>>i)&1);
  };
  if (first) put(0, 1);  // no Intel E8 translation
  put(3, 3);             // LZX_BLOCKTYPE_UNCOMPRESSED
  put(static_cast<u32>(data.size()), 24);  // block length
  while (bits.size() % 16) bits.push_back(false);
  std::vector<u8> block;
  for (size_t word=0; word<bits.size(); word+=16) {
    u32 value=0;
    for (size_t i=0; i<16; ++i) value=(value<<1)|(bits[word+i] ? 1u : 0u);
    block.push_back(static_cast<u8>(value));
    block.push_back(static_cast<u8>(value>>8));
  }
  for (int r=0; r<3; ++r) block.insert(block.end(), {1, 0, 0, 0});
  block.insert(block.end(), data.begin(), data.end());
  if (data.size() & 1) block.push_back(0);
  return block;
}

std::vector<u8> Pattern(size_t size, u8 seed) {
  std::vector<u8> data(size);
  for (size_t i=0; i<size; ++i) data[i]=static_cast<u8>(seed+i*7+(i>>9));
  return data;
}

}  // namespace

TEST_CASE("LDI: blocks decode in turn as one LZX stream", "[kernel][ldi]") {
  LdiStream stream(0x20000);
  REQUIRE(stream.valid());
  const auto first=Pattern(0x8000, 3);
  const auto second=Pattern(100, 91);
  std::vector<u8> out(first.size());
  REQUIRE(stream.Decompress(StoredBlock(first, true), out) == 0);
  CHECK(out == first);
  out.assign(second.size(), 0);
  REQUIRE(stream.Decompress(StoredBlock(second, false), out) == 0);
  CHECK(out == second);

  // After a reset the stream starts again, header included.
  stream.Reset();
  out.assign(second.size(), 0);
  REQUIRE(stream.Decompress(StoredBlock(second, true), out) == 0);
  CHECK(out == second);
}

TEST_CASE("LDI: a bad block fails and leaves the stream as it was", "[kernel][ldi]") {
  LdiStream stream(0x20000);
  const auto first=Pattern(0x8000, 5);
  std::vector<u8> out(first.size());
  REQUIRE(stream.Decompress(StoredBlock(first, true), out) == 0);
  std::vector<u8> garbage(8, 0xFF);
  std::vector<u8> bad(64);
  CHECK(stream.Decompress(garbage, bad) != 0);
  const auto second=Pattern(300, 17);
  out.assign(second.size(), 0);
  REQUIRE(stream.Decompress(StoredBlock(second, false), out) == 0);
  CHECK(out == second);
}

TEST_CASE("LDI: only LZX window sizes are accepted", "[kernel][ldi]") {
  CHECK_FALSE(LdiStream(0x3000).valid());
  CHECK_FALSE(LdiStream(0x4000).valid());
  CHECK(LdiStream(0x8000).valid());
  CHECK(LdiStream(0x200000).valid());
  CHECK_FALSE(LdiStream(0x400000).valid());
}
