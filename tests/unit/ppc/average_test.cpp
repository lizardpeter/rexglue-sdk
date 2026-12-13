/**
 * @file        tests/unit/ppc/average_test.cpp
 * @brief       The vector average helpers behind vavgsw and vavguw.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include <array>
#include <cstring>

#include "rex_test.h"

#include <rex/ppc/vmx.h>

namespace {

template <typename T>
std::array<T, 4> AverageLanes(const std::array<T, 4>& a, const std::array<T, 4>& b) {
  simde__m128i va, vb;
  std::memcpy(&va, a.data(), 16);
  std::memcpy(&vb, b.data(), 16);
  const simde__m128i result = rex::ppc::simd::Average<T>(va, vb);
  std::array<T, 4> out{};
  std::memcpy(out.data(), &result, 16);
  return out;
}

}  // namespace

REX_TEST_CASE("Average<u32> rounds up without overflowing (vavguw)", "[ppc][vmx]") {
  const std::array<u32, 4> a{0xFFFFFFFFu, 0, 1, 0x80000000u};
  const std::array<u32, 4> b{0xFFFFFFFFu, 1, 2, 0x7FFFFFFFu};
  const auto got = AverageLanes<u32>(a, b);
  for (int i = 0; i < 4; ++i) {
    const u64 expected = (static_cast<u64>(a[i]) + b[i] + 1) >> 1;
    CHECK(got[i] == static_cast<u32>(expected));
  }
}

REX_TEST_CASE("Average<i32> rounds up across signs (vavgsw)", "[ppc][vmx]") {
  const std::array<i32, 4> a{-1, -3, 0x7FFFFFFF, static_cast<i32>(0x80000000u)};
  const std::array<i32, 4> b{0, -4, 0x7FFFFFFF, static_cast<i32>(0x80000000u)};
  const auto got = AverageLanes<i32>(a, b);
  for (int i = 0; i < 4; ++i) {
    const i64 sum = static_cast<i64>(a[i]) + b[i] + 1;
    const i64 expected = sum >= 0 ? sum / 2 : -((-sum + 1) / 2);
    CHECK(got[i] == static_cast<i32>(expected));
  }
}
