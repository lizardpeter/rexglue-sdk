/**
 * @file        tests/unit/gpu/replaced_contents_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <memory>
#include <utility>

#include <rex/types.h>
#include <rex/xenos/register.h>

#include "gpu/xenos/draw_extent_estimator.h"
#include "gpu/xenos/draw_state.h"
#include "gpu/xenos/page_set.h"

namespace {

using rex::f32;
using rex::u32;
using rex::gpu::DrawExtentEstimator;
using rex::xenos::Register;

/** The state of a Direct3D clear of color, depth and stencil. */
struct Clear {
  std::unique_ptr<rex::xenos::RegisterFile> regs = std::make_unique<rex::xenos::RegisterFile>();
  rex::xenos::reg::RB_DEPTHCONTROL depth{.value = 0x00008777};
  u32 color_mask = 0xF;

  Clear() {
    (*regs)[Register::RB_BLENDCONTROL0] = 0x00010001;
    (*regs)[Register::RB_STENCILREFMASK] = 0x00FF0000;
  }
  u32 Replaced() const {
    return rex::gpu::draw_state::GetReplacedRenderTargets(*regs, depth, color_mask, nullptr);
  }
};

}  // namespace

REX_TEST_CASE("A clear replaces its color, depth and stencil", "[gpu][edram]") {
  CHECK(Clear().Replaced() == 0b11);
}

REX_TEST_CASE("Contents a draw keeps or reads are not replaced", "[gpu][edram]") {
  Clear blended;
  (*blended.regs)[Register::RB_BLENDCONTROL0] = 0x07010706;
  CHECK(blended.Replaced() == 0b01);

  Clear masked;
  masked.color_mask = 0x7;
  CHECK(masked.Replaced() == 0b01);

  Clear stencil_masked;
  (*stencil_masked.regs)[Register::RB_STENCILREFMASK] = 0x007F0000;
  CHECK(stencil_masked.Replaced() == 0b10);

  Clear stencil_kept;
  stencil_kept.depth.value = 0x00000076;
  CHECK(stencil_kept.Replaced() == 0b10);

  Clear depth_tested;
  depth_tested.depth.zfunc = rex::xenos::CompareFunction::kLessEqual;
  CHECK(depth_tested.Replaced() == 0);

  Clear alpha_tested;
  (*alpha_tested.regs)[Register::RB_COLORCONTROL] = 0x0000000C;
  CHECK(alpha_tested.Replaced() == 0);
}

REX_TEST_CASE("Only whole pixels of an axis aligned rectangle count as covered", "[gpu][edram]") {
  const f32 x[] = {0.0f, 560.0f, 560.0f}, y[] = {0.0f, 0.0f, 544.0f};
  auto whole = DrawExtentEstimator::GetPixelsInside(x, y);
  REQUIRE(whole.has_value());
  CHECK(whole->left == 0);
  CHECK(whole->top == 0);
  CHECK(whole->right == 560);
  CHECK(whole->bottom == 544);

  const f32 shifted_x[] = {-0.5f, 559.5f, -0.5f}, shifted_y[] = {0.25f, 0.25f, 543.75f};
  auto shifted = DrawExtentEstimator::GetPixelsInside(shifted_x, shifted_y);
  REQUIRE(shifted.has_value());
  CHECK(shifted->left == 0);
  CHECK(shifted->top == 1);
  CHECK(shifted->right == 559);
  CHECK(shifted->bottom == 543);

  const f32 rotated_x[] = {10.0f, 20.0f, 10.0f}, rotated_y[] = {0.0f, 10.0f, 20.0f};
  CHECK_FALSE(DrawExtentEstimator::GetPixelsInside(rotated_x, rotated_y).has_value());
  const f32 same_corner_x[] = {0.0f, 8.0f, 8.0f}, same_corner_y[] = {0.0f, 8.0f, 8.0f};
  CHECK_FALSE(DrawExtentEstimator::GetPixelsInside(same_corner_x, same_corner_y).has_value());
  const f32 flat_y[] = {4.0f, 4.0f, 4.0f};
  CHECK_FALSE(DrawExtentEstimator::GetPixelsInside(x, flat_y).has_value());
}

REX_TEST_CASE("A page set finds any page of a range across blocks", "[gpu][shared_memory]") {
  rex::gpu::PageSet pages;
  pages.Reset(256);
  CHECK_FALSE(pages.Intersects(0, 256));
  pages.Insert(60, 10);
  CHECK(pages.Intersects(0, 61));
  CHECK(pages.Intersects(69, 1));
  CHECK(pages.Intersects(0, 256));
  CHECK_FALSE(pages.Intersects(0, 60));
  CHECK_FALSE(pages.Intersects(70, 186));
  pages.Insert(64, 128);
  CHECK(pages.Intersects(191, 1));
  CHECK_FALSE(pages.Intersects(192, 64));
  pages.Clear();
  CHECK_FALSE(pages.Intersects(0, 256));
}
