/**
 * @file        tests/unit/gpu/vulkan_driver_teardown_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include "gpu/xenos/host/vulkan/driver_teardown.h"

using namespace rex::gpu::vulkan;

REX_TEST_CASE("Only Intel's Windows driver keeps its Vulkan device", "[gpu][vulkan][teardown]") {
  CHECK_FALSE(CanDestroyDevice(true, kVendorIntel));
  CHECK(CanDestroyDevice(false, kVendorIntel));
  CHECK(CanDestroyDevice(true, 0x10DE));
  CHECK(CanDestroyDevice(true, 0x1002));
}
