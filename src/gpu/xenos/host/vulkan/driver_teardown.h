/**
 * @file        gpu/xenos/host/vulkan/driver_teardown.h
 * @brief       Which Vulkan drivers can destroy their device.
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <rex/types.h>

namespace rex::gpu::vulkan {

inline constexpr u32 kVendorIntel = 0x8086;

/**
 * Reports whether vkDestroyDevice can be called on the vendor's driver.
 *
 * Intel's Windows driver 32.0.101.9261 frees a lock inside vkDestroyDevice and then uses it, which
 * ends the process with an access violation whatever the application did before
 * (https://github.com/IGCIT/Intel-GPU-Community-Issue-Tracker-IGCIT/issues/1674). No fixed version
 * is known, so every version is left alone. The provider lives as long as the process, and Windows
 * takes the device back when the process ends.
 */
constexpr bool CanDestroyDevice(bool is_windows, u32 vendor_id) {
  return !(is_windows && vendor_id == kVendorIntel);
}

}  // namespace rex::gpu::vulkan
