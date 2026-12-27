/**
 * @file        gpu/xenos/vulkan/render_target_pipeline_storage.h
 * @brief       The file format of the render target cache's pipeline keys.
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <xxhash.h>

#include <rex/types.h>

namespace rex::gpu::xenos_vulkan_storage {

struct StoredPipelineHeader {
  /** 'XERT'. */
  u32 magic = 0x54524558;
  /** Bump when a transfer, dump or render pass key changes. */
  u32 version = 0x20261227;

  bool operator==(const StoredPipelineHeader&) const = default;
};

struct StoredPipeline {
  u32 kind = 0;
  u32 key = 0;
  u32 render_pass_key = 0;
  /** Of the three fields before it. */
  u32 check = 0;

  bool operator==(const StoredPipeline&) const = default;
};
static_assert(sizeof(StoredPipeline) == 16);

inline StoredPipeline MakeStoredPipeline(u32 kind, u32 key, u32 render_pass_key) {
  StoredPipeline stored{kind, key, render_pass_key, 0};
  stored.check = static_cast<u32>(XXH3_64bits(&stored, 12));
  return stored;
}

}  // namespace rex::gpu::xenos_vulkan_storage
