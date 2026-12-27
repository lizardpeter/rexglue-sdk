/**
 * @file        tests/unit/gpu/render_target_pipeline_storage_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include "gpu/xenos/vulkan/render_target_pipeline_storage.h"

using namespace rex;
using namespace rex::gpu::xenos_vulkan_storage;

REX_TEST_CASE("A stored render target pipeline key is refused once any field changed",
              "[gpu][vulkan][storage]") {
  const StoredPipeline stored = MakeStoredPipeline(1, 0x1234, 0x5678);
  const auto intact = [](const StoredPipeline& read) {
    return read == MakeStoredPipeline(read.kind, read.key, read.render_pass_key);
  };
  CHECK(intact(stored));
  for (u32 StoredPipeline::*field : {&StoredPipeline::kind, &StoredPipeline::key,
                                     &StoredPipeline::render_pass_key, &StoredPipeline::check}) {
    StoredPipeline changed = stored;
    changed.*field ^= 1;
    CHECK_FALSE(intact(changed));
  }
}

REX_TEST_CASE("A render target pipeline store of another version is not this one",
              "[gpu][vulkan][storage]") {
  StoredPipelineHeader other;
  CHECK(other == StoredPipelineHeader{});
  ++other.version;
  CHECK_FALSE(other == StoredPipelineHeader{});
}
