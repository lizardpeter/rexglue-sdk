/**
 * @file        gpu/xenos/page_set.h
 *
 * @brief       Set of memory pages with fast range queries
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <algorithm>
#include <vector>

#include <rex/assert.h>
#include <rex/types.h>

namespace rex::gpu {

/** Set of pages stored as one bit per page. */
class PageSet {
 public:
  /** Empties the set and sets the number of pages it can hold. */
  void Reset(u32 page_count) { blocks_.assign((size_t(page_count) + 63) / 64, 0); }

  void Clear() {
    if (!empty_) {
      std::ranges::fill(blocks_, u64(0));
      empty_ = true;
    }
  }

  void Insert(u32 page_first, u32 page_count) {
    if (page_count) {
      empty_ = false;
    }
    ForEachBlock(page_first, page_count, [&](size_t block, u64 mask) {
      blocks_[block] |= mask;
      return true;
    });
  }

  /** Reports whether the set holds any page of the range. */
  bool Intersects(u32 page_first, u32 page_count) const {
    if (empty_) {
      return false;
    }
    bool found = false;
    ForEachBlock(page_first, page_count, [&](size_t block, u64 mask) {
      found = (blocks_[block] & mask) != 0;
      return !found;
    });
    return found;
  }

 private:
  /** Calls the function with each 64 page block of the range until it returns false. */
  template <typename Function>
  void ForEachBlock(u32 page_first, u32 page_count, Function&& function) const {
    REX_ASSERT(size_t(page_first) + page_count <= blocks_.size() * 64);
    while (page_count) {
      u32 bit = page_first & 63;
      u32 bit_count = std::min(page_count, 64 - bit);
      u64 mask = (bit_count == 64 ? ~u64(0) : (u64(1) << bit_count) - 1) << bit;
      if (!function(size_t(page_first >> 6), mask)) {
        return;
      }
      page_first += bit_count;
      page_count -= bit_count;
    }
  }

  std::vector<u64> blocks_;
  bool empty_ = true;
};

}  // namespace rex::gpu
