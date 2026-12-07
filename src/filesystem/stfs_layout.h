/**
 * @file        filesystem/stfs_layout.h
 * @brief       Physical placement of STFS data blocks and hash tables
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 *
 * @remarks     Shared by the STFS reader and the writable STFS volume so both place blocks
 *              identically. Derived from Xenia's stfs_container_device.cc (Ben Vanik, 2020).
 */

#pragma once

#include <array>

#include <rex/filesystem/stfs.h>
#include <rex/math.h>
#include <rex/types.h>

namespace rex::filesystem::detail {

/** Where data blocks and hash tables of one STFS volume sit in its package file. */
class STFSLayout {
 public:
  /**
   * @param header_size The package header size; data starts at the next block boundary.
   * @param read_only_format True when each hash table has one backing block instead of two.
   */
  STFSLayout(u64 header_size, bool read_only_format)
      : data_start_(RoundUpNonZero(header_size, static_cast<u64>(kSTFSBlockSize))),
        blocks_per_hash_table_(read_only_format ? 1 : 2) {
    block_step_[0] = kSTFSBlocksPerHashLevel[0] + blocks_per_hash_table_;
    block_step_[1] =
        kSTFSBlocksPerHashLevel[1] + ((kSTFSBlocksPerHashLevel[0] + 1) * blocks_per_hash_table_);
  }

  [[nodiscard]] u64 DataStart() const { return data_start_; }

  [[nodiscard]] u32 BlocksPerHashTable() const { return blocks_per_hash_table_; }

  /** Physical block number of a data block, counted from DataStart. */
  [[nodiscard]] u64 DataBlockNumber(u64 block_index) const {
    u64 base = kSTFSBlocksPerHashLevel[0];
    u64 block = block_index;
    for (u32 level = 0; level < 3; ++level) {
      block += ((block_index + base) / base) * blocks_per_hash_table_;
      if (block_index < base) {
        break;
      }
      base *= kSTFSBlocksPerHashLevel[0];
    }
    return block;
  }

  /** Byte offset of a data block in the package file. */
  [[nodiscard]] u64 BlockToOffset(u64 block_index) const {
    return data_start_ + (DataBlockNumber(block_index) << 12);
  }

  /** Physical block number of the first backing block of the hash table at a level. */
  [[nodiscard]] u32 HashBlockNumber(u32 block_index, u32 level) const {
    if (level == 0) {
      if (block_index < kSTFSBlocksPerHashLevel[0]) {
        return 0;
      }
      u32 block = (block_index / kSTFSBlocksPerHashLevel[0]) * block_step_[0];
      block += ((block_index / kSTFSBlocksPerHashLevel[1]) + 1) * blocks_per_hash_table_;
      if (block_index < kSTFSBlocksPerHashLevel[1]) {
        return block;
      }
      return block + blocks_per_hash_table_;
    }
    if (level == 1) {
      if (block_index < kSTFSBlocksPerHashLevel[1]) {
        return block_step_[0];
      }
      return ((block_index / kSTFSBlocksPerHashLevel[1]) * block_step_[1]) + blocks_per_hash_table_;
    }
    return block_step_[1];
  }

  /** Byte offset of a hash table's primary backing block; the secondary one follows it. */
  [[nodiscard]] u64 HashBlockOffset(u32 block_index, u32 level) const {
    return data_start_ + (static_cast<u64>(HashBlockNumber(block_index, level)) << 12);
  }

 private:
  u64 data_start_;
  u32 blocks_per_hash_table_;
  std::array<u32, 2> block_step_{};
};

}  // namespace rex::filesystem::detail
