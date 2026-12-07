/**
 * @file        filesystem/stfs_volume.h
 * @brief       A writable, transacted STFS volume inside a package file
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 *
 * @remarks     Implements the volume that the retail 17559 kernel's StfsCreateDevice and
 *              StfsControlDevice manage. Committed blocks are never overwritten: changed data
 *              moves to new blocks, and each changed hash table is written to its inactive
 *              backing block before its parent switches to it, so the last committed state stays
 *              readable until the next commit completes.
 */

#pragma once

#include <array>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <rex/filesystem/stfs.h>
#include <rex/filesystem/stfs_volume.h>
#include <rex/result.h>
#include <rex/types.h>

#include "stfs_layout.h"

namespace rex::filesystem::detail {

using rex::filesystem::STFSBacking;

/** One directory slot of the volume. */
struct STFSVolumeEntry {
  std::string name;              /**< Empty for a vacant slot. */
  bool directory = false;
  u16 parent = 0xFFFF;           /**< Slot of the parent directory, 0xFFFF for the root. */
  u32 length = 0;
  u16 create_date = 0, create_time = 0, modified_date = 0, modified_time = 0;
  std::vector<u32> blocks;       /**< Data block chain of a file. */
};

class STFSVolume {
 public:
  static constexpr u16 kRoot = 0xFFFF;
  /** Two hash levels address this many blocks; larger volumes are refused. */
  static constexpr u32 kMaxBlocks = kSTFSBlocksPerHashLevel[1];

  /**
   * Opens the volume a descriptor describes. An all-zero descriptor, which XAM passes while it
   * creates a package, opens an empty volume.
   *
   * @param header_size The package header size.
   * @param descriptor The volume descriptor from the package header.
   * @param read_only True for a read-only format volume, which refuses changes.
   * @param block_limit Most blocks the volume may grow to (the request capacity / 4 KB in
   *        retail), 0 for the two-level maximum. Growth past it fails with kDiskFull.
   */
  [[nodiscard]] static Result<std::unique_ptr<STFSVolume>> Open(
      std::shared_ptr<STFSBacking> backing, u64 header_size,
      const STFSVolumeDescriptor& descriptor, bool read_only, u32 block_limit = 0);

  [[nodiscard]] bool IsReadOnly() const { return read_only_; }
  [[nodiscard]] bool IsDirty() const { return dirty_; }
  /** Most blocks the volume may grow to. */
  [[nodiscard]] u32 GetBlockLimit() const { return block_limit_; }
  /** Blocks the working state uses or keeps for the committed state. */
  [[nodiscard]] u32 GetUsedBlocks() const;

  /** Slots in use, in slot order. */
  [[nodiscard]] std::vector<u16> List(u16 parent) const;
  [[nodiscard]] const STFSVolumeEntry* Get(u16 slot) const;
  /** Finds a child by name, ignoring ASCII case. */
  [[nodiscard]] Result<u16> Find(u16 parent, std::string_view name) const;

  [[nodiscard]] Result<u16> Create(u16 parent, std::string_view name, bool directory,
                                   u16 fat_date, u16 fat_time);
  [[nodiscard]] Result<void> Remove(u16 slot);
  [[nodiscard]] Result<void> Move(u16 slot, u16 new_parent, std::string_view name);
  [[nodiscard]] Result<void> SetTimes(u16 slot, u16 create_date, u16 create_time,
                                      u16 modified_date, u16 modified_time);

  [[nodiscard]] Result<size_t> Read(u16 slot, u64 offset, std::span<u8> buffer);
  [[nodiscard]] Result<size_t> Write(u16 slot, u64 offset, std::span<const u8> buffer);
  [[nodiscard]] Result<void> SetLength(u16 slot, u64 length);

  /**
   * Writes all changes: data and directory blocks, then hash tables bottom up, each changed table
   * to its inactive backing block. Blocks freed since the last commit become reusable after the
   * next Acknowledge.
   */
  [[nodiscard]] Result<void> Commit();

  /**
   * Records that the package header now holds the committed descriptor (retail
   * StfsControlDevice command 4, 800B0324): the blocks and table copies the state before the
   * commit used become reusable. Until then a commit keeps them intact, so the header's state
   * stays readable.
   */
  void Acknowledge();

  /** Drops uncommitted changes and returns to the last committed state. */
  [[nodiscard]] Result<void> Discard();

  /**
   * The volume descriptor of the committed state, built as retail StfsControlDevice command 3
   * builds it.
   */
  [[nodiscard]] STFSVolumeDescriptor GetDescriptor() const { return committed_descriptor_; }

 private:
  [[nodiscard]] STFSVolumeDescriptor BuildDescriptor() const;
  enum class BlockState : u8 { kFree, kFreePresent, kInUse };

  struct Table {
    STFSHashTable data{};
    bool secondary = false;  /**< The committed copy is in the secondary backing block. */
    bool committed = false;  /**< Present in the file at its active slot. */
    bool dirty = false;
    bool moved = false;      /**< Written to its other block since the last acknowledgement. */
  };

  STFSVolume(std::shared_ptr<STFSBacking> backing, u64 header_size, bool read_only);

  [[nodiscard]] Result<void> Load(const STFSVolumeDescriptor& descriptor);
  [[nodiscard]] Result<STFSHashTable> ReadTable(u32 block_index, u32 level, bool secondary);
  [[nodiscard]] u32 TopLevel(u32 total_blocks) const;
  /** Allocates a block; a data block also leaves room for the directory blocks of the commit. */
  [[nodiscard]] Result<u32> Allocate(bool directory = false);
  [[nodiscard]] u32 DirectoryReserve(size_t entries) const;
  [[nodiscard]] Result<void> Reserve(u32 blocks, size_t entries) const;
  void Release(u32 block);
  [[nodiscard]] Result<std::vector<u8>*> WritableBlock(u16 slot, size_t index);
  [[nodiscard]] Result<void> LoadBlock(u32 block, std::span<u8> out);
  [[nodiscard]] bool NameInUse(u16 parent, std::string_view name, u16 except) const;
  [[nodiscard]] Result<void> WriteDirectory();

  std::shared_ptr<STFSBacking> backing_;
  STFSLayout layout_;
  bool read_only_;
  u32 block_limit_ = kMaxBlocks;
  bool dirty_ = false;
  bool directory_index_bounds_valid_ = false;

  // Committed state, restored by Discard.
  bool root_secondary_ = false;
  std::array<u8, 0x14> top_hash_{};
  std::vector<BlockState> states_;
  std::vector<u32> next_;
  std::vector<STFSVolumeEntry> entries_;
  std::vector<u32> directory_blocks_;

  // Working state since the last commit.
  std::unordered_map<u32, std::vector<u8>> pending_;   /**< New contents of blocks. */
  std::unordered_set<u32> fresh_;                     /**< Blocks allocated since the commit. */
  std::unordered_set<u32> released_;                  /**< Blocks freed since the commit. */
  std::unordered_set<u32> retired_;  /**< Freed before the commit; the header may still use them. */
  std::unordered_map<u64, Table> tables_;             /**< Key: level << 32 | table index. */
  STFSVolumeDescriptor committed_descriptor_{};
};

}  // namespace rex::filesystem::detail
