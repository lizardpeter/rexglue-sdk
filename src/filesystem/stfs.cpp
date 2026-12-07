/**
 * @file        filesystem/stfs.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 *
 * @remarks     Derived from Xenia's xenia/vfs/devices/stfs_container_device.cc (Ben Vanik, 2020).
 */

#include "container_parse.h"

#include <algorithm>
#include <array>
#include <format>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <rex/string/text.h>

#include <rex/chrono.h>
#include <rex/logging/log_category.h>
#include <rex/filesystem/file_stat.h>
#include <rex/math.h>

namespace rex::filesystem::detail {

namespace {

constexpr u32 kEndOfChain = 0xFFFFFF;
constexpr u32 kEntriesPerDirectoryBlock = kSTFSBlockSize / sizeof(STFSDirectoryEntry);
constexpr u16 kRootDirectoryIndex = 0xFFFF;

class STFSReader {
 public:
  STFSReader(const XContentPackageHeader& header, std::span<const u8> file)
      : header_(header), file_(file) {
    const auto& descriptor = header_.metadata.volume_descriptor.stfs;
    blocks_per_hash_table_ = descriptor.flags.bits.read_only_format ? 1 : 2;
    block_step_[0] = kSTFSBlocksPerHashLevel[0] + blocks_per_hash_table_;
    block_step_[1] =
        kSTFSBlocksPerHashLevel[1] + ((kSTFSBlocksPerHashLevel[0] + 1) * blocks_per_hash_table_);
  }

  [[nodiscard]] u64 BlockToOffset(u64 block_index) const {
    u64 base = kSTFSBlocksPerHashLevel[0];
    u64 block = block_index;
    for (u32 level = 0; level < 3; ++level) {
      block += ((block_index + base) / base) * blocks_per_hash_table_;
      if (block_index < base) {
        break;
      }
      base *= kSTFSBlocksPerHashLevel[0];
    }
    return DataStart() + (block << 12);
  }

  [[nodiscard]] const STFSHashEntry* GetBlockHash(u32 block_index) {
    const auto& descriptor = header_.metadata.volume_descriptor.stfs;
    u32 secondary = descriptor.flags.bits.root_active_index ? kSTFSBlockSize : 0;
    const u64 offset_lv0 = HashBlockOffset(block_index, 0);
    if (!cache_.contains(offset_lv0)) {
      if (descriptor.flags.bits.read_only_format) {
        secondary = 0;
      } else if (descriptor.total_block_count > kSTFSBlocksPerHashLevel[0]) {
        const u64 offset_lv1 = HashBlockOffset(block_index, 1);
        if (!cache_.contains(offset_lv1)) {
          if (descriptor.total_block_count > kSTFSBlocksPerHashLevel[1]) {
            const u64 offset_lv2 = HashBlockOffset(block_index, 2);
            if (!cache_.contains(offset_lv2) && !Load(offset_lv2, offset_lv2 + secondary)) {
              return nullptr;
            }
            const u32 entry_index =
                (block_index / kSTFSBlocksPerHashLevel[1]) % kSTFSBlocksPerHashLevel[0];
            secondary = cache_[offset_lv2].entries[entry_index].IsLevelNActiveIndexSet()
                            ? kSTFSBlockSize
                            : 0;
          }
          if (!Load(offset_lv1, offset_lv1 + secondary)) {
            return nullptr;
          }
        }
        const u32 entry_index =
            (block_index / kSTFSBlocksPerHashLevel[0]) % kSTFSBlocksPerHashLevel[0];
        secondary =
            cache_[offset_lv1].entries[entry_index].IsLevelNActiveIndexSet() ? kSTFSBlockSize : 0;
      }
      if (!Load(offset_lv0, offset_lv0 + secondary)) {
        return nullptr;
      }
    }
    return &cache_[offset_lv0].entries[block_index % kSTFSBlocksPerHashLevel[0]];
  }

 private:
  [[nodiscard]] u64 DataStart() const {
    return RoundUpNonZero(static_cast<u64>(header_.header.header_size),
                          static_cast<u64>(kSTFSBlockSize));
  }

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

  [[nodiscard]] u64 HashBlockOffset(u32 block_index, u32 level) const {
    return DataStart() + (static_cast<u64>(HashBlockNumber(block_index, level)) << 12);
  }

  bool Load(u64 key, u64 offset) {
    auto table = ReadAt<STFSHashTable>(file_, offset);
    if (!table) {
      REXFS_FAIL(false, "STFS hash table at {:#x} is outside the package", offset);
    }
    cache_[key] = *table;
    return true;
  }

  const XContentPackageHeader& header_;
  std::span<const u8> file_;
  u32 blocks_per_hash_table_ = 1;
  std::array<u32, 2> block_step_{};
  std::unordered_map<u64, STFSHashTable> cache_;
};

void AppendExtent(ContainerNode& node, u64 offset, u64 length) {
  if (!node.extents.empty()) {
    ContainerExtent& last = node.extents.back();
    if (last.file == 0 && last.offset + last.length == offset) {
      last.length += length;
      return;
    }
  }
  node.extents.push_back({.file = 0, .offset = offset, .length = length});
}

}  // namespace

[[nodiscard]] Result<void> ParseSTFS(const XContentPackageHeader& header, std::span<const u8> file,
                                     std::vector<ContainerNode>& nodes, bool strict_snapshot) {
  STFSReader reader(header, file);
  const auto& descriptor = header.metadata.volume_descriptor.stfs;
  const u32 table_blocks = descriptor.file_table_block_count;
  u32 table_block = descriptor.GetFileTableBlockNumber();
  // Imported snapshots must not publish incomplete or cyclic trees. Bound
  // work by the physical snapshot size, not untrusted directory lengths.
  const u64 header_bytes=static_cast<u64>(header.header.header_size);
  const u64 max_blocks=file.size()/kSTFSBlockSize;
  std::unordered_set<u32> used_blocks;
  std::vector<u16> snapshot_parents{kRootDirectoryIndex};
  // Use the same ASCII case-insensitive key as the mounted namespace.
  using NameKey=string::StringKeyIgnoreCase;
  std::unordered_map<u32,std::unordered_set<NameKey,NameKey::Hash>> sibling_names;
  const u32 total_blocks=descriptor.total_block_count;
  const u32 free_blocks=descriptor.free_block_count;
  if (strict_snapshot && (!descriptor.IsValid() ||
      header_bytes<sizeof(XContentPackageHeader) || header_bytes>file.size() ||
      !total_blocks || total_blocks>kSTFSMaxBlocks || total_blocks>max_blocks ||
      free_blocks>total_blocks || !table_blocks || table_blocks>total_blocks))
    return Err(Corrupt("invalid STFS snapshot header or directory extent"));
  auto claim_block=[&](u32 block,u64 length) {
    return block<total_blocks && used_blocks.size()<max_blocks &&
           IsInBounds(file,reader.BlockToOffset(block),length) &&
           used_blocks.insert(block).second;
  };
  std::unordered_map<u32,u32> snapshot_slots;
  u32 tables_read = 0;
  for (u32 n = 0; n < table_blocks; ++n) {
    if (strict_snapshot && !claim_block(table_block,kSTFSBlockSize))
      return Err(Corrupt("invalid or repeated STFS directory block"));
    const u64 table_offset = reader.BlockToOffset(table_block);
    auto directory = ReadAt<STFSDirectoryBlock>(file, table_offset);
    if (!directory) {
      return Err(Corrupt(
          std::format("STFS directory block at {:#x} is outside the package", table_offset)));
    }
    ++tables_read;
    for (u32 m = 0; m < kEntriesPerDirectoryBlock; ++m) {
      const STFSDirectoryEntry& entry = directory->entries[m];
      if (strict_snapshot) {
        // The length field, not stale name bytes, marks a vacant slot.
        if (!entry.flags.name_length) continue;
      } else if (!entry.name[0]) {
        break;
      }
      const u16 directory_index = entry.directory_index;
      u32 parent = 0;
      if (!strict_snapshot && directory_index!=kRootDirectoryIndex) {
        parent=static_cast<u32>(directory_index)+1;
        if (parent >= nodes.size()) {
          return Err(Corrupt(std::format("STFS entry names parent {} of {} entries",
                                         directory_index, nodes.size() - 1)));
        }
      }
      ContainerNode node;
      node.info.name.assign(entry.name,
                            std::min<size_t>(entry.flags.name_length & 0x3F, sizeof(entry.name)));
      if (strict_snapshot) {
        // Reject unsafe names and non-directory parents before building the
        // provider tree. Bound recursion for imported untrusted packages.
        const auto& name=node.info.name;
        if (name.empty() || name=="." || name==".." ||
            name.find_first_of("\\\\/:")!=std::string::npos ||
            name.find('\0')!=std::string::npos ||
            (entry.flags.name_length & 0x3f)>sizeof(entry.name))
          return Err(Corrupt("invalid STFS snapshot entry"));
        snapshot_parents.push_back(directory_index);
      }
      node.parent = parent;
      node.info.size = entry.length;
      node.info.allocation_size =
          RoundUpNonZero(static_cast<u64>(entry.length), static_cast<u64>(kSTFSBlockSize));
      node.info.create_time = DecodeFATTimestamp(entry.create_date, entry.create_time);
      node.info.write_time = DecodeFATTimestamp(entry.modified_date, entry.modified_time);
      node.info.access_time = node.info.write_time;
      if (entry.flags.directory) {
        node.info.attributes = FileAttributes::kDirectory;
      } else {
        node.info.attributes = FileAttributes::kNormal | FileAttributes::kReadOnly;
        u32 block = entry.GetStartBlockNumber();
        u64 remaining = entry.length;
        if (strict_snapshot) {
          const u64 required=(remaining+kSTFSBlockSize-1)/kSTFSBlockSize;
          if (required>entry.GetValidDataBlocks() ||
              entry.GetValidDataBlocks()>entry.GetAllocatedDataBlocks() ||
              entry.GetAllocatedDataBlocks()>total_blocks)
            return Err(Corrupt("invalid STFS snapshot file block counts"));
        }
        u32 blocks = 0;
        while (remaining && block != kEndOfChain) {
          const u64 length = std::min(static_cast<u64>(kSTFSBlockSize), remaining);
          if (strict_snapshot && !claim_block(block,length))
            return Err(Corrupt("invalid or repeated STFS file block"));
          AppendExtent(node, reader.BlockToOffset(block), length);
          ++blocks;
          remaining -= length;
          const STFSHashEntry* hash = reader.GetBlockHash(block);
          if (!hash) {
            return Err(Corrupt(
                std::format("STFS hash of block {} of '{}' is missing", block, node.info.name)));
          }
          block = hash->GetLevel0NextBlock();
        }
        if (remaining) {
          if (strict_snapshot)return Err(Corrupt("incomplete STFS file chain"));
          REXFS_WARN("STFS file {} holds {} of {} bytes", node.info.name,
                     static_cast<u64>(entry.length) - remaining, static_cast<u32>(entry.length));
        }
        if (blocks != entry.GetAllocatedDataBlocks()) {
          REXFS_WARN("STFS file {} chains {} blocks, the entry lists {}", node.info.name, blocks,
                     entry.GetAllocatedDataBlocks());
        }
      }
      const auto index = static_cast<u32>(nodes.size());
      if (strict_snapshot) {
        const u32 slot=n*kEntriesPerDirectoryBlock+m;
        // 0xFFFF is reserved for root in the 16-bit parent field.
        if (slot>=kRootDirectoryIndex || !snapshot_slots.emplace(slot,index).second)
          return Err(Corrupt("STFS snapshot directory slot exceeds addressable range"));
      }
      nodes.push_back(std::move(node));
      if (!strict_snapshot) nodes[parent].children.push_back(index);
    }
    const STFSHashEntry* hash = reader.GetBlockHash(table_block);
    if (!hash) {
      return Err(Corrupt(std::format("STFS hash of directory block {} is missing", table_block)));
    }
    table_block = hash->GetLevel0NextBlock();
    if (table_block == kEndOfChain) {
      break;
    }
  }
  if (tables_read != table_blocks) {
    if (strict_snapshot)return Err(Corrupt("incomplete STFS directory chain"));
    REXFS_WARN("STFS read {} directory blocks, the header lists {}", tables_read, table_blocks);
  }
  if (strict_snapshot) {
    // Resolve physical slots only after all directory records are parsed.
    // Forward parent references are valid; missing slots, files as parents,
    // self-references and cycles must fail before publishing a provider.
    if (snapshot_parents.size()!=nodes.size())
      return Err(Corrupt("STFS snapshot parent census differs"));
    for (u32 i=1;i<nodes.size();++i) {
      const auto slot=snapshot_parents[i];
      u32 parent=0;
      if (slot!=kRootDirectoryIndex) {
        const auto found=snapshot_slots.find(slot);
        if (found==snapshot_slots.end())
          return Err(Corrupt("STFS snapshot parent slot is absent"));
        parent=found->second;
      }
      if (parent==i || !HasFlags(nodes[parent].info.attributes,FileAttributes::kDirectory))
        return Err(Corrupt("invalid STFS snapshot parent"));
      nodes[i].parent=parent;
      if (!sibling_names[parent].insert(NameKey::Create(nodes[i].info.name)).second)
        return Err(Corrupt("duplicate STFS snapshot sibling name"));
    }
    constexpr unsigned kUnknown=129,kVisiting=130,kMaxDepth=128;
    std::vector<unsigned> depths(nodes.size(),kUnknown);
    depths[0]=0;
    std::vector<u32> chain;
    for (u32 i=1;i<nodes.size();++i) {
      chain.clear();
      u32 cursor=i;
      while (depths[cursor]==kUnknown) {
        if (chain.size()>=kMaxDepth) return Err(Corrupt("STFS snapshot nesting too deep"));
        chain.push_back(cursor);
        depths[cursor]=kVisiting;
        cursor=nodes[cursor].parent;
      }
      if (depths[cursor]==kVisiting || depths[cursor]+chain.size()>kMaxDepth)
        return Err(Corrupt("STFS snapshot parent cycle or excessive nesting"));
      unsigned depth=depths[cursor];
      for (auto it=chain.rbegin();it!=chain.rend();++it) depths[*it]=++depth;
    }
    for (u32 i=1;i<nodes.size();++i) nodes[nodes[i].parent].children.push_back(i);
  }
  return Ok();
}

}  // namespace rex::filesystem::detail
