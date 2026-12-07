/**
 * @file        filesystem/stfs_volume.cpp
 * @brief       A writable, transacted STFS volume inside a package file
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "stfs_volume.h"

#include <algorithm>
#include <cstring>
#include <format>

#include <rex/filesystem/file_system_error.h>

#include "excrypt.h"

namespace rex::filesystem::detail {

namespace {

constexpr u32 kEndOfChain = 0xFFFFFF;
constexpr u32 kBlock = kSTFSBlockSize;
constexpr u32 kPerTable = kSTFSBlocksPerHashLevel[0];
constexpr u32 kEntriesPerBlock = kBlock / sizeof(STFSDirectoryEntry);
constexpr size_t kMaxNameLength = sizeof(STFSDirectoryEntry::name);

std::array<u8, 0x14> Sha1(std::span<const u8> data) {
  std::array<u8, 0x14> digest{};
  ExCryptSha(data.data(), static_cast<u32>(data.size()), nullptr, 0, nullptr, 0, digest.data(),
             static_cast<u32>(digest.size()));
  return digest;
}

u64 TableKey(u32 level, u32 index) { return (static_cast<u64>(level) << 32) | index; }

char Lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

bool SameName(std::string_view a, std::string_view b) {
  return a.size() == b.size() &&
         std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) { return Lower(x) == Lower(y); });
}

rex::Error Fail(FileSystemError code, std::string message) {
  return BuildError(code, std::move(message));
}

}  // namespace

STFSVolume::STFSVolume(std::shared_ptr<STFSBacking> backing, u64 header_size, bool read_only)
    : backing_(std::move(backing)), layout_(header_size, read_only), read_only_(read_only) {}

Result<std::unique_ptr<STFSVolume>> STFSVolume::Open(std::shared_ptr<STFSBacking> backing,
                                                     u64 header_size,
                                                     const STFSVolumeDescriptor& descriptor,
                                                     bool read_only, u32 block_limit) {
  if (!backing) return std::unexpected(Fail(FileSystemError::kIO, "STFS volume without a package file"));
  if (header_size < sizeof(XContentPackageHeader))
    return std::unexpected(Fail(FileSystemError::kCorrupt, "STFS package header is too short"));
  std::unique_ptr<STFSVolume> volume(new STFSVolume(std::move(backing), header_size, read_only));
  if (block_limit) volume->block_limit_ = std::min(block_limit, kMaxBlocks);
  REX_TRY_VOID(volume->Load(descriptor));
  return volume;
}

u32 STFSVolume::TopLevel(u32 total_blocks) const { return total_blocks > kPerTable ? 1 : 0; }

Result<STFSHashTable> STFSVolume::ReadTable(u32 block_index, u32 level, bool secondary) {
  STFSHashTable table{};
  const u64 offset = layout_.HashBlockOffset(block_index, level) + (secondary ? kBlock : 0);
  REX_TRY_VOID(backing_->ReadAt(offset, {reinterpret_cast<u8*>(&table), sizeof(table)}));
  return table;
}

Result<void> STFSVolume::Load(const STFSVolumeDescriptor& descriptor) {
  pending_.clear();
  fresh_.clear();
  released_.clear();
  retired_.clear();
  tables_.clear();
  entries_.clear();
  directory_blocks_.clear();
  dirty_ = false;

  const u32 total = descriptor.total_block_count;
  if (total > kMaxBlocks)
    return std::unexpected(Fail(FileSystemError::kUnsupported,
                    std::format("STFS volume of {} blocks exceeds two hash levels", total)));
  root_secondary_ = !read_only_ && descriptor.flags.bits.root_active_index;
  directory_index_bounds_valid_ = read_only_ && descriptor.flags.bits.directory_index_bounds_valid;
  std::memcpy(top_hash_.data(), descriptor.top_hash_table_hash, top_hash_.size());
  states_.assign(total, BlockState::kFree);
  next_.assign(total, kEndOfChain);

  if (total) {
    const u32 table_count = (total + kPerTable - 1) / kPerTable;
    STFSHashTable level1{};
    if (TopLevel(total) == 1) {
      REX_TRY(level1, ReadTable(0, 1, root_secondary_));
      if (Sha1({reinterpret_cast<const u8*>(&level1), sizeof(level1)}) != top_hash_)
        return std::unexpected(Fail(FileSystemError::kCorrupt, "STFS top hash table does not match its hash"));
      tables_[TableKey(1, 0)] = {.data = level1, .secondary = root_secondary_, .committed = true};
    }
    for (u32 t = 0; t < table_count; ++t) {
      const bool secondary =
          !read_only_ && (TopLevel(total) == 0 ? root_secondary_
                                                : level1.entries[t].IsLevelNActiveIndexSet());
      REX_TRY(auto table, ReadTable(t * kPerTable, 0, secondary));
      const auto digest = Sha1({reinterpret_cast<const u8*>(&table), sizeof(table)});
      const bool ok = TopLevel(total) == 0
                          ? digest == top_hash_
                          : std::equal(digest.begin(), digest.end(), level1.entries[t].sha1);
      if (!ok) return std::unexpected(Fail(FileSystemError::kCorrupt, "STFS hash table does not match its hash"));
      tables_[TableKey(0, t)] = {.data = table, .secondary = secondary, .committed = true};
      for (u32 i = 0; i < kPerTable && t * kPerTable + i < total; ++i) {
        const STFSHashEntry& entry = table.entries[i];
        const u32 block = t * kPerTable + i;
        switch (entry.GetLevel0AllocationState()) {
          case STFSHashState::kInUse:
            states_[block] = BlockState::kInUse;
            break;
          case STFSHashState::kFreePresent:
            states_[block] = BlockState::kFreePresent;
            break;
          default:
            states_[block] = BlockState::kFree;
            break;
        }
        next_[block] = entry.GetLevel0NextBlock();
      }
    }
  }

  // Walk a chain of in-use blocks, refusing cycles and blocks outside the volume.
  std::vector<bool> claimed(total, false);
  auto chain = [&](u32 start, u32 count, std::vector<u32>& out) -> Result<void> {
    u32 block = start;
    for (u32 n = 0; n < count; ++n) {
      if (block >= total || claimed[block] || states_[block] != BlockState::kInUse)
        return std::unexpected(Fail(FileSystemError::kCorrupt, "invalid STFS block chain"));
      claimed[block] = true;
      out.push_back(block);
      block = next_[block];
    }
    return Ok();
  };

  REX_TRY_VOID(chain(descriptor.GetFileTableBlockNumber(), descriptor.file_table_block_count,
                     directory_blocks_));
  for (u32 d = 0; d < directory_blocks_.size(); ++d) {
    STFSDirectoryBlock block{};
    REX_TRY_VOID(backing_->ReadAt(layout_.BlockToOffset(directory_blocks_[d]),
                                  {reinterpret_cast<u8*>(&block), sizeof(block)}));
    for (u32 m = 0; m < kEntriesPerBlock; ++m) {
      const STFSDirectoryEntry& raw = block.entries[m];
      STFSVolumeEntry entry;
      const u32 name_length = raw.flags.name_length;
      if (name_length) {
        if (name_length > kMaxNameLength)
          return std::unexpected(Fail(FileSystemError::kCorrupt, "invalid STFS entry name length"));
        entry.name.assign(raw.name, name_length);
        entry.directory = raw.flags.directory;
        entry.parent = raw.directory_index;
        entry.length = raw.length;
        entry.create_date = raw.create_date;
        entry.create_time = raw.create_time;
        entry.modified_date = raw.modified_date;
        entry.modified_time = raw.modified_time;
        if (!entry.directory) {
          const u32 needed = (entry.length + kBlock - 1) / kBlock;
          if (raw.GetAllocatedDataBlocks() < needed)
            return std::unexpected(Fail(FileSystemError::kCorrupt, "STFS file shorter than its length"));
          REX_TRY_VOID(chain(raw.GetStartBlockNumber(), needed, entry.blocks));
        }
      }
      entries_.push_back(std::move(entry));
    }
  }
  // Trailing vacant slots carry no information.
  while (!entries_.empty() && entries_.back().name.empty()) entries_.pop_back();
  for (u32 s = 0; s < entries_.size(); ++s) {
    const auto& e = entries_[s];
    if (e.name.empty() || e.parent == kRoot) continue;
    if (e.parent >= entries_.size() || entries_[e.parent].name.empty() ||
        !entries_[e.parent].directory || e.parent == s)
      return std::unexpected(Fail(FileSystemError::kCorrupt, "invalid STFS parent slot"));
  }
  committed_descriptor_ = BuildDescriptor();
  return Ok();
}

std::vector<u16> STFSVolume::List(u16 parent) const {
  std::vector<u16> out;
  for (u32 s = 0; s < entries_.size(); ++s)
    if (!entries_[s].name.empty() && entries_[s].parent == parent) out.push_back(static_cast<u16>(s));
  return out;
}

const STFSVolumeEntry* STFSVolume::Get(u16 slot) const {
  if (slot >= entries_.size() || entries_[slot].name.empty()) return nullptr;
  return &entries_[slot];
}

Result<u16> STFSVolume::Find(u16 parent, std::string_view name) const {
  for (u32 s = 0; s < entries_.size(); ++s)
    if (!entries_[s].name.empty() && entries_[s].parent == parent && SameName(entries_[s].name, name))
      return static_cast<u16>(s);
  return std::unexpected(Fail(FileSystemError::kNotFound, "no such STFS entry"));
}

bool STFSVolume::NameInUse(u16 parent, std::string_view name, u16 except) const {
  auto found = Find(parent, name);
  return found && *found != except;
}

Result<u16> STFSVolume::Create(u16 parent, std::string_view name, bool directory, u16 fat_date,
                               u16 fat_time) {
  if (read_only_) return std::unexpected(Fail(FileSystemError::kAccessDenied, "read-only STFS volume"));
  if (name.empty() || name.size() > kMaxNameLength || name == "." || name == ".." ||
      name.find_first_of("\\/:") != std::string_view::npos ||
      name.find('\0') != std::string_view::npos)
    return std::unexpected(Fail(FileSystemError::kInvalidPath, "invalid STFS entry name"));
  if (parent != kRoot && (!Get(parent) || !entries_[parent].directory))
    return std::unexpected(Fail(FileSystemError::kPathNotFound, "STFS parent is not a directory"));
  if (NameInUse(parent, name, kRoot))
    return std::unexpected(Fail(FileSystemError::kExists, "STFS entry exists"));
  u32 slot = 0;
  while (slot < entries_.size() && !entries_[slot].name.empty()) ++slot;
  if (slot >= kRoot) return std::unexpected(Fail(FileSystemError::kIO, "STFS directory is full"));
  REX_TRY_VOID(Reserve(0, std::max<size_t>(entries_.size(), slot + 1)));
  if (slot == entries_.size()) entries_.emplace_back();
  STFSVolumeEntry& entry = entries_[slot];
  entry = {};
  entry.name.assign(name);
  entry.directory = directory;
  entry.parent = parent;
  entry.create_date = entry.modified_date = fat_date;
  entry.create_time = entry.modified_time = fat_time;
  dirty_ = true;
  return static_cast<u16>(slot);
}

Result<void> STFSVolume::Remove(u16 slot) {
  if (read_only_) return std::unexpected(Fail(FileSystemError::kAccessDenied, "read-only STFS volume"));
  if (!Get(slot)) return std::unexpected(Fail(FileSystemError::kNotFound, "no such STFS entry"));
  if (entries_[slot].directory && !List(slot).empty())
    return std::unexpected(Fail(FileSystemError::kExists, "STFS directory is not empty"));
  for (u32 block : entries_[slot].blocks) Release(block);
  entries_[slot] = {};
  while (!entries_.empty() && entries_.back().name.empty()) entries_.pop_back();
  dirty_ = true;
  return Ok();
}

Result<void> STFSVolume::Move(u16 slot, u16 new_parent, std::string_view name) {
  if (read_only_) return std::unexpected(Fail(FileSystemError::kAccessDenied, "read-only STFS volume"));
  if (!Get(slot)) return std::unexpected(Fail(FileSystemError::kNotFound, "no such STFS entry"));
  if (name.empty() || name.size() > kMaxNameLength ||
      name.find_first_of("\\/:") != std::string_view::npos)
    return std::unexpected(Fail(FileSystemError::kInvalidPath, "invalid STFS entry name"));
  if (new_parent != kRoot && (!Get(new_parent) || !entries_[new_parent].directory))
    return std::unexpected(Fail(FileSystemError::kPathNotFound, "STFS parent is not a directory"));
  // A directory cannot move under itself.
  for (u16 p = new_parent; p != kRoot; p = entries_[p].parent)
    if (p == slot) return std::unexpected(Fail(FileSystemError::kInvalidPath, "STFS move into itself"));
  if (NameInUse(new_parent, name, slot))
    return std::unexpected(Fail(FileSystemError::kExists, "STFS entry exists"));
  entries_[slot].parent = new_parent;
  entries_[slot].name.assign(name);
  dirty_ = true;
  return Ok();
}

Result<void> STFSVolume::SetTimes(u16 slot, u16 create_date, u16 create_time, u16 modified_date,
                                  u16 modified_time) {
  if (read_only_) return std::unexpected(Fail(FileSystemError::kAccessDenied, "read-only STFS volume"));
  if (!Get(slot)) return std::unexpected(Fail(FileSystemError::kNotFound, "no such STFS entry"));
  auto& e = entries_[slot];
  e.create_date = create_date;
  e.create_time = create_time;
  e.modified_date = modified_date;
  e.modified_time = modified_time;
  dirty_ = true;
  return Ok();
}

u32 STFSVolume::GetUsedBlocks() const {
  u32 used = 0;
  for (u32 b = 0; b < states_.size(); ++b)
    used += states_[b] == BlockState::kInUse || released_.contains(b) || retired_.contains(b);
  return used;
}

u32 STFSVolume::DirectoryReserve(size_t entries) const {
  // The next commit writes every directory block to a block allocated since the last commit.
  const size_t needed = (entries + kEntriesPerBlock - 1) / kEntriesPerBlock;
  u32 reserve = 0;
  for (u32 block : directory_blocks_) reserve += !fresh_.contains(block);
  if (needed > directory_blocks_.size()) reserve += static_cast<u32>(needed - directory_blocks_.size());
  return reserve;
}

Result<void> STFSVolume::Reserve(u32 blocks, size_t entries) const {
  if (u64{GetUsedBlocks()} + blocks + DirectoryReserve(entries) > block_limit_)
    return std::unexpected(Fail(FileSystemError::kDiskFull, "STFS volume is at its block limit"));
  return Ok();
}

Result<u32> STFSVolume::Allocate(bool directory) {
  // Data never takes the blocks the next commit needs for the directory.
  if (!directory) REX_TRY_VOID(Reserve(1, entries_.size()));
  // Reuse only blocks no committed state refers to.
  for (u32 b = 0; b < states_.size(); ++b) {
    if (states_[b] != BlockState::kInUse && !released_.contains(b) && !retired_.contains(b)) {
      states_[b] = BlockState::kInUse;
      fresh_.insert(b);
      pending_[b].assign(kBlock, 0);
      return b;
    }
  }
  if (states_.size() >= block_limit_)
    return std::unexpected(Fail(FileSystemError::kDiskFull, "STFS volume is at its block limit"));
  const auto block = static_cast<u32>(states_.size());
  states_.push_back(BlockState::kInUse);
  next_.push_back(kEndOfChain);
  fresh_.insert(block);
  pending_[block].assign(kBlock, 0);
  return block;
}

void STFSVolume::Release(u32 block) {
  states_[block] = BlockState::kFreePresent;
  next_[block] = kEndOfChain;
  pending_.erase(block);
  if (fresh_.erase(block) == 0) released_.insert(block);
}

Result<void> STFSVolume::LoadBlock(u32 block, std::span<u8> out) {
  if (auto it = pending_.find(block); it != pending_.end()) {
    std::memcpy(out.data(), it->second.data(), kBlock);
    return Ok();
  }
  return backing_->ReadAt(layout_.BlockToOffset(block), out.first(kBlock));
}

Result<std::vector<u8>*> STFSVolume::WritableBlock(u16 slot, size_t index) {
  u32& block = entries_[slot].blocks[index];
  if (fresh_.contains(block)) return &pending_[block];
  // Copy on write: the committed block stays intact until the next commit.
  std::vector<u8> contents(kBlock);
  REX_TRY_VOID(LoadBlock(block, contents));
  REX_TRY(const u32 moved, Allocate());
  pending_[moved] = std::move(contents);
  Release(block);
  block = moved;
  return &pending_[moved];
}

Result<size_t> STFSVolume::Read(u16 slot, u64 offset, std::span<u8> buffer) {
  const auto* entry = Get(slot);
  if (!entry || entry->directory) return std::unexpected(Fail(FileSystemError::kNotFound, "no such STFS file"));
  if (offset >= entry->length) return size_t{0};
  const u64 end = std::min<u64>(entry->length, offset + buffer.size());
  std::vector<u8> block(kBlock);
  size_t done = 0;
  for (u64 at = offset; at < end;) {
    const auto index = static_cast<size_t>(at / kBlock);
    const u64 within = at % kBlock;
    const u64 count = std::min<u64>(kBlock - within, end - at);
    REX_TRY_VOID(LoadBlock(entry->blocks[index], block));
    std::memcpy(buffer.data() + done, block.data() + within, count);
    done += count;
    at += count;
  }
  return done;
}

Result<void> STFSVolume::SetLength(u16 slot, u64 length) {
  if (read_only_) return std::unexpected(Fail(FileSystemError::kAccessDenied, "read-only STFS volume"));
  if (!Get(slot) || entries_[slot].directory)
    return std::unexpected(Fail(FileSystemError::kNotFound, "no such STFS file"));
  if (length > 0xFFFFFFFFull) return std::unexpected(Fail(FileSystemError::kUnsupported, "STFS file too long"));
  auto& entry = entries_[slot];
  const size_t old_blocks = entry.blocks.size();
  const auto new_blocks = static_cast<size_t>((length + kBlock - 1) / kBlock);
  // Bytes past the old end must read as zero once the file grows over them.
  if (length > entry.length && old_blocks && entry.length % kBlock) {
    REX_TRY(auto* tail, WritableBlock(slot, old_blocks - 1));
    std::fill(tail->begin() + static_cast<std::ptrdiff_t>(entry.length % kBlock), tail->end(), 0);
  }
  while (entry.blocks.size() > new_blocks) {
    Release(entry.blocks.back());
    entry.blocks.pop_back();
  }
  while (entry.blocks.size() < new_blocks) {
    REX_TRY(const u32 block, Allocate());
    entries_[slot].blocks.push_back(block);
  }
  entries_[slot].length = static_cast<u32>(length);
  dirty_ = true;
  return Ok();
}

Result<size_t> STFSVolume::Write(u16 slot, u64 offset, std::span<const u8> buffer) {
  if (read_only_) return std::unexpected(Fail(FileSystemError::kAccessDenied, "read-only STFS volume"));
  if (!Get(slot) || entries_[slot].directory)
    return std::unexpected(Fail(FileSystemError::kNotFound, "no such STFS file"));
  if (buffer.empty()) return size_t{0};
  const u64 end = offset + buffer.size();
  if (end > entries_[slot].length) REX_TRY_VOID(SetLength(slot, end));
  size_t done = 0;
  for (u64 at = offset; at < end;) {
    const auto index = static_cast<size_t>(at / kBlock);
    const u64 within = at % kBlock;
    const u64 count = std::min<u64>(kBlock - within, end - at);
    REX_TRY(auto* block, WritableBlock(slot, index));
    std::memcpy(block->data() + within, buffer.data() + done, count);
    done += count;
    at += count;
  }
  dirty_ = true;
  return done;
}

Result<void> STFSVolume::WriteDirectory() {
  const auto needed = static_cast<size_t>((entries_.size() + kEntriesPerBlock - 1) / kEntriesPerBlock);
  // Directory blocks are kept once allocated, as the retail driver keeps them.
  while (directory_blocks_.size() < needed) {
    REX_TRY(const u32 block, Allocate(true));
    directory_blocks_.push_back(block);
  }
  for (size_t d = 0; d < directory_blocks_.size(); ++d) {
    u32& block = directory_blocks_[d];
    if (!fresh_.contains(block)) {
      REX_TRY(const u32 moved, Allocate(true));
      Release(block);
      block = moved;
    }
    STFSDirectoryBlock out{};
    for (u32 m = 0; m < kEntriesPerBlock; ++m) {
      const size_t slot = d * kEntriesPerBlock + m;
      if (slot >= entries_.size() || entries_[slot].name.empty()) continue;
      const auto& e = entries_[slot];
      STFSDirectoryEntry& raw = out.entries[m];
      std::memcpy(raw.name, e.name.data(), e.name.size());
      raw.flags.name_length = static_cast<u8>(e.name.size());
      raw.flags.directory = e.directory;
      bool contiguous = !e.blocks.empty();
      for (size_t i = 1; i < e.blocks.size(); ++i)
        contiguous = contiguous && e.blocks[i] == e.blocks[i - 1] + 1;
      raw.flags.contiguous = !e.directory && contiguous;
      const auto count = static_cast<u32>(e.blocks.size());
      raw.SetValidDataBlocks(count);
      raw.SetAllocatedDataBlocks(count);
      raw.SetStartBlockNumber(e.blocks.empty() ? 0 : e.blocks.front());
      raw.directory_index = e.parent;
      raw.length = e.length;
      raw.create_date = e.create_date;
      raw.create_time = e.create_time;
      raw.modified_date = e.modified_date;
      raw.modified_time = e.modified_time;
    }
    std::memcpy(pending_[block].data(), &out, sizeof(out));
  }
  return Ok();
}

Result<void> STFSVolume::Commit() {
  if (read_only_) return std::unexpected(Fail(FileSystemError::kAccessDenied, "read-only STFS volume"));
  if (!dirty_) return Ok();
  REX_TRY_VOID(WriteDirectory());

  // Chains: every file and the directory link their blocks through the level 0 entries.
  auto link = [&](const std::vector<u32>& blocks) {
    for (size_t i = 0; i < blocks.size(); ++i)
      next_[blocks[i]] = i + 1 < blocks.size() ? blocks[i + 1] : kEndOfChain;
  };
  link(directory_blocks_);
  for (const auto& e : entries_)
    if (!e.name.empty() && !e.directory) link(e.blocks);

  // Data first, so a table never names contents that are not on disk.
  for (const auto& [block, contents] : pending_)
    REX_TRY_VOID(backing_->WriteAt(layout_.BlockToOffset(block), contents));

  const auto total = static_cast<u32>(states_.size());
  const u32 table_count = (total + kPerTable - 1) / kPerTable;
  const u32 top_level = TopLevel(total);
  std::vector<u8> block(kBlock);
  u64 file_end = layout_.DataStart();
  auto note_end = [&](u64 end) { file_end = std::max(file_end, end); };
  if (total) note_end(layout_.BlockToOffset(total - 1) + kBlock);

  auto write_table = [&](u32 level, u32 index, const STFSHashTable& data) -> Result<Table*> {
    Table& table = tables_[TableKey(level, index)];
    const u32 first_block = level == 0 ? index * kPerTable : 0;
    const u64 offset = layout_.HashBlockOffset(first_block, level);
    note_end(offset + 2ull * kBlock);
    if (table.committed && std::memcmp(&table.data, &data, sizeof(data)) == 0) return &table;
    // A table the durable descriptor reaches moves to its other backing block, once until the
    // next acknowledgement; after that move, or for a new table, its block holds nothing durable.
    const bool secondary = table.committed && !table.moved ? !table.secondary : table.secondary;
    table.moved = true;
    REX_TRY_VOID(backing_->WriteAt(offset + (secondary ? kBlock : 0),
                                   {reinterpret_cast<const u8*>(&data), sizeof(data)}));
    table.data = data;
    table.secondary = secondary;
    table.dirty = true;
    return &table;
  };

  std::vector<u32> free_per_table(table_count, 0);
  std::vector<Table*> level0(table_count, nullptr);
  for (u32 t = 0; t < table_count; ++t) {
    STFSHashTable data{};
    u32 present = 0;
    const Table* old = tables_.contains(TableKey(0, t)) ? &tables_[TableKey(0, t)] : nullptr;
    for (u32 i = 0; i < kPerTable && t * kPerTable + i < total; ++i) {
      const u32 b = t * kPerTable + i;
      STFSHashEntry& entry = data.entries[i];
      ++present;
      if (states_[b] == BlockState::kInUse) {
        if (pending_.contains(b) || !old) {
          REX_TRY_VOID(LoadBlock(b, block));
          const auto digest = Sha1(block);
          std::memcpy(entry.sha1, digest.data(), digest.size());
        } else {
          std::memcpy(entry.sha1, old->data.entries[i].sha1, sizeof(entry.sha1));
        }
        entry.SetLevel0AllocationState(STFSHashState::kInUse);
        entry.SetLevel0NextBlock(next_[b]);
      } else {
        entry.SetLevel0AllocationState(STFSHashState::kFreePresent);
        entry.SetLevel0NextBlock(kEndOfChain);
        ++free_per_table[t];
      }
    }
    data.block_count = present;
    REX_TRY(level0[t], write_table(0, t, data));
  }

  const Table* top = nullptr;
  if (top_level == 1) {
    STFSHashTable data{};
    for (u32 t = 0; t < table_count; ++t) {
      STFSHashEntry& entry = data.entries[t];
      const auto digest = Sha1({reinterpret_cast<const u8*>(&level0[t]->data), sizeof(STFSHashTable)});
      std::memcpy(entry.sha1, digest.data(), digest.size());
      entry.SetLevelNActiveIndex(level0[t]->secondary);
      entry.SetLevelNNumBlocksFree(free_per_table[t]);
    }
    data.block_count = total;
    REX_TRY(top, write_table(1, 0, data));
  } else if (table_count) {
    top = level0[0];
  }

  if (file_end > layout_.DataStart()) {
    REX_TRY(const u64 size, backing_->GetSize());
    if (size < file_end) {
      std::vector<u8> zero(kBlock, 0);
      REX_TRY_VOID(backing_->WriteAt(file_end - kBlock, zero));
    }
  }
  REX_TRY_VOID(backing_->Flush());

  if (top) {
    root_secondary_ = top->secondary;
    top_hash_ = Sha1({reinterpret_cast<const u8*>(&top->data), sizeof(STFSHashTable)});
  } else {
    root_secondary_ = false;
    top_hash_ = {};
  }
  for (auto& [key, table] : tables_) {
    table.committed = true;
    table.dirty = false;
  }
  pending_.clear();
  fresh_.clear();
  // The header still names the previous state until StfsControlDevice command 4.
  retired_.insert(released_.begin(), released_.end());
  released_.clear();
  dirty_ = false;
  committed_descriptor_ = BuildDescriptor();
  return Ok();
}

void STFSVolume::Acknowledge() {
  retired_.clear();
  for (auto& [key, table] : tables_) table.moved = false;
}

Result<void> STFSVolume::Discard() {
  const STFSVolumeDescriptor committed = committed_descriptor_;
  return Load(committed);
}

STFSVolumeDescriptor STFSVolume::BuildDescriptor() const {
  // Field for field as retail StfsControlDevice command 3 (800B0150) fills it.
  STFSVolumeDescriptor d{};
  d.descriptor_length = sizeof(STFSVolumeDescriptor);
  d.flags.bits.read_only_format = read_only_;
  d.flags.bits.root_active_index = root_secondary_;
  size_t used = 0;
  for (size_t s = 0; s < entries_.size(); ++s)
    if (!entries_[s].name.empty()) used = s / kEntriesPerBlock + 1;
  d.flags.bits.directory_overallocated = used < directory_blocks_.size();
  d.flags.bits.directory_index_bounds_valid = directory_index_bounds_valid_;
  d.file_table_block_count = static_cast<u16>(directory_blocks_.size());
  d.SetFileTableBlockNumber(directory_blocks_.empty() ? 0 : directory_blocks_.front());
  std::memcpy(d.top_hash_table_hash, top_hash_.data(), top_hash_.size());
  d.total_block_count = static_cast<u32>(states_.size());
  u32 free_blocks = 0;
  for (auto state : states_) free_blocks += state != BlockState::kInUse;
  d.free_block_count = free_blocks;
  return d;
}

}  // namespace rex::filesystem::detail
