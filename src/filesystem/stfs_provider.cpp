/**
 * @file        filesystem/stfs_provider.cpp
 * @brief       Mount of a writable STFS volume
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "filesystem/stfs_provider.h"

#include <format>
#include <mutex>
#include <vector>

#include <rex/chrono.h>
#include <rex/filesystem/file_system_error.h>
#include <rex/math.h>
#include <rex/string/path.h>

namespace rex::filesystem {

namespace {

using detail::STFSVolume;

constexpr u32 kSectorsPerBlock = kSTFSBlockSize / kBytesPerSector;
constexpr u32 kMaxNameLength = sizeof(STFSDirectoryEntry::name);

rex::Error Stale() {
  return BuildError(FileSystemError::kIO, "the STFS volume returned to its committed state");
}

class STFSNode final : public Node {
 public:
  STFSNode(STFSVolumeProvider& provider, Node* parent, std::string path, u16 slot)
      : Node(provider, parent, std::move(path)), slot_(slot), generation_(provider.GetGeneration()) {
    if (!parent) info_.attributes = FileAttributes::kDirectory;
  }

  /** Builds the node of a volume entry, with its descendants. */
  static std::unique_ptr<STFSNode> Make(STFSVolumeProvider& provider, STFSNode& parent, u16 slot) {
    const auto* entry = provider.GetVolumeState().Get(slot);
    auto node = std::make_unique<STFSNode>(
        provider, &parent, string::utf8_join_guest_paths(parent.GetPath(), entry->name), slot);
    node->Load();
    return node;
  }

  void Populate() {
    auto& provider = Provider();
    for (u16 child : provider.GetVolumeState().List(slot_)) {
      auto* added = static_cast<STFSNode*>(AddChild(Make(provider, *this, child)));
      if (added->IsDirectory()) added->Populate();
    }
  }

  /** Reads name-independent information from the volume entry. Callers hold the mutex. */
  void Load() {
    const auto* entry = Provider().GetVolumeState().Get(slot_);
    if (!entry) return;
    info_.create_time = DecodeFATTimestamp(entry->create_date, entry->create_time);
    info_.write_time = DecodeFATTimestamp(entry->modified_date, entry->modified_time);
    info_.access_time = info_.write_time;
    if (entry->directory) {
      info_.attributes = FileAttributes::kDirectory;
      info_.size = info_.allocation_size = 0;
      return;
    }
    info_.attributes = FileAttributes::kNormal;
    if (IsReadOnly()) info_.attributes |= FileAttributes::kReadOnly;
    info_.size = entry->length;
    info_.allocation_size = static_cast<u64>(entry->blocks.size()) * kSTFSBlockSize;
  }

  /** Returns the slot, or an error once the volume left the state this node was built from. */
  [[nodiscard]] Result<u16> Slot() const {
    if (generation_ != Provider().GetGeneration()) return Err<u16>(Stale());
    return slot_;
  }

  /** Follows the provider to a rebuilt tree; only the root, whose slot never changes. */
  void Rebind() { generation_ = Provider().GetGeneration(); }

  [[nodiscard]] STFSVolumeProvider& Provider() const {
    return static_cast<STFSVolumeProvider&>(GetProvider());
  }

  [[nodiscard]] Result<std::unique_ptr<NodeStream>> Open(Access access) override;

  [[nodiscard]] Result<void> Truncate() override {
    std::lock_guard lock(GetProvider().GetMutex());
    if (IsReadOnly() || IsDirectory())
      return Err(BuildError(FileSystemError::kAccessDenied,
                            std::format("cannot truncate '{}'", info_.absolute_path)));
    REX_TRY(const u16 slot, Slot());
    REX_TRY_VOID(Provider().GetVolumeState().SetLength(slot, 0));
    Load();
    return Ok();
  }

  void Refresh() override {
    std::lock_guard lock(GetProvider().GetMutex());
    if (Slot()) Load();
  }

  [[nodiscard]] Result<void> SetAttributes(FileAttributes) override {
    // STFS directory entries carry no attribute bits; retail StfsSetBasicInformation keeps only
    // the times.
    if (IsReadOnly())
      return Err(BuildError(FileSystemError::kAccessDenied,
                            std::format("'{}' is on a read only mount", info_.absolute_path)));
    return Ok();
  }

  [[nodiscard]] Result<void> SetTimes(const FileTimes& times) override {
    std::lock_guard lock(GetProvider().GetMutex());
    if (IsReadOnly())
      return Err(BuildError(FileSystemError::kAccessDenied,
                            std::format("'{}' is on a read only mount", info_.absolute_path)));
    if (!GetParent()) return Ok();
    REX_TRY(const u16 slot, Slot());
    const auto* entry = Provider().GetVolumeState().Get(slot);
    u32 created = u32{entry->create_date} << 16 | entry->create_time;
    u32 modified = u32{entry->modified_date} << 16 | entry->modified_time;
    if (times.create) created = EncodeFATTimestamp(*times.create);
    if (times.write) modified = EncodeFATTimestamp(*times.write);
    REX_TRY_VOID(Provider().GetVolumeState().SetTimes(
        slot, static_cast<u16>(created >> 16), static_cast<u16>(created),
        static_cast<u16>(modified >> 16), static_cast<u16>(modified)));
    Load();
    return Ok();
  }

 protected:
  [[nodiscard]] Result<std::unique_ptr<Node>> CreateChildBacking(
      std::string_view name, FileAttributes attributes) override {
    REX_TRY(const u16 slot, Slot());
    const u32 now = EncodeFATTimestamp(Clock::QueryGuestSystemTime());
    REX_TRY(const u16 child,
            Provider().GetVolumeState().Create(
                slot, name, HasFlags(attributes, FileAttributes::kDirectory),
                static_cast<u16>(now >> 16), static_cast<u16>(now)));
    return std::unique_ptr<Node>(Make(Provider(), *this, child));
  }

  [[nodiscard]] Result<void> DeleteChildBacking(Node& child) override {
    REX_TRY(const u16 slot, static_cast<STFSNode&>(child).Slot());
    return Provider().GetVolumeState().Remove(slot);
  }

  [[nodiscard]] Result<void> MoveBacking(Node& new_parent, std::string_view name,
                                         bool replace_existing) override {
    REX_TRY(const u16 slot, Slot());
    REX_TRY(const u16 parent, static_cast<STFSNode&>(new_parent).Slot());
    // Refuse an invalid name before a replaced file is removed.
    if (name.empty() || name.size() > kMaxNameLength || name == "." || name == ".." ||
        name.find_first_of("\\/:") != std::string_view::npos ||
        name.find('\0') != std::string_view::npos)
      return Err(BuildError(FileSystemError::kInvalidPath, "invalid STFS entry name"));
    auto& volume = Provider().GetVolumeState();
    if (replace_existing) {
      if (auto existing = volume.Find(parent, name); existing && *existing != slot)
        REX_TRY_VOID(volume.Remove(*existing));
    }
    return volume.Move(slot, parent, name);
  }

 private:
  u16 slot_;
  u64 generation_;
};

class STFSStream final : public NodeStream {
 public:
  STFSStream(STFSNode& node, Access access) : node_(node), access_(access) {}

  [[nodiscard]] Result<size_t> Read(std::span<u8> buffer, u64 offset) override {
    if (!CanRead(access_))
      return Err<size_t>(
          BuildError(FileSystemError::kAccessDenied, "the file was opened without read"));
    std::lock_guard lock(node_.GetProvider().GetMutex());
    REX_TRY(const u16 slot, node_.Slot());
    REX_TRY(const size_t count, node_.Provider().GetVolumeState().Read(slot, offset, buffer));
    if (count == 0 && !buffer.empty())
      return Err<size_t>(
          BuildError(FileSystemError::kEndOfFile, "read starts at or past the end of the file"));
    return count;
  }

  [[nodiscard]] Result<size_t> Write(std::span<const u8> buffer, u64 offset) override {
    if (!CanWrite(access_))
      return Err<size_t>(
          BuildError(FileSystemError::kAccessDenied, "the file was opened without write"));
    std::lock_guard lock(node_.GetProvider().GetMutex());
    REX_TRY(const u16 slot, node_.Slot());
    auto written = node_.Provider().GetVolumeState().Write(slot, offset, buffer);
    node_.Load();
    return written;
  }

  [[nodiscard]] Result<void> SetLength(u64 length) override {
    if (!CanSetLength(access_))
      return Err(BuildError(FileSystemError::kAccessDenied, "the file was opened without write"));
    std::lock_guard lock(node_.GetProvider().GetMutex());
    REX_TRY(const u16 slot, node_.Slot());
    auto changed = node_.Provider().GetVolumeState().SetLength(slot, length);
    node_.Load();
    return changed;
  }

  // Data reaches the package at the next commit, as on retail.
  [[nodiscard]] Result<void> Flush() override { return Ok(); }

 private:
  STFSNode& node_;
  Access access_;
};

Result<std::unique_ptr<NodeStream>> STFSNode::Open(Access access) {
  if (IsReadOnly() && (access & (Access::kWriteData | Access::kAppendData)) != Access::kNone)
    return Err<std::unique_ptr<NodeStream>>(BuildError(
        FileSystemError::kAccessDenied, std::format("'{}' is on a read only mount", info_.absolute_path)));
  {
    std::lock_guard lock(GetProvider().GetMutex());
    REX_TRY_VOID(Slot());
  }
  return std::unique_ptr<NodeStream>(std::make_unique<STFSStream>(*this, access));
}

}  // namespace

STFSVolumeProvider::STFSVolumeProvider(Key, MountEntry entry, std::unique_ptr<STFSVolume> volume)
    : Provider(std::move(entry)), volume_(std::move(volume)) {}

Result<std::shared_ptr<STFSVolumeProvider>> STFSVolumeProvider::Create(
    std::string path, std::shared_ptr<STFSBacking> backing, const STFSVolumeOptions& options) {
  REX_TRY(std::unique_ptr<STFSVolume> volume,
          STFSVolume::Open(std::move(backing), options.header_size, options.descriptor,
                           options.read_only, options.block_limit));
  MountEntry entry{std::move(path), ProviderType::kSTFS, {},
                   options.read_only ? MountFlags::kNone : MountFlags::kWritable, {}};
  auto provider = std::make_shared<STFSVolumeProvider>(Key{}, std::move(entry), std::move(volume));
  std::lock_guard lock(provider->GetMutex());
  provider->Build();
  return provider;
}

void STFSVolumeProvider::Build() {
  ++generation_;
  if (!root_) {
    root_ = std::make_unique<STFSNode>(*this, nullptr, std::string(), STFSVolume::kRoot);
  } else {
    // Entries opened before keep their nodes until closed, but no longer reach the volume.
    std::vector<Node*> children;
    for (const auto& child : root_->GetChildren()) children.push_back(child.get());
    for (Node* child : children) root_->RemoveChild(*child);
    static_cast<STFSNode&>(*root_).Rebind();
  }
  static_cast<STFSNode&>(*root_).Populate();
}

VolumeStat STFSVolumeProvider::GetVolume() const {
  std::lock_guard lock(GetMutex());
  const u32 limit = volume_->GetBlockLimit();
  const u32 used = volume_->GetUsedBlocks();
  return {"STFS", 0, kMaxNameLength, limit, used < limit ? limit - used : 0, kSectorsPerBlock,
          kBytesPerSector};
}

Result<void> STFSVolumeProvider::Commit() {
  std::lock_guard lock(GetMutex());
  return volume_->Commit();
}

Result<void> STFSVolumeProvider::Discard() {
  std::lock_guard lock(GetMutex());
  REX_TRY_VOID(volume_->Discard());
  Build();
  return Ok();
}

STFSVolumeDescriptor STFSVolumeProvider::GetDescriptor() const {
  std::lock_guard lock(GetMutex());
  return volume_->GetDescriptor();
}

}  // namespace rex::filesystem
