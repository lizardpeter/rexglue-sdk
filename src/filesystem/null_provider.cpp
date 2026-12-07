#include "filesystem/null_provider.h"

#include <format>

#include <rex/filesystem/file_system_error.h>
#include <rex/filesystem/file_stat.h>
#include <rex/filesystem/file_open.h>
#include <rex/filesystem/mount.h>
#include <rex/logging/log_category.h>
#include <rex/string/text.h>

namespace rex::filesystem {

namespace {

class OfflineEndpointStream final : public NodeStream {
 public:
  Result<size_t> Read(std::span<u8>, u64) override {
    return Err<size_t>(BuildError(FileSystemError::kUnsupported, "offline device cannot read"));
  }
  Result<size_t> Write(std::span<const u8>, u64) override {
    return Err<size_t>(BuildError(FileSystemError::kUnsupported, "offline device cannot write"));
  }
  Result<void> SetLength(u64) override {
    return Err(BuildError(FileSystemError::kUnsupported, "offline device cannot resize"));
  }
  Result<void> Flush() override {
    return Err(BuildError(FileSystemError::kUnsupported, "offline device cannot flush"));
  }
};

class NullStream final : public NodeStream {
 public:
  explicit NullStream(Access access) : access_(access) {}

  [[nodiscard]] Result<size_t> Read(std::span<u8> buffer, u64 offset) override {
    (void)buffer;
    (void)offset;
    if (!HasFlags(access_, Access::kReadData)) {
      return Err<size_t>(
          BuildError(FileSystemError::kAccessDenied, "the file was opened without read"));
    }
    return size_t{0};
  }

  [[nodiscard]] Result<size_t> Write(std::span<const u8> buffer, u64 offset) override {
    (void)buffer;
    (void)offset;
    if ((access_ & (Access::kWriteData | Access::kAppendData)) == Access::kNone) {
      return Err<size_t>(
          BuildError(FileSystemError::kAccessDenied, "the file was opened without write"));
    }
    return size_t{0};
  }

  [[nodiscard]] Result<void> SetLength(u64 length) override {
    (void)length;
    if (!HasFlags(access_, Access::kWriteData)) {
      return Err(BuildError(FileSystemError::kAccessDenied, "the file was opened without write"));
    }
    return Ok();
  }

 private:
  Access access_;
};

}  // namespace

NullProvider::NullProvider(Key, MountEntry entry) : Provider(std::move(entry)) {}

Result<std::unique_ptr<Provider>> NullProvider::Create(const MountEntry& entry) {
  if (entry.type == ProviderType::kOfflineEndpoint &&
      (!entry.source.empty() || !entry.null_paths.empty() || entry.flags != MountFlags::kNone)) {
    return Err<std::unique_ptr<Provider>>(
        BuildError(FileSystemError::kInvalidPath, "offline device has no host backing or children"));
  }
  auto provider = std::make_unique<NullProvider>(Key{}, entry);
  auto root = std::make_unique<NullNode>(*provider, nullptr, std::string());
  for (const std::string& path : entry.null_paths) {
    root->AddChild(std::make_unique<NullNode>(*provider, root.get(), path));
  }
  provider->root_ = std::move(root);
  return std::unique_ptr<Provider>(std::move(provider));
}

VolumeStat NullProvider::GetVolume() const {
  if (GetEntry().type == ProviderType::kOfflineEndpoint) return {};
  return {"NullDevice", 0, 40, 0x10, 0x10, 0x80, 0x200};
}

Node* NullProvider::Resolve(std::string_view path) {
  REXFS_DEBUG("null provider resolves '{}'", path);
  if (path.empty()) {
    return root_.get();
  }
  for (const auto& child : root_->GetChildren()) {
    if (string::utf8_equal_case(child->GetPath(), path)) {
      return child.get();
    }
  }
  return nullptr;
}

NullNode::NullNode(NullProvider& provider, Node* parent, std::string path)
    : Node(provider, parent, std::move(path)) {
  info_.attributes = provider.GetEntry().type == ProviderType::kOfflineEndpoint
      ? FileAttributes::kDevice
      : parent ? FileAttributes::kNormal : FileAttributes::kDirectory;
}

Result<std::unique_ptr<NodeStream>> NullNode::Open(Access access) {
  if (GetProvider().GetEntry().type == ProviderType::kOfflineEndpoint)
    return std::unique_ptr<NodeStream>(std::make_unique<OfflineEndpointStream>());
  if (IsReadOnly() && (access & (Access::kWriteData | Access::kAppendData)) != Access::kNone) {
    return Err<std::unique_ptr<NodeStream>>(
        BuildError(FileSystemError::kAccessDenied,
                   std::format("'{}' is on a read only mount", info_.absolute_path)));
  }
  return std::unique_ptr<NodeStream>(std::make_unique<NullStream>(access));
}

}  // namespace rex::filesystem
