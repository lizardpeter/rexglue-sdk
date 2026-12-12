#include "filesystem/file_system.h"

#include <algorithm>
#include <filesystem>
#include <format>
#include <system_error>
#include <utility>

#include <rex/filesystem/file_system_error.h>
#include <rex/filesystem/file_stat.h>
#include <rex/filesystem/file_open.h>
#include <rex/filesystem/mount.h>
#include <rex/filesystem/directory.h>
#include <rex/filesystem/file.h>
#include <rex/logging/log_category.h>
#include <rex/result.h>
#include <rex/string/text.h>
#include <rex/string/path.h>

#include "filesystem/node_file.h"
#include "filesystem/container_provider.h"
#include "filesystem/stfs_provider.h"

namespace rex::filesystem {

namespace {

constexpr std::string_view kGamePartition = "\\Device\\Harddisk0\\Partition1";
constexpr std::string_view kUpdatePartition = "\\Device\\Harddisk0\\PartitionUpdate";
constexpr std::string_view kHarddisk = "\\Device\\Harddisk0";
constexpr std::string_view kSystemExtPartition = "\\Device\\Harddisk0\\SystemExtPartition";
constexpr std::string_view kSystemAuxPartition = "\\Device\\Harddisk0\\SystemAuxPartition";
constexpr size_t kMaxLinkDepth = 64;

Access ExpandAccess(Access access) {
  if (HasFlags(access, Access::kReadAccess)) {
    access |= Access::kReadData;
  }
  if (HasFlags(access, Access::kWriteAccess)) {
    access |= Access::kWriteData;
  }
  if (HasFlags(access, Access::kAllAccess)) {
    access |= Access::kReadData | Access::kWriteData;
  }
  return access;
}

bool StartsWithComponents(std::string_view path, std::string_view prefix) {
  if (!string::utf8_starts_with_case(path, prefix)) {
    return false;
  }
  return path.size() == prefix.size() || prefix.ends_with('\\') || path[prefix.size()] == '\\';
}

}  // namespace

Result<FileSystem::Resolved> FileSystem::ResolveMount(std::string_view path,
                                                      bool log_missing) const {
  std::string resolved = string::utf8_canonicalize_guest_path(path);
  for (size_t depth = 0;; ++depth) {
    const auto link = std::ranges::find_if(
        links_, [&](const auto& entry) { return StartsWithComponents(resolved, entry.first); });
    if (link == links_.end()) {
      break;
    }
    if (depth == kMaxLinkDepth) {
      return Err<Resolved>(
          BuildError(FileSystemError::kInvalidPath, std::format("links of '{}' do not end", path)));
    }
    resolved = link->second + resolved.substr(link->first.size());
  }
  const auto provider = std::ranges::find_if(providers_, [&](const auto& entry) {
    return StartsWithComponents(resolved, entry->GetMountPath());
  });
  if (provider == providers_.end()) {
    if (log_missing) {
      REXFS_ERROR("no mount covers '{}'", path);
    }
    return Err<Resolved>(
        BuildError(FileSystemError::kNoMount, std::format("no mount covers '{}'", path)));
  }
  return Resolved{provider->get(), resolved.substr((*provider)->GetMountPath().size())};
}

Result<Node*> FileSystem::ResolveNode(std::string_view path) const {
  REX_TRY(Resolved resolved, ResolveMount(path));
  Node* node = resolved.provider->Resolve(resolved.relative);
  if (!node) {
    REXFS_DEBUG("'{}' is not on mount '{}'", path, resolved.provider->GetMountPath());
    const std::string folder = string::utf8_find_base_guest_path(resolved.relative);
    Node* parent =
        folder.empty() ? &resolved.provider->GetRoot() : resolved.provider->Resolve(folder);
    const FileSystemError code = parent && parent->IsDirectory() ? FileSystemError::kNotFound
                                                                 : FileSystemError::kPathNotFound;
    return Err<Node*>(BuildError(code, std::format("'{}' does not exist", path)));
  }
  REXFS_TRACE("'{}' resolves to '{}'", path, node->GetAbsolutePath());
  return node;
}

std::unique_lock<std::recursive_mutex> FileSystem::LockMount(std::string_view path) const {
  auto resolved = ResolveMount(path, false);
  if (!resolved) {
    return {};
  }
  return std::unique_lock(resolved->provider->GetMutex());
}

Result<Node*> FileSystem::CreatePath(Node* root, std::string_view path, FileAttributes attributes) {
  Provider* provider = nullptr;
  std::string relative;
  if (root) {
    relative = path;
  } else {
    REX_TRY(Resolved resolved, ResolveMount(path));
    provider = resolved.provider;
    relative = std::move(resolved.relative);
  }
  const std::vector<std::string_view> parts = string::utf8_split_path(relative);
  if (parts.empty()) {
    return Err<Node*>(
        BuildError(FileSystemError::kInvalidPath, std::format("'{}' names a mount root", path)));
  }
  Node* parent = root ? root : &provider->GetRoot();
  std::string partial;
  for (size_t i = 0; i + 1 < parts.size(); ++i) {
    partial = string::utf8_join_guest_paths(partial, parts[i]);
    Node* child = provider ? provider->Resolve(partial) : parent->GetChild(parts[i]);
    if (!child) {
      REX_TRY(child, parent->CreateChild(parts[i], FileAttributes::kDirectory));
    }
    parent = child;
  }
  return parent->CreateChild(parts.back(), attributes);
}

Result<Opened> FileSystem::OpenFrom(Node* root, std::string_view requested,
                                    const OpenOptions& options, bool retried) {
  std::lock_guard lock(mutex_);
  const std::string canonical = string::utf8_canonicalize_guest_path(requested);
  const std::string_view path = canonical;
  const auto mount_lock = root ? std::unique_lock(root->GetProvider().GetMutex()) : LockMount(path);
  Access access = ExpandAccess(options.access);
  auto not_found = [&] {
    return Err<Opened>(
        BuildError(FileSystemError::kNotFound, std::format("'{}' does not exist", path)));
  };
  auto path_not_found = [&] {
    return Err<Opened>(BuildError(FileSystemError::kPathNotFound,
                                  std::format("a folder of '{}' does not exist", path)));
  };

  Node* parent = nullptr;
  Node* node = nullptr;
  const std::string base = string::utf8_find_base_guest_path(path);
  if (root) {
    Provider& provider = root->GetProvider();
    parent = base.empty() ? root
                          : provider.Resolve(string::utf8_join_guest_paths(root->GetPath(), base));
    if (!parent || !parent->IsDirectory()) {
      return path_not_found();
    }
    node = provider.Resolve(string::utf8_join_guest_paths(root->GetPath(), path));
  } else {
    // An exact provider root is a valid open target even when its virtual
    // parent (e.g. \\Device) is not backed by a mounted filesystem.
    // ResolveMount preserves the existing first-provider and link rules.
    if (auto mount = ResolveMount(path, false); mount && mount->relative.empty()) {
      node = &mount->provider->GetRoot();
    } else {
      if (!base.empty()) {
        auto resolved_parent = ResolveNode(base);
        if (!resolved_parent) {
          const bool missing = CodeOf(resolved_parent.error()) == FileSystemError::kNotFound;
          return missing ? path_not_found() : Err<Opened>(resolved_parent.error());
        }
        parent = *resolved_parent;
        if (!parent->IsDirectory()) {
          return path_not_found();
        }
      }
      if (auto resolved = ResolveNode(path)) {
        node = *resolved;
      }
    }
  }

  if (node) {
    if (HasFlags(node->GetInfo().attributes, FileAttributes::kDevice) &&
        (options.create_directory || options.disposition != Disposition::kOpen)) {
      return Err<Opened>(BuildError(FileSystemError::kUnsupported,
                                    "offline endpoint supports existing-device opens only"));
    }
    if (node->IsDirectory() && options.require_file) {
      return Err<Opened>(
          BuildError(FileSystemError::kIsDirectory, std::format("'{}' is a directory", path)));
    }
    // A linked mount root is not a child of the underlying provider.
    // Never ask the firmware provider to detach a node owned elsewhere.
    if (parent && &parent->GetProvider() == &node->GetProvider() &&
        parent->HasChildVanished(*node)) {
      parent->RemoveChild(*node);
      node = nullptr;
    }
  }

  switch (options.disposition) {
    case Disposition::kOpen:
    case Disposition::kOverwrite:
      if (!node) {
        return not_found();
      }
      break;
    case Disposition::kCreate:
      if (node) {
        return Err<Opened>(BuildError(FileSystemError::kExists, std::format("'{}' exists", path)));
      }
      break;
    default:
      break;
  }

  const bool wants_write =
      HasFlags(access, Access::kWriteData) || HasFlags(access, Access::kAppendData);
  if (wants_write && ((parent && (!node || &parent->GetProvider() == &node->GetProvider()) &&
                       parent->IsReadOnly()) || (node && node->IsReadOnly()))) {
    REXFS_WARN("'{}' is read only, opening it for read", path);
    access = Access::kReadAccess | Access::kReadData;
  }

  auto replace = [&](OpenAction replaced) -> Result<OpenAction> {
    if (!node->Truncate()) {
      if (!node->Delete()) {
        return Err<OpenAction>(
            BuildError(FileSystemError::kAccessDenied, std::format("cannot replace '{}'", path)));
      }
      node = nullptr;
    }
    return replaced;
  };

  OpenAction action = OpenAction::kCreated;
  if (node) {
    switch (options.disposition) {
      case Disposition::kCreate:
        std::unreachable();
      case Disposition::kSupersede: {
        REX_TRY(action, replace(OpenAction::kSuperseded));
        break;
      }
      case Disposition::kOpen:
      case Disposition::kOpenIf:
        action = OpenAction::kOpened;
        break;
      case Disposition::kOverwrite:
      case Disposition::kOverwriteIf: {
        REX_TRY(action, replace(OpenAction::kOverwritten));
        break;
      }
    }
  }

  if (!node) {
    const FileAttributes attributes =
        options.create_directory ? FileAttributes::kDirectory : FileAttributes::kNormal;
    auto created = CreatePath(root, path, attributes);
    if (!created) {
      const bool exists = CodeOf(created.error()) == FileSystemError::kExists;
      if (exists && options.disposition != Disposition::kCreate && !retried) {
        return OpenFrom(root, requested, options, true);
      }
      return Err<Opened>(
          BuildError(exists ? FileSystemError::kExists : FileSystemError::kAccessDenied,
                     created.error().message));
    }
    node = *created;
  }

  REX_TRY(std::unique_ptr<NodeStream> stream, node->Open(access));
  return Opened{std::make_unique<NodeFile>(*node, access, std::move(stream), ChildMountEntries(*node)), action};
}

std::vector<FileStat> FileSystem::ChildMountEntries(Node& directory) const {
  std::vector<FileStat> result;
  if (!directory.IsDirectory()) return result;
  // Called under the mount-table lock. Snapshot only direct child names
  // whose current resolution really leads to a different provider.
  const auto parent = directory.GetAbsolutePath();
  auto add = [&](std::string_view candidate) {
    if (candidate.size() <= parent.size() ||
        !StartsWithComponents(candidate, parent)) return;
    const auto base = string::utf8_find_base_guest_path(candidate);
    if (!string::utf8_equal_case(base, parent)) return;
    auto resolved = ResolveMount(candidate, false);
    if (!resolved || resolved->provider == &directory.GetProvider()) return;
    std::lock_guard target_lock(resolved->provider->GetMutex());
    Node* node = resolved->provider->Resolve(resolved->relative);
    if (!node || !node->IsDirectory()) return;
    auto entry = node->GetInfo();
    entry.name = std::string(string::utf8_find_name_from_guest_path(candidate));
    if (entry.name.empty() || std::ranges::any_of(result, [&](const auto& previous) {
          return string::utf8_equal_case(previous.name, entry.name);
        })) return;
    entry.path = string::utf8_join_guest_paths(directory.GetPath(), entry.name);
    entry.absolute_path = std::string(candidate);
    result.push_back(std::move(entry));
  };
  for (const auto& link : links_) add(link.first);
  for (const auto& provider : providers_) add(provider->GetMountPath());
  return result;
}

Result<void> FileSystem::Mount(const MountEntry& entry) {
  std::lock_guard lock(mutex_);
  if (std::ranges::any_of(providers_, [&](const auto& p) {
        return string::utf8_equal_case(p->GetMountPath(), entry.path);
      })) {
    return Err(
        BuildError(FileSystemError::kMountExists, std::format("'{}' is mounted", entry.path)));
  }
  REX_TRY(std::unique_ptr<Provider> provider, CreateProvider(entry));
  providers_.push_back(std::move(provider));
  REXFS_DEBUG("mounted '{}' at '{}'", string::PathToUTF8(entry.source), entry.path);
  return Ok();
}

namespace {

// One canonical device name: refuse aliases, nested mount points and malformed paths.
bool ValidDeviceName(std::string_view path) {
  constexpr std::string_view prefix = "\\Device\\";
  return string::utf8_starts_with_case(path, prefix) && path.size() > prefix.size() &&
         path.size() <= 128 &&
         path.substr(prefix.size()).find_first_not_of(
             "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") ==
             std::string_view::npos;
}

}  // namespace

bool FileSystem::DeviceNameOccupied(std::string_view name) const {
  auto intersects = [&](std::string_view other) {
    return StartsWithComponents(name, other) || StartsWithComponents(other, name);
  };
  return std::ranges::any_of(providers_, [&](const auto& p) { return intersects(p->GetMountPath()); }) ||
         std::ranges::any_of(links_, [&](const auto& link) { return intersects(link.first); });
}

Result<void> FileSystem::MountStfsFile(std::string_view path, IFile& source) {
  if (!ValidDeviceName(path))
    return Err(BuildError(FileSystemError::kInvalidPath, "invalid STFS device name"));
  const std::string name(path);
  {
    std::lock_guard lock(mutex_);
    if (DeviceNameOccupied(name)) return Err(BuildError(FileSystemError::kMountExists,"STFS device name already occupied"));
  }
  // Copy and parse the bounded snapshot without blocking unrelated mounts
  // or I/O for the duration of the host reads.
  REX_TRY(std::unique_ptr<Provider> provider, ContainerProvider::CreateSTFS(
      {name, ProviderType::kSTFS, {}, MountFlags::kNone, {}}, source));
  std::lock_guard lock(mutex_);
  if (DeviceNameOccupied(name)) return Err(BuildError(FileSystemError::kMountExists,"STFS device name already occupied"));
  providers_.push_back(std::move(provider));
  REXFS_DEBUG("mounted STFS open-file snapshot at '{}'", name);
  return Ok();
}

Result<std::shared_ptr<ISTFSVolume>> FileSystem::MountStfsVolume(
    std::string_view path, std::shared_ptr<STFSBacking> backing, const STFSVolumeOptions& options) {
  using Out = std::shared_ptr<ISTFSVolume>;
  if (!ValidDeviceName(path))
    return Err<Out>(BuildError(FileSystemError::kInvalidPath, "invalid STFS device name"));
  const std::string name(path);
  {
    std::lock_guard lock(mutex_);
    if (DeviceNameOccupied(name))
      return Err<Out>(BuildError(FileSystemError::kMountExists, "STFS device name already occupied"));
  }
  // Reading the hash tables and directory takes host I/O; do it outside the mount lock.
  REX_TRY(std::shared_ptr<STFSVolumeProvider> provider,
          STFSVolumeProvider::Create(name, std::move(backing), options));
  std::lock_guard lock(mutex_);
  if (DeviceNameOccupied(name))
    return Err<Out>(BuildError(FileSystemError::kMountExists, "STFS device name already occupied"));
  providers_.push_back(provider);
  REXFS_DEBUG("mounted writable STFS volume at '{}'", name);
  return Out(provider, static_cast<ISTFSVolume*>(provider.get()));
}

Result<void> FileSystem::Unmount(std::string_view path) {
  std::lock_guard lock(mutex_);
  const auto it = std::ranges::find_if(
      providers_, [&](const auto& p) { return string::utf8_equal_case(p->GetMountPath(), path); });
  if (it == providers_.end()) {
    return Err(BuildError(FileSystemError::kNoMount, std::format("'{}' is not mounted", path)));
  }
  REXFS_DEBUG("unmounted '{}'", path);
  providers_.erase(it);
  return Ok();
}

std::vector<MountEntry> FileSystem::GetMounts() const {
  std::lock_guard lock(mutex_);
  std::vector<MountEntry> result;
  result.reserve(providers_.size());
  for (const auto& provider : providers_) {
    result.push_back(provider->GetEntry());
  }
  return result;
}

Result<void> FileSystem::Link(std::string_view link, std::string_view target) {
  std::lock_guard lock(mutex_);
  if (std::ranges::any_of(
          links_, [&](const auto& entry) { return string::utf8_equal_case(entry.first, link); })) {
    return Err(BuildError(FileSystemError::kExists, std::format("link '{}' exists", link)));
  }
  links_.emplace_back(link, target);
  REXFS_DEBUG("linked '{}' to '{}'", link, target);
  return Ok();
}

Result<void> FileSystem::Unlink(std::string_view link) {
  std::lock_guard lock(mutex_);
  const auto it = std::ranges::find_if(
      links_, [&](const auto& entry) { return string::utf8_equal_case(link, entry.first); });
  if (it == links_.end()) {
    return Err(BuildError(FileSystemError::kNotFound, std::format("no link '{}'", link)));
  }
  REXFS_DEBUG("unlinked '{}' from '{}'", it->first, it->second);
  links_.erase(it);
  return Ok();
}

std::optional<std::string> FileSystem::FindLink(std::string_view path) const {
  std::lock_guard lock(mutex_);
  const auto it = std::ranges::find_if(
      links_, [&](const auto& entry) { return StartsWithComponents(path, entry.first); });
  if (it == links_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::optional<std::string> FileSystem::TranslateLink(std::string_view path) const {
  const auto canonical = string::utf8_canonicalize_guest_path(path);
  std::lock_guard lock(mutex_);
  const auto it = std::ranges::find_if(
      links_, [&](const auto& entry) { return StartsWithComponents(canonical, entry.first); });
  if (it == links_.end()) {
    return std::nullopt;
  }
  return it->second + canonical.substr(it->first.size());
}

Result<void> FileSystem::ConfigureStandardMounts(const std::filesystem::path& game_root,
                                                 const std::filesystem::path& update_root,
                                                 MountFlags game_flags,
                                                 const std::filesystem::path& system_ext_root,
                                                 const std::filesystem::path& system_aux_root) {
  std::lock_guard lock(mutex_);
  Clear();
  std::error_code ec;
  const std::filesystem::path game_path = std::filesystem::absolute(game_root, ec);
  if (game_root.empty() || !std::filesystem::is_directory(game_path, ec)) {
    return Err(BuildError(
        FileSystemError::kNotFound,
        std::format("game_data_root '{}' is not a folder", string::PathToUTF8(game_root))));
  }
  REX_TRY_VOID(Mount(
      {std::string(kGamePartition), ProviderType::kHostDirectory, game_path, game_flags, {}}));
  REX_TRY_VOID(Link("game:", kGamePartition));
  REX_TRY_VOID(Link("d:", kGamePartition));

  if (!update_root.empty()) {
    const std::filesystem::path update_path = std::filesystem::absolute(update_root, ec);
    if (std::filesystem::exists(update_path, ec)) {
      if (auto mounted = Mount({std::string(kUpdatePartition),
                                ProviderType::kHostDirectory,
                                update_path,
                                MountFlags::kNone,
                                {}})) {
        REX_TRY_VOID(Link("update:", kUpdatePartition));
      } else {
        REXFS_WARN("update_data_root is not mounted, {}", mounted.error().message);
      }
    }
  }

  // The system extended partition the kernel mounts at boot on a console whose hard disk holds
  // one: XAM's package manager looks for system.manifest and the system update's packages there.
  // It is ahead of the Harddisk0 mount, which would otherwise cover it.
  if (!system_ext_root.empty()) {
    const std::filesystem::path system_ext_path = std::filesystem::absolute(system_ext_root, ec);
    if (!std::filesystem::is_directory(system_ext_path, ec)) {
      return Err(BuildError(FileSystemError::kNotFound,
                            std::format("system_ext_root '{}' is not a folder",
                                        string::PathToUTF8(system_ext_root))));
    }
    REX_TRY_VOID(Mount({std::string(kSystemExtPartition), ProviderType::kHostDirectory,
                        system_ext_path, MountFlags::kWritable, {}}));
  }
  // The system auxiliary partition (XAM's \sap): XAM caches the system online manifest Live
  // names in its online folder and reads it from there at each logon.
  if (!system_aux_root.empty()) {
    const std::filesystem::path system_aux_path = std::filesystem::absolute(system_aux_root, ec);
    if (!std::filesystem::is_directory(system_aux_path, ec)) {
      return Err(BuildError(FileSystemError::kNotFound,
                            std::format("system_aux_root '{}' is not a folder",
                                        string::PathToUTF8(system_aux_root))));
    }
    REX_TRY_VOID(Mount({std::string(kSystemAuxPartition), ProviderType::kHostDirectory,
                        system_aux_path, MountFlags::kWritable, {}}));
  }

  return Mount({std::string(kHarddisk),
                ProviderType::kNull,
                {},
                MountFlags::kWritable,
                {"\\Partition0", "\\Cache0", "\\Cache1"}});
}

void FileSystem::Clear() {
  std::lock_guard lock(mutex_);
  providers_.clear();
  links_.clear();
}

Result<Opened> FileSystem::Open(std::string_view path, const OpenOptions& options) {
  return OpenFrom(nullptr, path, options);
}

Result<Opened> FileSystem::OpenRelative(IFile& root, std::string_view path,
                                        const OpenOptions& options) {
  auto* file = dynamic_cast<NodeFile*>(&root);
  if (!file) {
    return Err<Opened>(BuildError(FileSystemError::kInvalidPath,
                                  "the root file was not opened by this mount table"));
  }
  // Explicit child aliases (such as the Metro Content and Cache mounts)
  // must work from an existing partition directory handle as well as from
  // absolute paths. Keep ordinary same-provider relative opens unchanged.
  std::lock_guard lock(mutex_);
  auto& root_node = file->GetNode();
  const auto absolute = string::utf8_canonicalize_guest_path(
      string::utf8_join_guest_paths(root_node.GetAbsolutePath(), path));
  if (root_node.IsDirectory() && StartsWithComponents(absolute, root_node.GetAbsolutePath())) {
    auto resolved = ResolveMount(absolute, false);
    if (resolved && resolved->provider != &root_node.GetProvider())
      return OpenFrom(nullptr, absolute, options);
  }
  return OpenFrom(&root_node, path, options);
}

Result<FileStat> FileSystem::Stat(std::string_view path) {
  std::lock_guard lock(mutex_);
  const auto mount_lock = LockMount(path);
  REX_TRY(Node * node, ResolveNode(path));
  return node->GetInfo();
}

Result<std::unique_ptr<IDirectory>> FileSystem::List(std::string_view path,
                                                     std::string_view pattern) {
  std::lock_guard lock(mutex_);
  const auto mount_lock = LockMount(path);
  REX_TRY(Node * node, ResolveNode(path));
  if (!node->IsDirectory()) {
    return Err<std::unique_ptr<IDirectory>>(
        BuildError(FileSystemError::kNotDirectory, std::format("'{}' is not a directory", path)));
  }
  return std::unique_ptr<IDirectory>(std::make_unique<NodeDirectory>(*node, pattern, ChildMountEntries(*node)));
}

Result<void> FileSystem::CreateDirectories(std::string_view path) {
  std::lock_guard lock(mutex_);
  const auto mount_lock = LockMount(path);
  if (auto node = ResolveNode(path)) {
    if (!(*node)->IsDirectory()) {
      return Err(BuildError(FileSystemError::kNotDirectory, std::format("'{}' is a file", path)));
    }
    return Ok();
  }
  REX_TRY_VOID(CreatePath(nullptr, path, FileAttributes::kDirectory));
  return Ok();
}

Result<void> FileSystem::Remove(std::string_view path) {
  std::lock_guard lock(mutex_);
  const auto mount_lock = LockMount(path);
  REX_TRY(Node * node, ResolveNode(path));
  return node->Delete();
}

Result<void> FileSystem::Rename(std::string_view from, std::string_view to, bool replace_existing) {
  std::lock_guard lock(mutex_);
  const auto mount_lock = LockMount(from);
  REX_TRY(Node * node, ResolveNode(from));
  return Move(*node, to, replace_existing, nullptr);
}

Result<void> FileSystem::Rename(IFile& file, std::string_view to, bool replace_existing,
                                IFile* root) {
  std::lock_guard lock(mutex_);
  Node& node = static_cast<NodeFile&>(file).GetNode();
  const std::unique_lock mount_lock(node.GetProvider().GetMutex());
  return Move(node, to, replace_existing,
              root ? &static_cast<NodeFile*>(root)->GetNode() : nullptr);
}

Result<void> FileSystem::Move(Node& node, std::string_view to, bool replace_existing, Node* root) {
  const std::string target = string::utf8_canonicalize_guest_path(to);
  const std::string base = string::utf8_find_base_guest_path(target);
  const std::string name(string::utf8_find_name_from_guest_path(target));
  Node* parent = nullptr;
  if (root) {
    if (!root->IsDirectory()) {
      return Err(BuildError(FileSystemError::kNotDirectory, "rename root is not a directory"));
    }
    const auto root_path = root->GetAbsolutePath();
    const auto target_parent = base.empty() ? root_path : string::utf8_canonicalize_guest_path(
        string::utf8_join_guest_paths(root_path, base));
    if (!StartsWithComponents(target_parent, root_path)) {
      return Err(BuildError(FileSystemError::kInvalidPath, "rename escapes its root directory"));
    }
    // Partition-relative Content/Cache names can resolve into an explicit
    // child provider. The source and resolved destination must still be on
    // the same actual filesystem: no cross-volume move or firmware write.
    REX_TRY(Resolved resolved, ResolveMount(target_parent));
    if (resolved.provider != &node.GetProvider()) {
      return Err(BuildError(FileSystemError::kNotSameDevice, "rename crosses a mounted volume"));
    }
    parent = resolved.provider->Resolve(resolved.relative);
  } else if (base.empty()) {
    parent = node.GetParent();
  } else {
    REX_TRY(Resolved resolved, ResolveMount(base));
    if (resolved.provider != &node.GetProvider()) {
      return Err(
          BuildError(FileSystemError::kNotSameDevice,
                     std::format("'{}' is not on the mount of '{}'", to, node.GetAbsolutePath())));
    }
    parent = resolved.provider->Resolve(resolved.relative);
  }

  if (!parent || !parent->IsDirectory()) {
    return Err(BuildError(FileSystemError::kNotFound,
                          std::format("the folder of '{}' does not exist", to)));
  }
  if (name.empty()) {
    return Err(BuildError(FileSystemError::kInvalidPath, std::format("'{}' has no name", to)));
  }
  return node.MoveTo(*parent, name, replace_existing);
}

Result<VolumeStat> FileSystem::GetVolume(std::string_view path) {
  std::lock_guard lock(mutex_);
  REX_TRY(Resolved resolved, ResolveMount(path));
  return resolved.provider->GetVolume();
}

}  // namespace rex::filesystem
