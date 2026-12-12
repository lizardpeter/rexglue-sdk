/**
 * @file        tests/unit/filesystem/file_system_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include <array>
#include <string>
#include <string_view>

#include "rex_test.h"

#include "filesystem/fixture.h"

namespace {

using rex::filesystem::Access;
using rex::filesystem::CodeOf;
using rex::filesystem::Disposition;
using rex::filesystem::FileSystemError;
using rex::filesystem::MountFlags;
using rex::filesystem::OpenAction;
using rex::filesystem::OpenOptions;
using rex::filesystem::ProviderType;
using rex::filesystem::test::Fixture;
using rex::filesystem::test::ReadText;
using rex::filesystem::test::WriteHost;

constexpr std::string_view kRoot = "\\Device\\Test";

FileSystemError OpenError(Fixture& fixture, std::string_view path, const OpenOptions& options) {
  auto opened = fixture.GetFileSystem().Open(path, options);
  REQUIRE_FALSE(opened);
  return CodeOf(opened.error());
}

}  // namespace

REX_TEST_CASE_METHOD(Fixture, "Canonical paths name the same file", "[filesystem][paths]") {
  WriteHost(GetTemp() / "folder" / "c.txt", "charlie");
  MountTemp(kRoot);
  for (std::string_view path :
       {"\\Device\\Test\\folder\\c.txt", "\\Device\\Test\\.\\folder\\c.txt",
        "\\Device\\Test\\folder\\..\\folder\\c.txt", "\\Device\\Test\\\\folder\\\\c.txt",
        "\\Device\\Test/folder/c.txt", "\\DEVICE\\test\\FOLDER\\C.TXT"}) {
    INFO(path);
    auto opened = Open(path);
    CHECK(ReadText(*opened.file) == "charlie");
    CHECK(opened.file->GetInfo().absolute_path == "\\Device\\Test\\folder\\c.txt");
  }
}

REX_TEST_CASE_METHOD(Fixture, "Links substitute by prefix and repeat", "[filesystem][links]") {
  WriteHost(GetTemp() / "a.txt", "alpha");
  MountTemp(kRoot);
  REQUIRE(GetFileSystem().Link("inner:", kRoot));
  REQUIRE(GetFileSystem().Link("outer:", "inner:"));

  CHECK(ReadText(*Open("inner:\\a.txt").file) == "alpha");
  CHECK(ReadText(*Open("outer:\\a.txt").file) == "alpha");
  CHECK(ReadText(*Open("OUTER:\\A.TXT").file) == "alpha");

  CHECK(GetFileSystem().FindLink("Inner:\\a.txt") == std::string(kRoot));
  CHECK(GetFileSystem().FindLink("elsewhere:\\a.txt") == std::nullopt);

  auto again = GetFileSystem().Link("inner:", "\\Device\\Other");
  REQUIRE_FALSE(again);
  CHECK(CodeOf(again.error()) == FileSystemError::kExists);
  CHECK(GetFileSystem().FindLink("inner:") == std::string(kRoot));

  REQUIRE(GetFileSystem().Unlink("INNER:"));
  CHECK(GetFileSystem().FindLink("inner:") == std::nullopt);
  auto missing = GetFileSystem().Unlink("inner:");
  REQUIRE_FALSE(missing);
  CHECK(CodeOf(missing.error()) == FileSystemError::kNotFound);
  CHECK(OpenError(*this, "outer:\\a.txt", {}) == FileSystemError::kNoMount);
}

REX_TEST_CASE_METHOD(Fixture, "Links and mounts match whole path components",
                     "[filesystem][links]") {
  WriteHost(GetTemp() / "a.txt", "alpha");
  MountTemp("\\Device\\Cdrom0");
  REQUIRE(GetFileSystem().Link("cd:", "\\Device\\Cdrom0"));

  CHECK(ReadText(*Open("\\Device\\Cdrom0\\a.txt").file) == "alpha");
  CHECK(ReadText(*Open("cd:\\a.txt").file) == "alpha");
  CHECK(OpenError(*this, "\\Device\\Cdrom01\\a.txt", {}) == FileSystemError::kNoMount);
  CHECK(GetFileSystem().FindLink("cdx:\\a.txt") == std::nullopt);

  auto again = GetFileSystem().Link("CD:", "\\Device\\Other");
  REQUIRE_FALSE(again);
  CHECK(CodeOf(again.error()) == FileSystemError::kExists);
}

REX_TEST_CASE_METHOD(Fixture, "A link that never ends is kInvalidPath", "[filesystem][links]") {
  MountTemp(kRoot);
  REQUIRE(GetFileSystem().Link("loop:", "loop:\\again"));
  CHECK(OpenError(*this, "loop:\\a.txt", {}) == FileSystemError::kInvalidPath);
}

REX_TEST_CASE_METHOD(Fixture, "The first registered mount wins", "[filesystem][mounts]") {
  WriteHost(GetTemp() / "outer" / "B" / "x.txt", "from outer");
  WriteHost(GetTemp() / "inner" / "x.txt", "from inner");
  REQUIRE(GetFileSystem().Mount(
      {"\\Device\\A", ProviderType::kHostDirectory, GetTemp() / "outer", MountFlags::kNone, {}}));
  REQUIRE(GetFileSystem().Mount({"\\Device\\A\\B",
                                 ProviderType::kHostDirectory,
                                 GetTemp() / "inner",
                                 MountFlags::kNone,
                                 {}}));
  CHECK(ReadText(*Open("\\Device\\A\\B\\x.txt").file) == "from outer");

  auto duplicate = GetFileSystem().Mount(
      {"\\Device\\A", ProviderType::kHostDirectory, GetTemp() / "inner", MountFlags::kNone, {}});
  REQUIRE_FALSE(duplicate);
  CHECK(CodeOf(duplicate.error()) == FileSystemError::kMountExists);

  REQUIRE(GetFileSystem().GetMounts().size() == 2);
  CHECK(GetFileSystem().GetMounts()[0].path == "\\Device\\A");

  REQUIRE(GetFileSystem().Unmount("\\Device\\A"));
  CHECK(ReadText(*Open("\\Device\\A\\B\\x.txt").file) == "from inner");
  auto gone = GetFileSystem().Unmount("\\Device\\A");
  REQUIRE_FALSE(gone);
  CHECK(CodeOf(gone.error()) == FileSystemError::kNoMount);
}

REX_TEST_CASE_METHOD(Fixture, "Mount and Unmount compare the mount path without case",
                     "[filesystem][mounts][case]") {
  REQUIRE(GetFileSystem().Mount({"\\Device\\Harddisk0\\Partition1",
                                 ProviderType::kHostDirectory,
                                 GetTemp(),
                                 MountFlags::kNone,
                                 {}}));
  auto duplicate = GetFileSystem().Mount({"\\DEVICE\\HARDDISK0\\PARTITION1",
                                          ProviderType::kHostDirectory,
                                          GetTemp(),
                                          MountFlags::kNone,
                                          {}});
  REQUIRE_FALSE(duplicate);
  CHECK(CodeOf(duplicate.error()) == FileSystemError::kMountExists);
  CHECK(GetFileSystem().GetMounts().size() == 1);

  REQUIRE(GetFileSystem().Unmount("\\device\\harddisk0\\partition1"));
  CHECK(GetFileSystem().GetMounts().empty());
}

REX_TEST_CASE_METHOD(Fixture, "Dispositions against present and absent files",
                     "[filesystem][open]") {
  WriteHost(GetTemp() / "present.txt", "data");
  MountTemp(kRoot);
  const std::string present = "\\Device\\Test\\present.txt";
  const std::string absent = "\\Device\\Test\\absent.txt";
  auto reset = [&] {
    WriteHost(GetTemp() / "present.txt", "data");
    std::filesystem::remove(GetTemp() / "absent.txt");
  };
  auto open = [&](const std::string& path, Disposition disposition) {
    return GetFileSystem().Open(path, {.disposition = disposition, .access = Access::kAllAccess});
  };

  struct Row {
    Disposition disposition;
    bool present_ok;
    OpenAction present_action;
    bool absent_ok;
    FileSystemError absent_error;
  };
  const Row rows[] = {
      {Disposition::kSupersede, true, OpenAction::kSuperseded, true, FileSystemError::kNotFound},
      {Disposition::kOpen, true, OpenAction::kOpened, false, FileSystemError::kNotFound},
      {Disposition::kCreate, false, OpenAction::kOpened, true, FileSystemError::kNotFound},
      {Disposition::kOpenIf, true, OpenAction::kOpened, true, FileSystemError::kNotFound},
      {Disposition::kOverwrite, true, OpenAction::kOverwritten, false, FileSystemError::kNotFound},
      {Disposition::kOverwriteIf, true, OpenAction::kOverwritten, true, FileSystemError::kNotFound},
  };
  for (const Row& row : rows) {
    INFO(static_cast<int>(row.disposition));
    reset();
    auto on_present = open(present, row.disposition);
    if (row.present_ok) {
      REQUIRE(on_present);
      CHECK(on_present->action == row.present_action);
      const bool kept = row.present_action == OpenAction::kOpened;
      CHECK(std::filesystem::file_size(GetTemp() / "present.txt") == (kept ? 4u : 0u));
    } else {
      REQUIRE_FALSE(on_present);
      CHECK(CodeOf(on_present.error()) == FileSystemError::kExists);
    }
    on_present = {};

    auto on_absent = open(absent, row.disposition);
    if (row.absent_ok) {
      REQUIRE(on_absent);
      CHECK(on_absent->action == OpenAction::kCreated);
      CHECK(std::filesystem::exists(GetTemp() / "absent.txt"));
    } else {
      REQUIRE_FALSE(on_absent);
      CHECK(CodeOf(on_absent.error()) == row.absent_error);
      CHECK_FALSE(std::filesystem::exists(GetTemp() / "absent.txt"));
    }
  }
}

REX_TEST_CASE_METHOD(Fixture, "A missing folder is kPathNotFound and a missing file is kNotFound",
                     "[filesystem][open]") {
  WriteHost(GetTemp() / "dir" / "inside.txt", "alpha");
  WriteHost(GetTemp() / "plain.txt", "beta");
  MountTemp(kRoot);
  const std::string missing_folder = "\\Device\\Test\\gone\\file.txt";
  const std::string deep_folder = "\\Device\\Test\\gone\\deeper\\file.txt";
  const std::string through_file = "\\Device\\Test\\plain.txt\\file.txt";
  const std::string missing_file = "\\Device\\Test\\dir\\none.txt";

  for (const Disposition disposition :
       {Disposition::kOpen, Disposition::kOverwrite, Disposition::kCreate, Disposition::kOpenIf}) {
    INFO(static_cast<int>(disposition));
    const OpenOptions options{.disposition = disposition, .access = Access::kWriteAccess};
    CHECK(OpenError(*this, missing_folder, options) == FileSystemError::kPathNotFound);
    CHECK(OpenError(*this, deep_folder, options) == FileSystemError::kPathNotFound);
    CHECK(OpenError(*this, through_file, options) == FileSystemError::kPathNotFound);
  }
  CHECK(OpenError(*this, missing_file, {}) == FileSystemError::kNotFound);
  CHECK(OpenError(*this, missing_file, {.disposition = Disposition::kOverwrite}) ==
        FileSystemError::kNotFound);
  CHECK_FALSE(std::filesystem::exists(GetTemp() / "gone"));

  CHECK(CodeOf(GetFileSystem().Stat(missing_folder).error()) == FileSystemError::kPathNotFound);
  CHECK(CodeOf(GetFileSystem().Stat(deep_folder).error()) == FileSystemError::kPathNotFound);
  CHECK(CodeOf(GetFileSystem().Stat(through_file).error()) == FileSystemError::kPathNotFound);
  CHECK(CodeOf(GetFileSystem().Stat(missing_file).error()) == FileSystemError::kNotFound);
  CHECK(CodeOf(GetFileSystem().List("\\Device\\Test\\gone\\sub", "").error()) ==
        FileSystemError::kPathNotFound);
  CHECK(CodeOf(GetFileSystem().Remove(missing_folder).error()) == FileSystemError::kPathNotFound);
  CHECK(CodeOf(GetFileSystem().Remove(missing_file).error()) == FileSystemError::kNotFound);

  auto root = Open("\\Device\\Test\\dir", {});
  CHECK(CodeOf(GetFileSystem().OpenRelative(*root.file, "gone\\file.txt", {}).error()) ==
        FileSystemError::kPathNotFound);
  CHECK(CodeOf(GetFileSystem().OpenRelative(*root.file, "none.txt", {}).error()) ==
        FileSystemError::kNotFound);
}

REX_TEST_CASE_METHOD(Fixture, "Open creates files and directories in present parents",
                     "[filesystem][open]") {
  MountTemp(kRoot);
  const OpenOptions create{.disposition = Disposition::kCreate, .access = Access::kWriteAccess};
  CHECK(OpenError(*this, "\\Device\\Test\\one\\two\\file.txt", create) ==
        FileSystemError::kPathNotFound);
  REQUIRE(GetFileSystem().CreateDirectories("\\Device\\Test\\one\\two"));
  auto file = Open("\\Device\\Test\\one\\two\\file.txt", create);
  CHECK(file.action == OpenAction::kCreated);
  CHECK(std::filesystem::is_regular_file(GetTemp() / "one" / "two" / "file.txt"));

  auto folder =
      Open("\\Device\\Test\\made", {.disposition = Disposition::kCreate, .create_directory = true});
  CHECK(std::filesystem::is_directory(GetTemp() / "made"));
  CHECK(rex::HasFlags(folder.file->GetInfo().attributes,
                      rex::filesystem::FileAttributes::kDirectory));
}

REX_TEST_CASE_METHOD(Fixture, "require_file refuses a directory", "[filesystem][open]") {
  std::filesystem::create_directories(GetTemp() / "folder");
  MountTemp(kRoot);
  CHECK(OpenError(*this, "\\Device\\Test\\folder", {.require_file = true}) ==
        FileSystemError::kIsDirectory);
  CHECK(Open("\\Device\\Test\\folder").file->GetInfo().name == "folder");
}

REX_TEST_CASE_METHOD(Fixture, "A write on a read only mount opens for read", "[filesystem][open]") {
  WriteHost(GetTemp() / "a.txt", "alpha");
  REQUIRE(GetFileSystem().Mount(
      {std::string(kRoot), ProviderType::kHostDirectory, GetTemp(), MountFlags::kNone, {}}));
  auto opened = Open("\\Device\\Test\\a.txt", {.access = Access::kAllAccess});
  CHECK_FALSE(rex::HasFlags(opened.file->GetAccess(), Access::kWriteData));
  CHECK(ReadText(*opened.file) == "alpha");
  const std::array<rex::u8, 1> patch{'x'};
  CHECK_FALSE(opened.file->Write(patch, 0));
  CHECK(OpenError(*this, "\\Device\\Test\\new.txt",
                  {.disposition = Disposition::kCreate, .access = Access::kWriteAccess}) ==
        FileSystemError::kAccessDenied);
}

REX_TEST_CASE_METHOD(Fixture, "OpenRelative opens and creates below an open directory",
                     "[filesystem][open]") {
  WriteHost(GetTemp() / "folder" / "c.txt", "charlie");
  MountTemp(kRoot);
  auto root = Open("\\Device\\Test\\folder");
  auto child = GetFileSystem().OpenRelative(*root.file, "c.txt", {});
  REQUIRE(child);
  CHECK(ReadText(*child->file) == "charlie");

  auto created = GetFileSystem().OpenRelative(
      *root.file, "d.txt", {.disposition = Disposition::kCreate, .access = Access::kWriteAccess});
  REQUIRE(created);
  CHECK(std::filesystem::exists(GetTemp() / "folder" / "d.txt"));
}

REX_TEST_CASE_METHOD(Fixture, "Stat, List, CreateDirectories, Rename and Remove",
                     "[filesystem][paths]") {
  WriteHost(GetTemp() / "a.txt", "alpha");
  WriteHost(GetTemp() / "b.bin", "bravo");
  MountTemp(kRoot);

  auto info = GetFileSystem().Stat("\\Device\\Test\\a.txt");
  REQUIRE(info);
  CHECK(info->size == 5);
  CHECK(info->name == "a.txt");
  auto missing = GetFileSystem().Stat("\\Device\\Test\\none.txt");
  REQUIRE_FALSE(missing);
  CHECK(CodeOf(missing.error()) == FileSystemError::kNotFound);

  auto list = GetFileSystem().List(kRoot, "*.txt");
  REQUIRE(list);
  std::vector<std::string> names;
  while (auto entry = (*list)->Next()) {
    names.push_back(entry->name);
  }
  CHECK(names == std::vector<std::string>{"a.txt"});
  auto not_directory = GetFileSystem().List("\\Device\\Test\\a.txt", "");
  REQUIRE_FALSE(not_directory);
  CHECK(CodeOf(not_directory.error()) == FileSystemError::kNotDirectory);

  REQUIRE(GetFileSystem().CreateDirectories("\\Device\\Test\\x\\y"));
  REQUIRE(GetFileSystem().CreateDirectories("\\Device\\Test\\x\\y"));
  CHECK(std::filesystem::is_directory(GetTemp() / "x" / "y"));

  REQUIRE(GetFileSystem().Rename("\\Device\\Test\\b.bin", "\\Device\\Test\\x\\moved.bin", false));
  CHECK(std::filesystem::exists(GetTemp() / "x" / "moved.bin"));
  CHECK_FALSE(std::filesystem::exists(GetTemp() / "b.bin"));

  REQUIRE(GetFileSystem().Remove("\\Device\\Test\\x"));
  CHECK_FALSE(std::filesystem::exists(GetTemp() / "x"));
  auto root = GetFileSystem().Remove(kRoot);
  REQUIRE_FALSE(root);
  CHECK(CodeOf(root.error()) == FileSystemError::kAccessDenied);
}

REX_TEST_CASE("Standard mounts serve game, d, update and the null paths", "[filesystem][mounts]") {
  Fixture fixture;
  WriteHost(fixture.GetTemp() / "game" / "default.xex", "xex");
  WriteHost(fixture.GetTemp() / "update" / "patch.bin", "patch");
  const std::filesystem::path game_root = fixture.GetTemp() / "game";
  const std::filesystem::path update_root = fixture.GetTemp() / "update";
  REQUIRE(
      fixture.GetFileSystem().ConfigureStandardMounts(game_root, update_root, MountFlags::kNone));

  CHECK(ReadText(*fixture.Open("game:\\default.xex").file) == "xex");
  CHECK(ReadText(*fixture.Open("d:\\default.xex").file) == "xex");
  CHECK(ReadText(*fixture.Open("update:\\patch.bin").file) == "patch");
  for (std::string_view path : {"\\Device\\Harddisk0\\Partition0", "\\Device\\Harddisk0\\Cache0",
                                "\\Device\\Harddisk0\\Cache1"}) {
    INFO(path);
    CHECK(fixture.Open(path).file->GetInfo().size == 0);
  }
  CHECK(fixture.GetFileSystem().GetMounts().size() == 3);
  CHECK(OpenError(fixture, "game:\\new.txt",
                  {.disposition = Disposition::kCreate, .access = Access::kWriteAccess}) ==
        FileSystemError::kAccessDenied);

  REQUIRE(fixture.GetFileSystem().ConfigureStandardMounts(game_root, {}, MountFlags::kNone));
  CHECK(fixture.GetFileSystem().GetMounts().size() == 2);
  CHECK(fixture.GetFileSystem().FindLink("update:\\patch.bin") == std::nullopt);

  auto missing = fixture.GetFileSystem().ConfigureStandardMounts(fixture.GetTemp() / "missing", {},
                                                                 MountFlags::kNone);
  REQUIRE_FALSE(missing);
  CHECK(CodeOf(missing.error()) == FileSystemError::kNotFound);
}

REX_TEST_CASE("Standard mounts serve the system extended partition ahead of Harddisk0",
              "[filesystem][mounts]") {
  Fixture fixture;
  WriteHost(fixture.GetTemp() / "game" / "default.xex", "xex");
  WriteHost(fixture.GetTemp() / "sep" / "system.manifest", "manifest");
  const std::filesystem::path game_root = fixture.GetTemp() / "game";
  const std::filesystem::path sep_root = fixture.GetTemp() / "sep";
  REQUIRE(fixture.GetFileSystem().ConfigureStandardMounts(game_root, {}, MountFlags::kNone,
                                                          sep_root));
  CHECK(ReadText(*fixture.Open("\\Device\\Harddisk0\\SystemExtPartition\\system.manifest")
                      .file) == "manifest");
  CHECK(fixture.GetFileSystem().Open("\\Device\\Harddisk0\\SystemExtPartition", {}));
  // XAM's package manager deletes obsolete packages there, as on a console.
  REQUIRE(fixture.GetFileSystem().Open(
      "\\Device\\Harddisk0\\SystemExtPartition\\new.bin",
      {.disposition = Disposition::kCreate, .access = Access::kWriteAccess}));
  CHECK(std::filesystem::exists(sep_root / "new.bin"));
  CHECK(fixture.Open("\\Device\\Harddisk0\\Cache0").file->GetInfo().size == 0);

  auto missing = fixture.GetFileSystem().ConfigureStandardMounts(
      game_root, {}, MountFlags::kNone, fixture.GetTemp() / "no-sep");
  REQUIRE_FALSE(missing);
  CHECK(CodeOf(missing.error()) == FileSystemError::kNotFound);
}

REX_TEST_CASE("Standard mounts serve the system auxiliary partition", "[filesystem][mounts]") {
  Fixture fixture;
  WriteHost(fixture.GetTemp() / "game" / "default.xex", "xex");
  WriteHost(fixture.GetTemp() / "sap" / "online" / "system.online.manifest.0D1C80138EC7534F", "som");
  const std::filesystem::path game_root = fixture.GetTemp() / "game";
  const std::filesystem::path sap_root = fixture.GetTemp() / "sap";
  REQUIRE(fixture.GetFileSystem().ConfigureStandardMounts(game_root, {}, MountFlags::kNone, {},
                                                          sap_root));
  CHECK(ReadText(*fixture.Open("\\Device\\Harddisk0\\SystemAuxPartition\\online\\"
                               "system.online.manifest.0D1C80138EC7534F")
                      .file) == "som");
  // XAM replaces the cached manifest when Live names another, as on a console.
  REQUIRE(fixture.GetFileSystem().Open(
      "\\Device\\Harddisk0\\SystemAuxPartition\\online\\new.tmp",
      {.disposition = Disposition::kCreate, .access = Access::kWriteAccess}));
  CHECK(std::filesystem::exists(sap_root / "online" / "new.tmp"));

  auto missing = fixture.GetFileSystem().ConfigureStandardMounts(
      game_root, {}, MountFlags::kNone, {}, fixture.GetTemp() / "no-sap");
  REQUIRE_FALSE(missing);
  CHECK(CodeOf(missing.error()) == FileSystemError::kNotFound);
}

REX_TEST_CASE("the game partition is read only", "[filesystem][mounts]") {
  Fixture fixture;
  std::filesystem::create_directories(fixture.GetTemp() / "game");
  REQUIRE(fixture.GetFileSystem().ConfigureStandardMounts(fixture.GetTemp() / "game", {},
                                                          MountFlags::kNone));
  auto created = fixture.GetFileSystem().Open(
      "game:\new.txt", {.disposition = Disposition::kCreate, .access = Access::kWriteAccess});
  CHECK_FALSE(created);
  CHECK_FALSE(std::filesystem::exists(fixture.GetTemp() / "game" / "new.txt"));
}


REX_TEST_CASE_METHOD(Fixture, "Metro explicit content mount supports relative opens",
                     "[metro_profile_mount]") {
  const auto firmware = GetTemp() / "firmware";
  const auto storage = GetTemp() / "storage";
  WriteHost(firmware / "dash.xex", "original");
  WriteHost(firmware / "Content" / "shadowed.bin", "never exposed");
  WriteHost(storage / "profile" / "fixture.bin", "local");
  auto& fs = GetFileSystem();
  REQUIRE(fs.Mount({"\\Device\\Harddisk0\\Partition1", ProviderType::kHostDirectory,
                    firmware, MountFlags::kNone, {}}));
  REQUIRE(fs.Mount({"\\Device\\MetroProfileContent", ProviderType::kHostDirectory,
                    storage, MountFlags::kWritable, {}}));
  REQUIRE(fs.Link("game:", "\\Device\\Harddisk0\\Partition1"));
  REQUIRE(fs.Link("\\Device\\Harddisk0\\Partition1\\Content",
                  "\\Device\\MetroProfileContent"));
  auto partition = Open("game:");
  auto absolute = Open("game:\\Content");
  CHECK(absolute.file->GetInfo().absolute_path == "\\Device\\MetroProfileContent");
  auto content = fs.OpenRelative(*partition.file, "Content", {});
  REQUIRE(content);
  auto file = fs.OpenRelative(*content->file, "profile\\fixture.bin", {});
  REQUIRE(file);
  CHECK(ReadText(*file->file) == "local");
  auto nested = fs.OpenRelative(*partition.file, "Content\\profile\\fixture.bin", {});
  REQUIRE(nested);
  CHECK(ReadText(*nested->file) == "local");
  auto created = fs.OpenRelative(*partition.file, "Content\\profile\\new.bin",
      {.disposition = Disposition::kCreate, .access = Access::kWriteAccess});
  REQUIRE(created);
  CHECK(std::filesystem::exists(storage / "profile" / "new.bin"));
  // XAM can commit a temporary profile/cache file with a partition-relative
  // rename. The source is already in the Content mount; do not reject it
  // simply because the caller's root handle belongs to the firmware mount.
  REQUIRE(fs.Rename(*created->file, "Content\\profile\\final.bin", false, partition.file.get()));
  CHECK_FALSE(std::filesystem::exists(storage / "profile" / "new.bin"));
  CHECK(std::filesystem::exists(storage / "profile" / "final.bin"));
  CHECK_FALSE(fs.Rename(*created->file, "forbidden.bin", false, partition.file.get()));
  CHECK_FALSE(std::filesystem::exists(firmware / "forbidden.bin"));
  CHECK_FALSE(fs.Rename(*created->file, "ContentOther\\final.bin", false, partition.file.get()));
  CHECK_FALSE(std::filesystem::exists(firmware / "Content" / "profile" / "final.bin"));
  CHECK_FALSE(std::filesystem::exists(firmware / "Content" / "profile" / "new.bin"));
  CHECK_FALSE(fs.OpenRelative(*partition.file, "forbidden.bin",
      {.disposition = Disposition::kCreate, .access = Access::kWriteAccess}));
  CHECK(ReadText(*Open("game:\\dash.xex").file) == "original");
  CHECK_FALSE(fs.OpenRelative(*partition.file, "ContentOther\\fixture.bin", {}));
  // Directory enumeration must expose the actual Content alias, not just
  // make explicit opens work. Both the VFS and open-handle APIs are tested.
  auto check_listing = [](auto& listing) {
    REQUIRE(listing);
    auto entry = (*listing)->Next();
    REQUIRE(entry);
    CHECK(entry->name == "Content");
    CHECK(entry->absolute_path == "\\Device\\Harddisk0\\Partition1\\Content");
    CHECK(rex::HasFlags(entry->attributes, rex::filesystem::FileAttributes::kDirectory));
    CHECK_FALSE((*listing)->Next());
    (*listing)->Restart();
    CHECK((*listing)->GetPosition() == 0);
    REQUIRE((*listing)->Next());
    CHECK_FALSE((*listing)->Next());
  };
  auto handle_listing = partition.file->List("cOnT*");
  check_listing(handle_listing);
  auto path_listing = fs.List("game:", "Content");
  check_listing(path_listing);
  auto no_match = partition.file->List("ContentOther");
  REQUIRE(no_match);
  CHECK_FALSE((*no_match)->Next());
  // Shadowed physical directory must not duplicate the writable alias.
  auto fresh = Open("game:");
  auto all = fresh.file->List("");
  REQUIRE(all);
  unsigned count = 0;
  while (auto item = (*all)->Next()) if (item->name == "Content") ++count;
  CHECK(count == 1);
  CHECK_FALSE(fs.Open("game:\\Content\\shadowed.bin", {}));
  CHECK(ReadText(*Open("game:\\Content\\profile\\fixture.bin").file) == "local");
  // A real nested mount (not a symbolic link) must be discoverable from
  // its physical parent while preserving registration precedence.
  REQUIRE(fs.Mount({"\\Device\\Harddisk0", ProviderType::kNull, {},
                    MountFlags::kWritable, {"\\Partition0"}}));
  CHECK_FALSE(fs.Stat("\\Device"));
  REQUIRE(fs.Stat("\\Device\\Harddisk0"));
  auto disk=Open("\\Device\\Harddisk0");
  CHECK(disk.file->GetInfo().absolute_path=="\\Device\\Harddisk0");
  auto parts=disk.file->List("Partition1");
  REQUIRE(parts);
  auto partition_entry=(*parts)->Next();
  REQUIRE(partition_entry);
  CHECK(partition_entry->name=="Partition1");
  CHECK_FALSE((*parts)->Next());
  auto relative_partition=fs.OpenRelative(*disk.file,"Partition1",{});
  REQUIRE(relative_partition);
  CHECK(relative_partition->file->GetInfo().absolute_path=="\\Device\\Harddisk0\\Partition1");
}


#include "fixture_dir.h"
#include <rex/platform/file.h>

REX_TEST_CASE_METHOD(Fixture, "STFS mounts an already opened guest file without host path reopen",
                     "[filesystem][metro_stfs_open_file]") {
  auto bytes = rex::platform::ReadHostFile(rex::test::GetFixtureFolder() / "stfs_con.bin");
  REQUIRE(bytes);
  REQUIRE(rex::platform::WriteHostFile(GetTemp() / "profile.bin", *bytes));
  MountTemp(kRoot);
  auto source = Open("\\Device\\Test\\profile.bin");
  auto& fs = GetFileSystem();
  REQUIRE(fs.MountStfsFile("\\Device\\ProfileStfs0", *source.file));
  CHECK_FALSE(fs.MountStfsFile("\\device\\profilestfs0", *source.file));
  CHECK_FALSE(fs.MountStfsFile("\\Device\\Test", *source.file));
  CHECK_FALSE(fs.MountStfsFile("\\Device\\Test\\nested", *source.file));
  CHECK_FALSE(fs.MountStfsFile("game:", *source.file));
  CHECK_FALSE(fs.MountStfsFile("\\Device\\..", *source.file));
  source.file.reset();
  REQUIRE(fs.Remove("\\Device\\Test\\profile.bin"));
  CHECK(ReadText(*Open("\\Device\\ProfileStfs0\\a.txt").file) == "alpha\n");
  auto nested = Open("\\Device\\ProfileStfs0\\folder\\c.txt");
  CHECK(ReadText(*nested.file) == "charlie in folder\n");
  auto big = Open("\\Device\\ProfileStfs0\\big.bin", {.access = Access::kAllAccess});
  std::array<rex::u8, 32> sample{};
  auto read = big.file->Read(sample, 0x0FF0);
  REQUIRE(read);
  CHECK(*read == sample.size());
  for (size_t i = 0; i < sample.size(); ++i) {
    CHECK(sample[i] == static_cast<rex::u8>((0x0FF0 + i) % 251));
  }
  CHECK_FALSE(big.file->Write(sample, 0));
  auto mounts = fs.GetMounts();
  REQUIRE(mounts.size() == 2);
  CHECK(mounts.back().source.empty());
  CHECK(mounts.back().type == ProviderType::kSTFS);
  CHECK(mounts.back().flags == MountFlags::kNone);
  REQUIRE(fs.Unmount("\\Device\\ProfileStfs0"));
  CHECK_FALSE(fs.Open("\\Device\\ProfileStfs0\\a.txt", {}));
  CHECK(ReadText(*nested.file) == "charlie in folder\n");
}

REX_TEST_CASE_METHOD(Fixture, "Rejected STFS open-file mounts never publish a provider",
                     "[filesystem][metro_stfs_open_file]") {
  auto bytes = rex::platform::ReadHostFile(rex::test::GetFixtureFolder() / "stfs_con.bin");
  REQUIRE(bytes);
  bytes->resize(0xA800);
  REQUIRE(rex::platform::WriteHostFile(GetTemp() / "truncated.bin", *bytes));
  WriteHost(GetTemp() / "garbage.bin", "garbage");
  std::filesystem::create_directories(GetTemp() / "folder");
  MountTemp(kRoot);
  auto& fs = GetFileSystem();
  for (auto path : {"\\Device\\Test\\truncated.bin", "\\Device\\Test\\garbage.bin",
                    "\\Device\\Test\\folder"}) {
    auto source = Open(path);
    CHECK_FALSE(fs.MountStfsFile("\\Device\\RejectedStfs", *source.file));
    CHECK(fs.GetMounts().size() == 1);
    CHECK_FALSE(fs.Stat("\\Device\\RejectedStfs"));
  }
  auto valid = rex::platform::ReadHostFile(rex::test::GetFixtureFolder() / "stfs_con.bin");
  REQUIRE(valid);
  REQUIRE(rex::platform::WriteHostFile(GetTemp() / "valid.bin", *valid));
  auto write_only = Open("\\Device\\Test\\valid.bin", {.access = Access::kWriteData});
  CHECK_FALSE(fs.MountStfsFile("\\Device\\RejectedStfs", *write_only.file));
  CHECK(fs.GetMounts().size() == 1);
}


REX_TEST_CASE_METHOD(Fixture, "STFS snapshot rejects incomplete or unsafe directory data before publication",
                     "[filesystem][metro_stfs_open_file]") {
  auto bytes=rex::platform::ReadHostFile(rex::test::GetFixtureFolder()/"stfs_con.bin");
  REQUIRE(bytes);
  REQUIRE(bytes->size()==65536);
  auto be32=[&](size_t p) {
    return (rex::u32((*bytes)[p])<<24)|(rex::u32((*bytes)[p+1])<<16)|
           (rex::u32((*bytes)[p+2])<<8)|(*bytes)[p+3];
  };
  const size_t data_start=(size_t(be32(0x340))+0xfff)&~size_t(0xfff);
  const unsigned copies=((*bytes)[0x37b]&1)?1:2;
  const unsigned directory=(*bytes)[0x37e]|(unsigned((*bytes)[0x37f])<<8)|
                           (unsigned((*bytes)[0x380])<<16);
  REQUIRE(directory<170);
  const size_t table=data_start+(directory+copies)*4096;
  REQUIRE(table+4096<=bytes->size());
  size_t file_entry=0;
  for (size_t p=table;p<table+4096 && (*bytes)[p];p+=64) {
    if (!((*bytes)[p+40]&0x80) &&
        ((*bytes)[p+52]||(*bytes)[p+53]||(*bytes)[p+54]||(*bytes)[p+55])) {
      file_entry=p;break;
    }
  }
  REQUIRE(file_entry!=0);
  // Find two distinct siblings in the fixture without changing either
  // entry's block chain, size, or directory flag.
  size_t first_name=0,second_name=0;
  for (size_t a=table;a<table+4096 && (*bytes)[a] && !second_name;a+=64) {
    for (size_t b=a+64;b<table+4096 && (*bytes)[b];b+=64) {
      if ((*bytes)[a+50]==(*bytes)[b+50] && (*bytes)[a+51]==(*bytes)[b+51]) {
        first_name=a;second_name=b;break;
      }
    }
  }
  REQUIRE(first_name!=0);
  REQUIRE(second_name!=0);
  MountTemp(kRoot);
  auto& fs=GetFileSystem();
  for (unsigned mutation=0;mutation<6;++mutation) {
    auto broken=*bytes;
    if (mutation==0) { // unsafe name
      broken[file_entry]='/';
    } else if (mutation==1) { // file extent outside the snapshot
      broken[file_entry+47]=0xfe;broken[file_entry+48]=0xff;broken[file_entry+49]=0x7f;
    } else if (mutation==2) { // impossible directory extent
      broken[0x37c]=0xff;broken[0x37d]=0xff;
    } else if (mutation==3) { // directory block reused as file data
      broken[file_entry+47]=static_cast<rex::u8>(directory);
      broken[file_entry+48]=0;broken[file_entry+49]=0;
    } else { // exact duplicate or case-only duplicate sibling
      const unsigned length=broken[first_name+40]&0x3f;
      REQUIRE(length>0);
      REQUIRE(length<=40);
      for (unsigned i=0;i<40;++i) {
        auto ch=broken[first_name+i];
        if (mutation==5 && i<length && ch>='a' && ch<='z') ch-=32;
        else if (mutation==5 && i<length && ch>='A' && ch<='Z') ch+=32;
        broken[second_name+i]=ch;
      }
      broken[second_name+40]=static_cast<rex::u8>((broken[second_name+40]&0xc0)|length);
    }
    const auto name="broken"+std::to_string(mutation)+".bin";
    REQUIRE(rex::platform::WriteHostFile(GetTemp()/name,broken));
    auto source=Open("\\Device\\Test\\"+name);
    CHECK_FALSE(fs.MountStfsFile("\\Device\\RejectedStfs",*source.file));
    CHECK_FALSE(fs.Stat("\\Device\\RejectedStfs"));
    CHECK(fs.GetMounts().size()==1);
  }
}


REX_TEST_CASE_METHOD(Fixture,"STFS snapshot preserves original parent slot indices across vacant entries",
                     "[filesystem][metro_stfs_open_file]") {
  auto bytes=rex::platform::ReadHostFile(rex::test::GetFixtureFolder()/"stfs_con.bin");
  REQUIRE(bytes);
  auto be32=[&](size_t p) {
    return (rex::u32((*bytes)[p])<<24)|(rex::u32((*bytes)[p+1])<<16)|
           (rex::u32((*bytes)[p+2])<<8)|(*bytes)[p+3];
  };
  const size_t data_start=(size_t(be32(0x340))+0xfff)&~size_t(0xfff);
  const unsigned copies=((*bytes)[0x37b]&1)?1:2;
  const unsigned directory=(*bytes)[0x37e]|(unsigned((*bytes)[0x37f])<<8)|
                           (unsigned((*bytes)[0x380])<<16);
  REQUIRE(directory<170);
  const size_t table=data_start+(directory+copies)*4096;
  REQUIRE(table+4096<=bytes->size());
  size_t leaf=0,empty=0;
  for(size_t p=table;p<table+4096;p+=64) {
    if (!(*bytes)[p]) {empty=p;break;}
    if (((*bytes)[p+40]&0x3f)==5 &&
        std::string(reinterpret_cast<const char*>(bytes->data()+p),5)=="a.txt")
      leaf=p;
  }
  REQUIRE(leaf);
  REQUIRE(empty>leaf);
  // Move a root file into the first vacant slot. Its data chain, name and
  // metadata are unchanged. Other parent slot references stay untouched.
  auto sparse=*bytes;
  std::copy_n(sparse.data()+leaf,64,sparse.data()+empty);
  std::fill_n(sparse.data()+leaf,64,0);
  REQUIRE(rex::platform::WriteHostFile(GetTemp()/"sparse.bin",sparse));
  MountTemp(kRoot);
  auto& fs=GetFileSystem();
  auto source=Open("\\Device\\Test\\sparse.bin");
  REQUIRE(fs.MountStfsFile("\\Device\\SparseStfs",*source.file));
  CHECK(ReadText(*Open("\\Device\\SparseStfs\\a.txt").file)=="alpha\n");
  CHECK(ReadText(*Open("\\Device\\SparseStfs\\folder\\c.txt").file)=="charlie in folder\n");
  REQUIRE(fs.Unmount("\\Device\\SparseStfs"));
  // Make an existing child point at the vacant slot: no compacted-node
  // alias may accidentally accept it as a different parent directory.
  for(size_t p=table;p<empty;p+=64) {
    if (sparse[p] && (sparse[p+50]!=0xff || sparse[p+51]!=0xff)) {
      const auto slot=(leaf-table)/64;
      sparse[p+50]=static_cast<rex::u8>(slot>>8);
      sparse[p+51]=static_cast<rex::u8>(slot);
      REQUIRE(rex::platform::WriteHostFile(GetTemp()/"orphan.bin",sparse));
      auto orphan=Open("\\Device\\Test\\orphan.bin");
      CHECK_FALSE(fs.MountStfsFile("\\Device\\SparseStfs",*orphan.file));
      CHECK_FALSE(fs.Stat("\\Device\\SparseStfs"));
      return;
    }
  }
  FAIL("fixture must contain a nested file");
}

REX_TEST_CASE_METHOD(Fixture,"STFS snapshot resolves forward parent slots and rejects malformed graphs",
                     "[filesystem][metro_stfs_open_file]") {
  auto bytes=rex::platform::ReadHostFile(rex::test::GetFixtureFolder()/"stfs_con.bin");
  REQUIRE(bytes);
  REQUIRE(bytes->size()==65536);
  constexpr size_t table=0xb000,slot_size=64;
  auto at=[&](size_t slot){return table+slot*slot_size;};
  auto parent=[&](std::vector<rex::u8>& image,size_t slot,rex::u16 value){
    image[at(slot)+50]=static_cast<rex::u8>(value>>8);
    image[at(slot)+51]=static_cast<rex::u8>(value);
  };
  auto text_at=[&](size_t slot,size_t count){
    return std::string(reinterpret_cast<const char*>(bytes->data()+at(slot)),count);
  };
  REQUIRE(text_at(0,6)=="folder");
  REQUIRE(text_at(1,5)=="a.txt");
  REQUIRE(text_at(3,5)=="c.txt");
  REQUIRE((*bytes)[at(4)+40]==0);
  MountTemp(kRoot);
  auto& fs=GetFileSystem();
  auto forward=*bytes;
  std::copy_n(forward.data()+at(0),slot_size,forward.data()+at(4));
  // Deleted slot may retain stale bytes; the name-length field is authoritative.
  forward[at(0)+40]=0;
  parent(forward,3,4);
  REQUIRE(rex::platform::WriteHostFile(GetTemp()/"forward.bin",forward));
  auto source=Open("\\Device\\Test\\forward.bin");
  REQUIRE(fs.MountStfsFile("\\Device\\ForwardStfs",*source.file));
  CHECK(ReadText(*Open("\\Device\\ForwardStfs\\folder\\c.txt").file)=="charlie in folder\n");
  CHECK(ReadText(*Open("\\Device\\ForwardStfs\\a.txt").file)=="alpha\n");
  auto volume=fs.GetVolume("\\Device\\ForwardStfs");
  REQUIRE(volume);
  CHECK(volume->available_allocation_units==0);
  REQUIRE(fs.Unmount("\\Device\\ForwardStfs"));
  for (unsigned mutation=0;mutation<8;++mutation) {
    auto bad=forward;
    if (mutation==0) parent(bad,4,4); // self-cycle
    else if (mutation==1) {
      std::copy_n(bad.data()+at(4),slot_size,bad.data()+at(5));
      bad[at(5)]='F';parent(bad,4,5);parent(bad,5,4);
    } else if (mutation==2) parent(bad,3,1); // file cannot parent a file
    else if (mutation==3) parent(bad,3,0); // vacant slot
    else if (mutation==4) bad[at(3)]=0; // nonzero length with embedded NUL
    else if (mutation==5) bad[0x398]=3; // total blocks less than existing file block
    else if (mutation==6) bad[at(2)+41]=1; // length exceeds valid block count
    else bad[at(2)+41]=3; // valid blocks exceed allocated
    const auto name="invalid"+std::to_string(mutation)+".bin";
    REQUIRE(rex::platform::WriteHostFile(GetTemp()/name,bad));
    auto input=Open("\\Device\\Test\\"+name);
    CHECK_FALSE(fs.MountStfsFile("\\Device\\ForwardStfs",*input.file));
    CHECK_FALSE(fs.Stat("\\Device\\ForwardStfs"));
    CHECK(fs.GetMounts().size()==1);
  }
}

REX_TEST_CASE_METHOD(Fixture, "Original partition-relative profile file reaches read-only STFS mount",
                     "[filesystem][metro_stfs_open_file]") {
  auto bytes=rex::platform::ReadHostFile(rex::test::GetFixtureFolder()/"stfs_con.bin");
  REQUIRE(bytes);
  auto host=GetTemp()/"storage";
  auto parent=host/"E000000000000001"/"FFFE07D1"/"00010000";
  std::filesystem::create_directories(parent);
  REQUIRE(rex::platform::WriteHostFile(parent/"E000000000000001",*bytes));
  auto firmware=GetTemp()/"firmware";
  std::filesystem::create_directories(firmware);
  auto& fs=GetFileSystem();
  REQUIRE(fs.Mount({"\\Device\\Harddisk0\\Partition1",ProviderType::kHostDirectory,firmware,MountFlags::kNone,{}}));
  REQUIRE(fs.Mount({"\\Device\\MetroProfileContent",ProviderType::kHostDirectory,host,MountFlags::kWritable,{}}));
  REQUIRE(fs.Link("\\Device\\Harddisk0\\Partition1\\Content","\\Device\\MetroProfileContent"));
  auto partition=Open("\\Device\\Harddisk0\\Partition1");
  auto content=fs.OpenRelative(*partition.file,"Content",{});
  REQUIRE(content);
  auto directories=content->file->List("E*");
  REQUIRE(directories);
  auto entry=(*directories)->Next();
  REQUIRE(entry);
  CHECK(entry->name=="E000000000000001");
  auto file=fs.OpenRelative(*content->file,"E000000000000001\\FFFE07D1\\00010000\\E000000000000001",
                           {.access=Access::kReadData,.require_file=true});
  REQUIRE(file);
  REQUIRE(fs.MountStfsFile("\\Device\\MetroProfileCheck",*file->file));
  file->file.reset();
  {
    auto root=Open("\\Device\\MetroProfileCheck");
    auto child=fs.OpenRelative(*root.file,"a.txt",{.access=Access::kReadData});
    REQUIRE(child);
    CHECK(ReadText(*child->file)=="alpha\n");
    std::array<rex::u8,1> invalid{0};
    CHECK_FALSE(child->file->Write(invalid,0));
  }
  REQUIRE(fs.Unmount("\\Device\\MetroProfileCheck"));
  CHECK_FALSE(fs.Stat("\\Device\\MetroProfileCheck"));
  CHECK(std::filesystem::is_empty(firmware));
  auto unchanged=rex::platform::ReadHostFile(parent/"E000000000000001");
  REQUIRE(unchanged);
  CHECK(*unchanged==*bytes);
}
