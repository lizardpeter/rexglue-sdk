/**
 * @file        tests/unit/filesystem/stfs_provider_test.cpp
 * @brief       Writable STFS volume mounted in the file system
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <rex/filesystem/file_system.h>
#include <rex/filesystem/stfs.h>
#include <rex/filesystem/stfs_volume.h>

#include "filesystem/fixture.h"

namespace {

using namespace rex;
using namespace rex::filesystem;
using rex::filesystem::test::Fixture;
using rex::filesystem::test::ReadText;

constexpr u64 kHeaderSize = sizeof(XContentPackageHeader);
constexpr std::string_view kDevice = "\\Device\\Content_Test";

class MemoryBacking final : public STFSBacking {
 public:
  Result<void> ReadAt(u64 offset, std::span<u8> buffer) override {
    if (offset > bytes.size() || bytes.size() - offset < buffer.size())
      return Err(ErrorCategory::kIO, "read past end");
    std::memcpy(buffer.data(), bytes.data() + offset, buffer.size());
    return Ok();
  }
  Result<void> WriteAt(u64 offset, std::span<const u8> buffer) override {
    if (bytes.size() < offset + buffer.size()) bytes.resize(offset + buffer.size(), 0);
    std::memcpy(bytes.data() + offset, buffer.data(), buffer.size());
    return Ok();
  }
  Result<u64> GetSize() override { return static_cast<u64>(bytes.size()); }
  Result<void> Flush() override { return Ok(); }
  std::vector<u8> bytes = std::vector<u8>(kHeaderSize, 0);
};

std::string Path(std::string_view relative) { return std::string(kDevice) + "\\" + std::string(relative); }

OpenOptions Writing(Disposition disposition = Disposition::kCreate) {
  return {disposition, Access::kReadAccess | Access::kWriteAccess, false, false};
}

void WriteText(Fixture& fixture, std::string_view relative, std::string_view text) {
  auto opened = fixture.Open(Path(relative), Writing(Disposition::kOverwriteIf));
  REQUIRE(opened.file->Write(std::span(reinterpret_cast<const u8*>(text.data()), text.size()), 0));
}

std::shared_ptr<ISTFSVolume> MountVolume(Fixture& fixture, std::shared_ptr<MemoryBacking> backing,
                                         const STFSVolumeDescriptor& descriptor = {},
                                         u32 block_limit = 0) {
  auto volume = fixture.GetFileSystem().MountStfsVolume(
      kDevice, std::move(backing), {kHeaderSize, descriptor, false, block_limit});
  REQUIRE(volume);
  return *volume;
}

}  // namespace

REX_TEST_CASE("STFS mount: committed files survive a remount from the descriptor",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>();
  STFSVolumeDescriptor committed{};
  {
    Fixture fixture;
    auto volume = MountVolume(fixture, backing);
    {
      auto dir = fixture.GetFileSystem().Open(
          Path("Settings"), {Disposition::kCreate, Access::kWriteAccess, true, false});
      REQUIRE(dir);
    }
    WriteText(fixture, "Account", "gamertag");
    WriteText(fixture, "Settings\\Dash", std::string(9000, 'd'));
    REQUIRE(volume->Commit());
    committed = volume->GetDescriptor();
    CHECK(committed.descriptor_length == sizeof(STFSVolumeDescriptor));
    CHECK(static_cast<u32>(committed.total_block_count) >= 4);
    REQUIRE(fixture.GetFileSystem().Unmount(kDevice));
  }
  Fixture fixture;
  MountVolume(fixture, backing, committed);
  CHECK(ReadText(*fixture.Open(Path("Account")).file) == "gamertag");
  auto dash = fixture.GetFileSystem().Stat(Path("Settings\\Dash"));
  REQUIRE(dash);
  CHECK(dash->size == 9000);
  CHECK(dash->allocation_size == 3 * kSTFSBlockSize);
  auto settings = fixture.GetFileSystem().Stat(Path("Settings"));
  REQUIRE(settings);
  CHECK(HasFlags(settings->attributes, FileAttributes::kDirectory));
}

REX_TEST_CASE("STFS mount: uncommitted changes are not in the package", "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>();
  STFSVolumeDescriptor committed{};
  {
    Fixture fixture;
    auto volume = MountVolume(fixture, backing);
    WriteText(fixture, "kept", "one");
    REQUIRE(volume->Commit());
    committed = volume->GetDescriptor();
    WriteText(fixture, "kept", "changed");
    WriteText(fixture, "lost", "two");
    REQUIRE(fixture.GetFileSystem().Unmount(kDevice));
  }
  Fixture fixture;
  MountVolume(fixture, backing, committed);
  CHECK(ReadText(*fixture.Open(Path("kept")).file) == "one");
  CHECK_FALSE(fixture.GetFileSystem().Stat(Path("lost")));
}

REX_TEST_CASE("STFS mount: the acknowledged state stays readable until the next acknowledgement",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>();
  STFSVolumeDescriptor durable{};
  {
    Fixture fixture;
    auto volume = MountVolume(fixture, backing);
    WriteText(fixture, "a", "first");
    REQUIRE(volume->Commit());
    durable = volume->GetDescriptor();
    volume->Acknowledge();
    // Two commits without an acknowledgement: the header still names the first state.
    WriteText(fixture, "a", "second");
    REQUIRE(volume->Commit());
    WriteText(fixture, "a", "third");
    WriteText(fixture, "b", "other");
    REQUIRE(volume->Commit());
    REQUIRE(fixture.GetFileSystem().Unmount(kDevice));
  }
  Fixture fixture;
  MountVolume(fixture, backing, durable);
  CHECK(ReadText(*fixture.Open(Path("a")).file) == "first");
  CHECK_FALSE(fixture.GetFileSystem().Stat(Path("b")));
}

REX_TEST_CASE("STFS mount: renames replace closed files and keep contents", "[filesystem][stfs_volume]") {
  Fixture fixture;
  auto volume = MountVolume(fixture, std::make_shared<MemoryBacking>());
  WriteText(fixture, "a", "alpha");
  WriteText(fixture, "b", "beta");
  CHECK_FALSE(fixture.GetFileSystem().Rename(Path("a"), Path("b"), false));
  REQUIRE(fixture.GetFileSystem().Rename(Path("a"), Path("b"), true));
  CHECK_FALSE(fixture.GetFileSystem().Stat(Path("a")));
  CHECK(ReadText(*fixture.Open(Path("b")).file) == "alpha");
  REQUIRE(fixture.GetFileSystem().Remove(Path("b")));
  CHECK_FALSE(fixture.GetFileSystem().Stat(Path("b")));
  REQUIRE(volume->Commit());
}

REX_TEST_CASE("STFS mount: the capacity limits blocks and reports free space",
              "[filesystem][stfs_volume]") {
  Fixture fixture;
  // One directory block plus two data blocks.
  auto volume = MountVolume(fixture, std::make_shared<MemoryBacking>(), {}, 3);
  auto stat = fixture.GetFileSystem().GetVolume(std::string(kDevice));
  REQUIRE(stat);
  CHECK(stat->name == "STFS");
  CHECK(stat->total_allocation_units == 3);
  CHECK(stat->available_allocation_units == 3);
  CHECK(stat->sectors_per_allocation_unit * stat->bytes_per_sector == kSTFSBlockSize);
  auto opened = fixture.Open(Path("big"), Writing());
  const std::vector<u8> two_blocks(2 * kSTFSBlockSize, 1);
  REQUIRE(opened.file->Write(two_blocks, 0));
  const std::vector<u8> more(1, 2);
  auto full = opened.file->Write(more, 2 * kSTFSBlockSize);
  REQUIRE_FALSE(full);
  CHECK(CodeOf(full.error()) == FileSystemError::kDiskFull);
  // The block kept for the directory lets the commit complete.
  REQUIRE(volume->Commit());
  CHECK(fixture.GetFileSystem().GetVolume(std::string(kDevice))->available_allocation_units == 0);
}

REX_TEST_CASE("STFS mount: device names are canonical and exclusive", "[filesystem][stfs_volume]") {
  Fixture fixture;
  auto backing = std::make_shared<MemoryBacking>();
  for (std::string_view bad : {"Content_Test", "\\Device\\", "\\Device\\a\\b", "\\Device\\a b"}) {
    auto refused = fixture.GetFileSystem().MountStfsVolume(bad, backing, {kHeaderSize, {}, false, 0});
    REQUIRE_FALSE(refused);
    CHECK(CodeOf(refused.error()) == FileSystemError::kInvalidPath);
  }
  MountVolume(fixture, backing);
  auto again = fixture.GetFileSystem().MountStfsVolume(kDevice, backing, {kHeaderSize, {}, false, 0});
  REQUIRE_FALSE(again);
  CHECK(CodeOf(again.error()) == FileSystemError::kMountExists);
}
