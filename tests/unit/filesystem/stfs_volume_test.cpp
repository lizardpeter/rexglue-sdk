/**
 * @file        tests/unit/filesystem/stfs_volume_test.cpp
 * @brief       Writable STFS volume: format, hashes and transactions
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <algorithm>
#include <cstring>
#include <numeric>
#include <string>
#include <vector>

#include <rex/filesystem/stfs.h>

#include "excrypt.h"
#include "filesystem/container_parse.h"
#include "filesystem/stfs_layout.h"
#include "filesystem/stfs_volume.h"

namespace {

using namespace rex;
using namespace rex::filesystem;
using namespace rex::filesystem::detail;

constexpr u64 kHeaderSize = sizeof(XContentPackageHeader);

class MemoryBacking final : public STFSBacking {
 public:
  explicit MemoryBacking(u64 header_size) : bytes(header_size, 0) {}
  Result<void> ReadAt(u64 offset, std::span<u8> buffer) override {
    if (offset > bytes.size() || bytes.size() - offset < buffer.size())
      return Err(ErrorCategory::kIO, "read past end");
    std::memcpy(buffer.data(), bytes.data() + offset, buffer.size());
    return Ok();
  }
  Result<void> WriteAt(u64 offset, std::span<const u8> buffer) override {
    if (bytes.size() < offset + buffer.size()) bytes.resize(offset + buffer.size(), 0);
    std::memcpy(bytes.data() + offset, buffer.data(), buffer.size());
    ++writes;
    return Ok();
  }
  Result<u64> GetSize() override { return static_cast<u64>(bytes.size()); }
  Result<void> Flush() override { return Ok(); }
  std::vector<u8> bytes;
  u32 writes = 0;
};

// What XAM does around a header write: commit (command 2), then acknowledge (command 4).
Result<void> CommitAndAcknowledge(STFSVolume& volume) {
  REX_TRY_VOID(volume.Commit());
  volume.Acknowledge();
  return Ok();
}

std::vector<u8> Pattern(size_t size, u8 seed) {
  std::vector<u8> v(size);
  for (size_t i = 0; i < size; ++i) v[i] = static_cast<u8>(seed + i * 7 + (i >> 9));
  return v;
}

std::array<u8, 0x14> Sha1(std::span<const u8> data) {
  std::array<u8, 0x14> digest{};
  ExCryptSha(data.data(), static_cast<u32>(data.size()), nullptr, 0, nullptr, 0, digest.data(), 0x14);
  return digest;
}

// Builds the package header around the volume, as XAM does after StfsControlDevice command 3.
XContentPackageHeader Header(const STFSVolumeDescriptor& d) {
  XContentPackageHeader h{};
  h.header.magic = XContentPackageType::kCon;
  h.header.header_size = static_cast<u32>(kHeaderSize);
  h.metadata.volume_type = XContentVolumeType::kSTFS;
  h.metadata.volume_descriptor.stfs = d;
  return h;
}

// Independent of the volume code: follows the hash tree from the descriptor down and checks
// every table hash, every in-use data block hash and the table placement.
void VerifyHashTree(const std::vector<u8>& file, const STFSVolumeDescriptor& d) {
  const STFSLayout layout(kHeaderSize, false);
  const u32 total = d.total_block_count;
  auto table_at = [&](u32 block, u32 level, bool secondary) {
    STFSHashTable t{};
    const u64 offset = layout.HashBlockOffset(block, level) + (secondary ? 0x1000 : 0);
    REQUIRE(offset + sizeof(t) <= file.size());
    std::memcpy(&t, file.data() + offset, sizeof(t));
    return t;
  };
  const u32 tables = (total + 169) / 170;
  std::vector<STFSHashTable> level0(tables);
  u32 in_use = 0, free_present = 0;
  if (total > 170) {
    const auto top = table_at(0, 1, d.flags.bits.root_active_index);
    CHECK(Sha1({reinterpret_cast<const u8*>(&top), sizeof(top)}) ==
          std::to_array(d.top_hash_table_hash));
    CHECK(top.block_count == total);
    for (u32 t = 0; t < tables; ++t) {
      level0[t] = table_at(t * 170, 0, top.entries[t].IsLevelNActiveIndexSet());
      const auto digest = Sha1({reinterpret_cast<const u8*>(&level0[t]), sizeof(STFSHashTable)});
      CHECK(std::equal(digest.begin(), digest.end(), top.entries[t].sha1));
    }
  } else if (total) {
    level0[0] = table_at(0, 0, d.flags.bits.root_active_index);
    CHECK(Sha1({reinterpret_cast<const u8*>(&level0[0]), sizeof(STFSHashTable)}) ==
          std::to_array(d.top_hash_table_hash));
  }
  for (u32 b = 0; b < total; ++b) {
    const STFSHashEntry& e = level0[b / 170].entries[b % 170];
    if (e.GetLevel0AllocationState() == STFSHashState::kInUse) {
      ++in_use;
      const u64 offset = layout.BlockToOffset(b);
      REQUIRE(offset + 0x1000 <= file.size());
      const auto digest = Sha1({file.data() + offset, 0x1000});
      CHECK(std::equal(digest.begin(), digest.end(), e.sha1));
    } else {
      ++free_present;
    }
  }
  CHECK(in_use + free_present == total);
  CHECK(free_present == d.free_block_count);
}

// The existing strict package parser must accept the result and return the same file contents.
std::vector<ContainerNode> StrictParse(const std::vector<u8>& file, const STFSVolumeDescriptor& d) {
  std::vector<u8> package = file;
  const auto header = Header(d);
  std::memcpy(package.data(), &header, sizeof(header));
  std::vector<ContainerNode> nodes(1);
  nodes[0].info.attributes = FileAttributes::kDirectory;
  const auto parsed = ParseSTFS(header, package, nodes, true);
  REQUIRE(parsed);
  return nodes;
}

std::vector<u8> ReadAll(STFSVolume& volume, u16 slot) {
  std::vector<u8> out(volume.Get(slot)->length);
  auto read = volume.Read(slot, 0, out);
  REQUIRE(read);
  CHECK(*read == out.size());
  return out;
}

std::unique_ptr<STFSVolume> OpenVolume(std::shared_ptr<MemoryBacking> backing,
                                       const STFSVolumeDescriptor& d, bool read_only = false) {
  auto volume = STFSVolume::Open(backing, kHeaderSize, d, read_only);
  REQUIRE(volume);
  return std::move(*volume);
}

}  // namespace

REX_TEST_CASE("STFS volume: a zero descriptor opens an empty volume", "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  CHECK(volume->List(STFSVolume::kRoot).empty());
  const auto d = volume->GetDescriptor();
  CHECK(d.descriptor_length == 0x24);
  CHECK(d.total_block_count == 0u);
  CHECK(d.file_table_block_count == 0);
  CHECK_FALSE(d.flags.bits.read_only_format);
  CHECK(volume->Commit());  // nothing to commit
  CHECK(backing->writes == 0);
}

REX_TEST_CASE("STFS volume: files written and committed parse strictly and verify",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto dir = volume->Create(STFSVolume::kRoot, "Data", true, 0x5A21, 0x6000);
  REQUIRE(dir);
  auto account = volume->Create(STFSVolume::kRoot, "Account", false, 0x5A21, 0x6000);
  REQUIRE(account);
  auto gpd = volume->Create(*dir, "FFFE07D1.gpd", false, 0x5A21, 0x6000);
  REQUIRE(gpd);
  const auto a = Pattern(0x194, 3), g = Pattern(10000, 9);
  REQUIRE(volume->Write(*account, 0, a));
  REQUIRE(volume->Write(*gpd, 0, g));
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d = volume->GetDescriptor();
  CHECK(d.descriptor_length == 0x24);
  CHECK(d.total_block_count == 5u);  // directory, Account, three blocks of the gpd
  CHECK(d.free_block_count == 0u);
  CHECK(d.file_table_block_count == 1);
  VerifyHashTree(backing->bytes, d);

  const auto nodes = StrictParse(backing->bytes, d);
  REQUIRE(nodes.size() == 4);  // root, Data, Account, gpd
  u64 gpd_length = 0;
  for (const auto& n : nodes)
    if (n.info.name == "FFFE07D1.gpd") gpd_length = n.info.size;
  CHECK(gpd_length == g.size());

  auto reopened = OpenVolume(backing, d);
  auto found_dir = reopened->Find(STFSVolume::kRoot, "data");  // case-insensitive
  REQUIRE(found_dir);
  auto found_gpd = reopened->Find(*found_dir, "FFFE07D1.GPD");
  REQUIRE(found_gpd);
  CHECK(ReadAll(*reopened, *found_gpd) == g);
  CHECK(ReadAll(*reopened, *reopened->Find(STFSVolume::kRoot, "Account")) == a);
}

REX_TEST_CASE("STFS volume: the previous commit stays readable after the next one",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto file = volume->Create(STFSVolume::kRoot, "Account", false, 0, 0);
  REQUIRE(file);
  const auto first = Pattern(9000, 1);
  REQUIRE(volume->Write(*file, 0, first));
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d1 = volume->GetDescriptor();

  auto second = first;
  std::fill(second.begin() + 4000, second.begin() + 4100, 0xEE);
  REQUIRE(volume->Write(*file, 4000, std::span(second).subspan(4000, 100)));
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d2 = volume->GetDescriptor();
  CHECK(d2.flags.bits.root_active_index != d1.flags.bits.root_active_index);
  VerifyHashTree(backing->bytes, d2);
  VerifyHashTree(backing->bytes, d1);

  // Both states open, each with its own contents.
  auto old_state = OpenVolume(backing, d1);
  CHECK(ReadAll(*old_state, *old_state->Find(STFSVolume::kRoot, "Account")) == first);
  auto new_state = OpenVolume(backing, d2);
  CHECK(ReadAll(*new_state, *new_state->Find(STFSVolume::kRoot, "Account")) == second);
  // The changed block moved; the old copy is free but present.
  CHECK(d2.free_block_count >= 1u);
  StrictParse(backing->bytes, d2);
}

REX_TEST_CASE("STFS volume: more than 170 blocks uses a second hash level",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto file = volume->Create(STFSVolume::kRoot, "big", false, 0, 0);
  REQUIRE(file);
  const auto contents = Pattern(250 * 0x1000 + 123, 5);
  REQUIRE(volume->Write(*file, 0, contents));
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d1 = volume->GetDescriptor();
  CHECK(d1.total_block_count == 252u);  // directory + 251 data blocks
  VerifyHashTree(backing->bytes, d1);
  StrictParse(backing->bytes, d1);

  // Change one block in each level 0 table, commit, and check both states.
  auto changed = contents;
  changed[10] ^= 0xFF;
  changed[200 * 0x1000] ^= 0xFF;
  REQUIRE(volume->Write(*file, 10, std::span(changed).subspan(10, 1)));
  REQUIRE(volume->Write(*file, 200 * 0x1000, std::span(changed).subspan(200 * 0x1000, 1)));
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d2 = volume->GetDescriptor();
  VerifyHashTree(backing->bytes, d2);
  VerifyHashTree(backing->bytes, d1);
  auto again = OpenVolume(backing, d2);
  CHECK(ReadAll(*again, *again->Find(STFSVolume::kRoot, "big")) == changed);
  auto before = OpenVolume(backing, d1);
  CHECK(ReadAll(*before, *before->Find(STFSVolume::kRoot, "big")) == contents);
}

REX_TEST_CASE("STFS volume: freed blocks are reused only after a commit",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto a = volume->Create(STFSVolume::kRoot, "a", false, 0, 0);
  REQUIRE(a);
  REQUIRE(volume->Write(*a, 0, Pattern(3 * 0x1000, 1)));
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d1 = volume->GetDescriptor();
  REQUIRE(volume->Remove(*a));
  auto b = volume->Create(STFSVolume::kRoot, "b", false, 0, 0);
  REQUIRE(b);
  REQUIRE(volume->Write(*b, 0, Pattern(3 * 0x1000, 2)));
  // a's blocks are still the committed state, so b needed new ones.
  for (u32 block : volume->Get(*b)->blocks) CHECK(block >= d1.total_block_count);
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d2 = volume->GetDescriptor();
  CHECK(d2.free_block_count >= 3u);
  VerifyHashTree(backing->bytes, d2);
  auto c = volume->Create(STFSVolume::kRoot, "c", false, 0, 0);
  REQUIRE(c);
  REQUIRE(volume->Write(*c, 0, Pattern(0x1000, 3)));
  CHECK(volume->Get(*c)->blocks.front() < d1.total_block_count);  // a freed block, reused
  REQUIRE(CommitAndAcknowledge(*volume));
  VerifyHashTree(backing->bytes, volume->GetDescriptor());
  StrictParse(backing->bytes, volume->GetDescriptor());
}

REX_TEST_CASE("STFS volume: discard returns to the committed state", "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto a = volume->Create(STFSVolume::kRoot, "a", false, 0, 0);
  REQUIRE(a);
  const auto contents = Pattern(5000, 1);
  REQUIRE(volume->Write(*a, 0, contents));
  REQUIRE(CommitAndAcknowledge(*volume));
  REQUIRE(volume->Write(*a, 0, Pattern(5000, 99)));
  REQUIRE(volume->Create(STFSVolume::kRoot, "b", false, 0, 0));
  CHECK(volume->IsDirty());
  REQUIRE(volume->Discard());
  CHECK_FALSE(volume->IsDirty());
  CHECK_FALSE(volume->Find(STFSVolume::kRoot, "b"));
  CHECK(ReadAll(*volume, *volume->Find(STFSVolume::kRoot, "a")) == contents);
}

REX_TEST_CASE("STFS volume: length changes zero the bytes a file grows over",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto a = volume->Create(STFSVolume::kRoot, "a", false, 0, 0);
  REQUIRE(a);
  REQUIRE(volume->Write(*a, 0, Pattern(6000, 4)));
  REQUIRE(volume->SetLength(*a, 100));
  CHECK(volume->Get(*a)->blocks.size() == 1);
  REQUIRE(volume->SetLength(*a, 9000));
  auto bytes = ReadAll(*volume, *a);
  CHECK(std::all_of(bytes.begin() + 100, bytes.end(), [](u8 v) { return v == 0; }));
  REQUIRE(CommitAndAcknowledge(*volume));
  VerifyHashTree(backing->bytes, volume->GetDescriptor());
}

REX_TEST_CASE("STFS volume: names, parents and moves are checked", "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto dir = volume->Create(STFSVolume::kRoot, "dir", true, 0, 0);
  REQUIRE(dir);
  auto file = volume->Create(*dir, "file", false, 0, 0);
  REQUIRE(file);
  CHECK_FALSE(volume->Create(STFSVolume::kRoot, "DIR", false, 0, 0));  // duplicate, any case
  CHECK_FALSE(volume->Create(*file, "x", false, 0, 0));                // file as parent
  CHECK_FALSE(volume->Create(STFSVolume::kRoot, std::string(41, 'n'), false, 0, 0));
  CHECK_FALSE(volume->Create(STFSVolume::kRoot, "a\\b", false, 0, 0));
  CHECK_FALSE(volume->Remove(*dir));                                   // not empty
  CHECK_FALSE(volume->Move(*dir, *dir, "loop"));                        // into itself
  REQUIRE(volume->Move(*file, STFSVolume::kRoot, "moved"));
  REQUIRE(volume->Remove(*dir));
  REQUIRE(CommitAndAcknowledge(*volume));
  auto reopened = OpenVolume(backing, volume->GetDescriptor());
  CHECK(reopened->Find(STFSVolume::kRoot, "moved"));
  CHECK_FALSE(reopened->Find(STFSVolume::kRoot, "dir"));
}

REX_TEST_CASE("STFS volume: a directory keeps its blocks and reports overallocation",
              "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  std::vector<u16> slots;
  for (int i = 0; i < 70; ++i) {  // two directory blocks
    auto s = volume->Create(STFSVolume::kRoot, "f" + std::to_string(i), false, 0, 0);
    REQUIRE(s);
    slots.push_back(*s);
  }
  REQUIRE(CommitAndAcknowledge(*volume));
  CHECK(volume->GetDescriptor().file_table_block_count == 2);
  CHECK_FALSE(volume->GetDescriptor().flags.bits.directory_overallocated);
  for (int i = 64; i < 70; ++i) REQUIRE(volume->Remove(slots[i]));
  REQUIRE(CommitAndAcknowledge(*volume));
  const auto d = volume->GetDescriptor();
  CHECK(d.file_table_block_count == 2);
  CHECK(d.flags.bits.directory_overallocated);
  StrictParse(backing->bytes, d);
  VerifyHashTree(backing->bytes, d);
}

REX_TEST_CASE("STFS volume: a read-only format volume refuses changes", "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  STFSVolumeDescriptor d{};
  d.flags.bits.read_only_format = 1;
  auto volume = OpenVolume(backing, d, true);
  CHECK(volume->IsReadOnly());
  CHECK_FALSE(volume->Create(STFSVolume::kRoot, "a", false, 0, 0));
  CHECK(volume->GetDescriptor().flags.bits.read_only_format);
}

REX_TEST_CASE("STFS volume: corrupted hash tables are refused", "[filesystem][stfs_volume]") {
  auto backing = std::make_shared<MemoryBacking>(kHeaderSize);
  auto volume = OpenVolume(backing, STFSVolumeDescriptor{});
  auto a = volume->Create(STFSVolume::kRoot, "a", false, 0, 0);
  REQUIRE(a);
  REQUIRE(volume->Write(*a, 0, Pattern(100, 1)));
  REQUIRE(CommitAndAcknowledge(*volume));
  auto d = volume->GetDescriptor();
  d.top_hash_table_hash[0] ^= 1;
  CHECK_FALSE(STFSVolume::Open(backing, kHeaderSize, d, false));
}
