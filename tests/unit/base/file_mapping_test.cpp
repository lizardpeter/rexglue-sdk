/**
 * @file        tests/unit/base/file_mapping_test.cpp
 * @brief       Named file mappings are exclusive to their creator
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <atomic>
#include <filesystem>
#include <format>
#include <random>
#include <string>
#include <thread>

#include <rex/memory/virtual_memory.h>
#include <rex/platform.h>

#if REX_PLATFORM_LINUX && !REX_PLATFORM_ANDROID
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using rex::memory::CloseFileMappingHandle;
using rex::memory::CreateFileMappingHandle;
using rex::memory::kFileMappingHandleInvalid;
using rex::memory::PageAccess;
using rex::memory::RemapFileView;

REX_TEST_CASE("Creating a file mapping under a name that exists fails", "[base][file_mapping]") {
  const std::filesystem::path name =
      std::format("rex_file_mapping_test_{:08x}", static_cast<rex::u32>(std::random_device{}()));
  const auto first = CreateFileMappingHandle(name, 0x10000, PageAccess::kReadWrite, false);
  REQUIRE(first != kFileMappingHandleInvalid);

  const auto second = CreateFileMappingHandle(name, 0x10000, PageAccess::kReadWrite, false);
  CHECK(second == kFileMappingHandleInvalid);
  if (second != kFileMappingHandleInvalid) {
    CloseFileMappingHandle(second, name);
  }
  CloseFileMappingHandle(first, name);
}

REX_TEST_CASE("Remapping part of a view leaves the rest of it alone", "[base][file_mapping]") {
  using rex::u8;
  constexpr size_t kPage = 0x1000;
  constexpr size_t kLength = 0x1000000;
  if (rex::memory::GetPageSize() != kPage) {
    SKIP("the host cannot alias 4 KiB pages");
  }
  const std::filesystem::path name = rex::memory::CreateFileMappingName("rex_remap_test_");
  const auto mapping = CreateFileMappingHandle(name, kLength, PageAccess::kReadWrite, true);
  REQUIRE(mapping != kFileMappingHandleInvalid);
  u8* const view = static_cast<u8*>(
      rex::memory::MapFileView(mapping, nullptr, kLength, PageAccess::kReadWrite, 0));
  REQUIRE(view != nullptr);
  for (size_t page = 0; page < kLength / kPage; ++page) {
    view[page * kPage] = static_cast<u8>(page * 7);
  }
  // A protected range that the first replacement cuts in two, and one away from it.
  REQUIRE(rex::memory::Protect(view + 99 * kPage, 4 * kPage, PageAccess::kReadOnly, nullptr));
  REQUIRE(rex::memory::Protect(view + 3000 * kPage, kPage, PageAccess::kNoAccess, nullptr));

  // Other threads use the pages next to the replaced ones without a pause.
  std::atomic<bool> stop{false};
  std::atomic<rex::u32> rounds{0};
  std::thread neighbor([&] {
    while (!stop.load()) {
      auto* const before = reinterpret_cast<std::atomic<u8>*>(view + 98 * kPage + 1);
      auto* const after = reinterpret_cast<std::atomic<u8>*>(view + 116 * kPage + 1);
      before->fetch_add(1);
      after->fetch_add(1);
      rounds.fetch_add(1);
    }
  });
  while (!rounds.load()) {
    std::this_thread::yield();
  }

  for (size_t round = 0; round < 200; ++round) {
    const size_t source = 2000 + round * 3;
    // 14 pages, as XAM's micro fibers map their stacks. The place moves now and then.
    const size_t target = 100 + (round / 50) * 200;
    REQUIRE(RemapFileView(mapping, view + target * kPage, 14 * kPage, PageAccess::kReadWrite,
                          source * kPage));
    for (size_t page = 0; page < 14; ++page) {
      CHECK(view[(target + page) * kPage] == static_cast<u8>((source + page) * 7));
    }
    view[target * kPage + 5] = static_cast<u8>(round);
    CHECK(view[source * kPage + 5] == static_cast<u8>(round));
    REQUIRE(RemapFileView(mapping, view + target * kPage, 14 * kPage, PageAccess::kReadWrite,
                          target * kPage));
    CHECK(view[target * kPage] == static_cast<u8>(target * 7));
  }
  stop.store(true);
  neighbor.join();

  for (const size_t page : {size_t{0}, size_t{99}, size_t{114}, size_t{4095}}) {
    CHECK(view[page * kPage] == static_cast<u8>(page * 7));
  }
  const auto access = [&](size_t page) {
    size_t length = kPage;
    PageAccess found = PageAccess::kNoAccess;
    REQUIRE(rex::memory::QueryProtect(view + page * kPage, length, found));
    return found;
  };
  CHECK(access(99) == PageAccess::kReadOnly);
  CHECK(access(114) == PageAccess::kReadWrite);
  CHECK(access(3000) == PageAccess::kNoAccess);
  // One call may still span what the replacements split.
  CHECK(rex::memory::Protect(view + 90 * kPage, 40 * kPage, PageAccess::kReadOnly, nullptr));
  CHECK(access(90) == PageAccess::kReadOnly);
  CHECK(access(107) == PageAccess::kReadOnly);
  CHECK(access(129) == PageAccess::kReadOnly);
  CHECK(access(130) == PageAccess::kReadWrite);

  CHECK_FALSE(RemapFileView(mapping, view + 1, kPage, PageAccess::kReadWrite, 0));
  CHECK_FALSE(RemapFileView(mapping, view, kPage, PageAccess::kReadWrite, 1));
  CHECK(rex::memory::UnmapFileView(mapping, view, kLength));
  CloseFileMappingHandle(mapping, name);
}

#if REX_PLATFORM_LINUX && !REX_PLATFORM_ANDROID

namespace {

rex::u32 ReapedProcessID() {
  const pid_t child = fork();
  if (child == 0) {
    _exit(0);
  }
  int status = 0;
  waitpid(child, &status, 0);
  return static_cast<rex::u32>(child);
}

bool SharedMemoryExists(const std::string& name) {
  const int fd = shm_open(name.c_str(), O_RDONLY, 0);
  if (fd < 0) {
    return false;
  }
  close(fd);
  return true;
}

}  // namespace

REX_TEST_CASE("Creating a file mapping name puts the process ID after the prefix",
              "[base][file_mapping]") {
  const std::string name = rex::memory::CreateFileMappingName("rex_name_test_").string();
  CHECK(name.starts_with(std::format("rex_name_test_{}_", static_cast<int>(getpid()))));
  CHECK(name != rex::memory::CreateFileMappingName("rex_name_test_").string());
}

REX_TEST_CASE("Removing stale file mappings unlinks names of dead processes and keeps live ones",
              "[base][file_mapping]") {
  const std::string prefix =
      std::format("rex_stale_test_{:08x}_", static_cast<rex::u32>(std::random_device{}()));
  const std::filesystem::path dead_name = std::format("{}{}_dead", prefix, ReapedProcessID());
  const std::filesystem::path live_name = rex::memory::CreateFileMappingName(prefix);
  const std::filesystem::path other_name = std::format("rex_other_test_{}_x", ReapedProcessID());

  const auto dead = CreateFileMappingHandle(dead_name, 0x10000, PageAccess::kReadWrite, false);
  const auto live = CreateFileMappingHandle(live_name, 0x10000, PageAccess::kReadWrite, false);
  const auto other = CreateFileMappingHandle(other_name, 0x10000, PageAccess::kReadWrite, false);
  REQUIRE(dead != kFileMappingHandleInvalid);
  REQUIRE(live != kFileMappingHandleInvalid);
  REQUIRE(other != kFileMappingHandleInvalid);

  rex::memory::RemoveStaleFileMappings(prefix);

  CHECK_FALSE(SharedMemoryExists("/" + dead_name.string()));
  CHECK(SharedMemoryExists("/" + live_name.string()));
  CHECK(SharedMemoryExists("/" + other_name.string()));

  CloseFileMappingHandle(dead, dead_name);
  CloseFileMappingHandle(live, live_name);
  CloseFileMappingHandle(other, other_name);
}

#endif
