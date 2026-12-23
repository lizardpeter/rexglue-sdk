/**
 * @file        tests/unit/kernel/files_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <atomic>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <string_view>

#include <rex/filesystem/mount.h>
#include <rex/filesystem/file_system.h>
#include <rex/kernel/types/content.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/types/io.h>
#include <rex/xam/content_manager.h>
#include <rex/xam/user_profile.h>
#include <rex/kernel/object/file_object.h>
#include <rex/kernel/object/module_object.h>
#include <rex/kernel/module.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/types/status.h>
#include <rex/kernel/object/object_table.h>
#include <rex/kernel/thread_registry.h>
#include <rex/kernel/object/kernel_thread.h>

#include "kernel_fixture.h"
#include "kernel/title_state.h"
#include "xam/xam_state.h"

using rex::kernel::X_STATUS;

using rex::test::Caller;
using rex::test::KernelFixture;

namespace {
constexpr u32 kInvalidHandle = rex::kernel::X_STATUS_INVALID_HANDLE;
constexpr u32 kReadWriteAccess = 0xC0100000;
constexpr u16 kOrdinalIoCompletionType = 0x0036;
constexpr u16 kOrdinalIoFileType = 0x003E;

u32 ExportedType(Caller& c, u16 ordinal) {
  auto& runtime = c.GetRuntime();
  const auto kernel_module = runtime.GetModuleRegistry().FindKernelModule("xboxkrnl.exe");
  if (!kernel_module) {
    FAIL("the kernel module is not registered");
    return 0;
  }
  auto module = runtime.GetObjectTable().Get<rex::kernel::ModuleObject>(*kernel_module);
  REQUIRE(module);
  return module->GetVariable(ordinal);
}

u32 HeaderType(Caller& c, u32 body) {
  auto* memory = StateOf(c.GetRuntime()).GetAddressSpace();
  return *memory->TranslateVirtual<const be_u32*>(body - 8);
}

bool ObjectAlive(Caller& c, u32 address) {
  return static_cast<bool>(c.GetRuntime().GetObjectTable().GetByAddress(address));
}

void MountScratch(KernelFixture& fixture) {
  namespace fs = rex::filesystem;
  auto* file_system = StateOf(fixture.GetRuntime()).GetFileSystem();
  REQUIRE(file_system);
  REQUIRE(file_system->Mount({"\\Device\\Scratch",
                              fs::ProviderType::kHostDirectory,
                              fixture.GetRoot() / "scratch",
                              fs::MountFlags::kWritable,
                              {}}));
  REQUIRE(file_system->Link("scratch:", "\\Device\\Scratch"));
}

void WriteScratch(const std::filesystem::path& root, const char* name, std::streamsize size) {
  std::filesystem::create_directories(root / "scratch");
  std::ofstream out(root / "scratch" / name, std::ios::binary);
  const std::string bytes(static_cast<size_t>(size), 'x');
  out.write(bytes.data(), size);
}

std::atomic<u32> g_apc_calls;
std::atomic<u32> g_apc_context;
std::atomic<u32> g_apc_status_block;

u32 RecordingAPC(Caller& c) {
  g_apc_calls = 0;
  g_apc_context = 0xFFFFFFFF;
  g_apc_status_block = 0;
  return StateOf(c.GetRuntime())
      .GetFunctionDispatcher()
      ->AllocateThunk(
          +[](PPCContext& ctx, u8*) {
            ++g_apc_calls;
            g_apc_context = ctx.r3.u32;
            g_apc_status_block = ctx.r4.u32;
            ctx.r3.u64 = 0;
          },
          0);
}

u32 NewEvent(Caller& c) {
  const u32 event_ptr = c.Alloc(4);
  REQUIRE(c.Kernel("NtCreateEvent", {event_ptr, 0, 0, 0}) == 0);
  return c.Load32(event_ptr);
}

u32 DeliverAPCs(Caller& c) {
  const u32 event = NewEvent(c);
  const u32 result = c.Kernel("NtWaitForSingleObjectEx", {event, 1, 1, c.AllocQuad(-10000)});
  c.Kernel("NtClose", {event});
  return result;
}
}  // namespace

REX_TEST_CASE("files: an allocation size only truncates below the end of file", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "a.bin", 16); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\a.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 info = c.Alloc(8);
    c.Store64(info, 4096);
    CHECK(c.Kernel("NtSetInformationFile",
                   {handle, status_block, info, 8, rex::kernel::XFileAllocationInformation}) == 0);
    c.Store64(info, 8);
    CHECK(c.Kernel("NtSetInformationFile",
                   {handle, status_block, info, 8, rex::kernel::XFileAllocationInformation}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
  CHECK(std::filesystem::file_size(fixture.GetRoot() / "scratch" / "a.bin") == 8);
}

REX_TEST_CASE("files: a flush reaches the file and fails on a bad handle", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "f.bin", 16); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\f.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    CHECK(c.Kernel("NtFlushBuffersFile", {handle, status_block}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
    CHECK(c.Kernel("NtFlushBuffersFile", {handle, status_block}) == kInvalidHandle);
  });
}

REX_TEST_CASE("files: a rename onto a file needs replace existing", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root, "r1.bin", 16);
    WriteScratch(root, "r2.bin", 4);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\r1.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    constexpr std::string_view kTarget = "scratch:\\r2.bin";
    const u32 info = c.Alloc(16);
    c.Store32(info, 0);
    c.Store32(info + 4, 0);
    c.Store32(info + 8, static_cast<u32>(kTarget.size() << 16 | kTarget.size()));
    c.Store32(info + 12, c.AllocString(kTarget));
    CHECK(c.Kernel("NtSetInformationFile",
                   {handle, status_block, info, 16, rex::kernel::XFileRenameInformation}) ==
          rex::kernel::X_STATUS_OBJECT_NAME_COLLISION);
    c.Store32(info, 1);
    CHECK(c.Kernel("NtSetInformationFile",
                   {handle, status_block, info, 16, rex::kernel::XFileRenameInformation}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
  CHECK_FALSE(std::filesystem::exists(fixture.GetRoot() / "scratch" / "r1.bin"));
  CHECK(std::filesystem::file_size(fixture.GetRoot() / "scratch" / "r2.bin") == 16);
}

REX_TEST_CASE("files: create accepts ; and = and rename rejects them", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "n.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    for (const char* name : {"scratch:\\a;b.bin", "scratch:\\a=b.bin"}) {
      CHECK(c.Kernel("NtCreateFile", {handle_ptr, kReadWriteAccess, c.AllocAttributes(name),
                                      status_block, 0, 0, 3, 2, 0x20}) == 0);
      CHECK(c.Kernel("NtClose", {c.Load32(handle_ptr)}) == 0);
    }
    CHECK(c.Kernel("NtCreateFile",
                   {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\a+b.bin"),
                    status_block, 0, 0, 3, 2, 0x20}) == rex::kernel::X_STATUS_OBJECT_NAME_INVALID);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\n.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 info = c.Alloc(16);
    for (const std::string_view target :
         {"scratch:\\a;b.bin", "scratch:\\a=b.bin", "scratch:\\a+b.bin"}) {
      c.Store32(info, 1);
      c.Store32(info + 4, 0);
      c.Store32(info + 8, static_cast<u32>(target.size() << 16 | target.size()));
      c.Store32(info + 12, c.AllocString(target));
      CHECK(c.Kernel("NtSetInformationFile",
                     {handle, status_block, info, 16, rex::kernel::XFileRenameInformation}) ==
            rex::kernel::X_STATUS_OBJECT_NAME_INVALID);
    }
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: an allocation size above the end of file keeps the size", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "b.bin", 16); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\b.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 info = c.Alloc(8);
    c.Store64(info, 4096);
    CHECK(c.Kernel("NtSetInformationFile",
                   {handle, status_block, info, 8, rex::kernel::XFileAllocationInformation}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
  CHECK(std::filesystem::file_size(fixture.GetRoot() / "scratch" / "b.bin") == 16);
}

REX_TEST_CASE("files: create, positioned read, end of file and closed handle", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::ofstream out(root / "data.bin", std::ios::binary);
    const char bytes[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    out.write(bytes, sizeof(bytes));
  });
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(
        c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("game:\\data.bin"),
                                  status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 buffer = c.Alloc(16);
    CHECK(c.Kernel("NtReadFile", {handle, 0, 0, 0, status_block, buffer, 8, c.AllocQuad(0)}) == 0);
    CHECK(c.Load32(status_block + 4) == 8);
    CHECK(c.Load32(buffer) == 0x00010203);
    CHECK(c.Kernel("NtReadFile", {handle, 0, 0, 0, status_block, buffer, 8, c.AllocQuad(8)}) == 0);
    CHECK(c.Load32(buffer) == 0x08090A0B);
    CHECK(c.Kernel("NtReadFile", {handle, 0, 0, 0, status_block, buffer, 8, c.AllocQuad(16)}) ==
          rex::kernel::X_STATUS_END_OF_FILE);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
    CHECK(c.Kernel("NtReadFile", {handle, 0, 0, 0, status_block, buffer, 8, c.AllocQuad(0)}) ==
          kInvalidHandle);
  });
}

REX_TEST_CASE("files: missing file", "[kernel][files]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECK(c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("game:\\missing.bin"),
                                    status_block, 0, 0, 3, 1, 0x20}) ==
          rex::kernel::X_STATUS_OBJECT_NAME_NOT_FOUND);
  });
}

REX_TEST_CASE("files: a missing folder or device is path not found", "[kernel][files]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    const u32 info = c.Alloc(56);
    for (const char* path : {"game:\\gone\\missing.bin", "game:\\gone\\deeper\\missing.bin",
                             "nodevice:\\missing.bin"}) {
      INFO(path);
      CHECK(c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes(path), status_block,
                                      0, 0, 3, 1, 0x20}) ==
            rex::kernel::X_STATUS_OBJECT_PATH_NOT_FOUND);
      CHECK(c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes(path), status_block,
                                      0, 0, 3, 2, 0x20}) ==
            rex::kernel::X_STATUS_OBJECT_PATH_NOT_FOUND);
      CHECK(c.Kernel("NtQueryFullAttributesFile", {c.AllocAttributes(path), info}) ==
            rex::kernel::X_STATUS_OBJECT_PATH_NOT_FOUND);
    }
    CHECK(c.Kernel("NtQueryFullAttributesFile", {c.AllocAttributes("game:\\missing.bin"), info}) ==
          rex::kernel::X_STATUS_OBJECT_NAME_NOT_FOUND);
  });
}

REX_TEST_CASE("files: symbolic link and directory calls report the console statuses",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "s.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 link = c.AllocAttributes("nolink:");
    c.Store32(link + 8, 0x40);
    CHECK(c.Kernel("NtOpenSymbolicLinkObject", {handle_ptr, link}) ==
          rex::kernel::X_STATUS_OBJECT_NAME_NOT_FOUND);

    const u32 target = c.Alloc(12);
    CHECK(c.Kernel("NtQuerySymbolicLinkObject", {0x1234, target}) == kInvalidHandle);

    const u32 status_block = c.Alloc(8);
    const u32 info = c.Alloc(0x100);
    CHECK(c.Kernel("NtQueryDirectoryFile", {0x1234, 0, 0, 0, status_block, info, 0x100, 0, 0}) ==
          kInvalidHandle);

    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\s.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 file = c.Load32(handle_ptr);
    CHECK(c.Kernel("NtQuerySymbolicLinkObject", {file, target}) ==
          rex::kernel::X_STATUS_OBJECT_TYPE_MISMATCH);
    CHECK(c.Kernel("NtClose", {file}) == 0);
  });
}

REX_TEST_CASE("files: a directory query with no match is no such file only when it starts",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root, "q.bin", 4);
    std::filesystem::create_directories(root / "scratch" / "empty");
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    const u32 info = c.Alloc(0x100);
    const auto open_directory = [&](const char* path) {
      CHECKED_ELSE(c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes(path),
                                             status_block, 0, 0, 3, 1, 0x1}) == 0) {
        FAIL_CHECK("the check above failed");
        return u32{0};
      }
      return c.Load32(handle_ptr);
    };
    const auto query = [&](u32 directory, u32 restart) {
      return c.Kernel("NtQueryDirectoryFile",
                      {directory, 0, 0, 0, status_block, info, 0x100, 0, restart});
    };

    const u32 empty = open_directory("scratch:\\empty");
    if (empty == 0) {
      return;
    }
    CHECK(query(empty, 0) == rex::kernel::X_STATUS_NO_SUCH_FILE);
    CHECK(query(empty, 0) == rex::kernel::X_STATUS_NO_MORE_FILES);
    CHECK(c.Kernel("NtClose", {empty}) == 0);

    const u32 full = open_directory("scratch:\\");
    if (full == 0) {
      return;
    }
    CHECK(query(full, 0) == 0);
    u32 guard = 0;
    while (query(full, 0) == 0 && ++guard < 16) {}
    CHECK(query(full, 0) == rex::kernel::X_STATUS_NO_MORE_FILES);
    CHECK(query(full, 1) == 0);
    CHECK(c.Kernel("NtClose", {full}) == 0);
  });
}

REX_TEST_CASE("files: XexLoadImage reports the open status of a missing module",
              "[kernel][files]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 hmodule_ptr = c.Alloc(4);
    CHECK(c.Kernel("XexLoadImage", {c.AllocString("game:\\absent.xex"), 8, 0, hmodule_ptr}) ==
          rex::kernel::X_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(c.Kernel("XexLoadImage", {c.AllocString("game:\\gone\\absent.xex"), 8, 0, hmodule_ptr}) ==
          rex::kernel::X_STATUS_OBJECT_PATH_NOT_FOUND);
    CHECK(c.Kernel("XexLoadImage", {c.AllocString("nodevice:\\absent.xex"), 8, 0, hmodule_ptr}) ==
          rex::kernel::X_STATUS_OBJECT_PATH_NOT_FOUND);
    CHECK(c.Load32(hmodule_ptr) == 0);
  });
}

REX_TEST_CASE("io completion: set remove and timeout", "[kernel][files]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 port_ptr = c.Alloc(4);
    CHECKED_ELSE(c.Kernel("NtCreateIoCompletion", {port_ptr, 0x1F0003, 0, 1}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 port = c.Load32(port_ptr);
    const u32 key = c.Alloc(4);
    const u32 context = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECK(c.Kernel("NtRemoveIoCompletion", {port, key, context, status_block, c.AllocQuad(0)}) ==
          rex::kernel::X_STATUS_TIMEOUT);
    CHECK(c.Kernel("NtSetIoCompletion", {port, 11, 22, 0, 33}) == 0);
    CHECK(c.Kernel("NtRemoveIoCompletion", {port, key, context, status_block, c.AllocQuad(0)}) ==
          0);
    CHECK(c.Load32(key) == 11);
    CHECK(c.Load32(context) == 22);
    CHECK(c.Load32(status_block + 4) == 33);
    CHECK(c.Kernel("NtClose", {port}) == 0);
  });
}

REX_TEST_CASE("files: a file object has a guest body that ObDereferenceObject destroys",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "o.bin", 16); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    const u32 object_ptr = c.Alloc(4);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\o.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 file_type = ExportedType(c, kOrdinalIoFileType);
    REQUIRE(file_type != 0);
    CHECKED_ELSE(c.Kernel("ObReferenceObjectByHandle", {handle, file_type, object_ptr}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 body = c.Load32(object_ptr);
    CHECK(body != 0);
    CHECK(HeaderType(c, body) == file_type);
    auto* memory = StateOf(c.GetRuntime()).GetAddressSpace();
    CHECK(static_cast<u16>(*memory->TranslateVirtual<const be_u16*>(body)) ==
          rex::kernel::kFileObjectTypeId);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
    CHECK(ObjectAlive(c, body));
    CHECK(c.Kernel("ObDereferenceObject", {body}) == 0);
    CHECK_FALSE(ObjectAlive(c, body));
  });
}

REX_TEST_CASE(
    "io completion: an IO completion object has a guest body that ObDereferenceObject "
    "destroys",
    "[kernel][files]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 port_ptr = c.Alloc(4);
    const u32 object_ptr = c.Alloc(4);
    CHECKED_ELSE(c.Kernel("NtCreateIoCompletion", {port_ptr, 0x1F0003, 0, 1}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 port = c.Load32(port_ptr);
    const u32 port_type = ExportedType(c, kOrdinalIoCompletionType);
    REQUIRE(port_type != 0);
    CHECKED_ELSE(c.Kernel("ObReferenceObjectByHandle", {port, port_type, object_ptr}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 body = c.Load32(object_ptr);
    CHECK(body != 0);
    CHECK(HeaderType(c, body) == port_type);
    CHECK(c.Kernel("NtClose", {port}) == 0);
    CHECK(ObjectAlive(c, body));
    CHECK(c.Kernel("ObDereferenceObject", {body}) == 0);
    CHECK_FALSE(ObjectAlive(c, body));
  });
}

REX_TEST_CASE("files: NtCreateIoCompletion initializes the queue header of its body",
              "[kernel][files]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    for (const u32 concurrent : {0u, 3u}) {
      const u32 port_ptr = c.Alloc(4);
      const u32 object_ptr = c.Alloc(4);
      CHECKED_ELSE(c.Kernel("NtCreateIoCompletion", {port_ptr, 0x1F0003, 0, concurrent}) == 0) {
        FAIL_CHECK("the check above failed");
        return;
      }
      CHECKED_ELSE(c.Kernel("ObReferenceObjectByHandle", {c.Load32(port_ptr), 0, object_ptr}) ==
                   0) {
        FAIL_CHECK("the check above failed");
        return;
      }
      const u32 body = c.Load32(object_ptr);
      REQUIRE(body != 0);
      CHECK(c.Load8(body) == 4);
      CHECK(c.Load32(body + 4) == 0);
      CHECK(c.Load32(body + 0x8) == body + 0x8);
      CHECK(c.Load32(body + 0xC) == body + 0x8);
      CHECK(c.Load32(body + 0x10) == body + 0x10);
      CHECK(c.Load32(body + 0x14) == body + 0x10);
      CHECK(c.Load32(body + 0x18) == 0);
      CHECK(c.Load32(body + 0x1C) == (concurrent ? concurrent : 1));
      CHECK(c.Load32(body + 0x20) == body + 0x20);
      CHECK(c.Load32(body + 0x24) == body + 0x20);
    }
  });
}

REX_TEST_CASE("files: NtCreateFile initializes the file object body", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "b.bin", 16); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    for (const u32 options : {0x20u, 0x82Cu}) {
      const u32 handle_ptr = c.Alloc(4);
      const u32 object_ptr = c.Alloc(4);
      CHECKED_ELSE(c.Kernel("NtCreateFile",
                            {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\b.bin"),
                             c.Alloc(8), 0, 0, 3, 1, options}) == 0) {
        FAIL_CHECK("the check above failed");
        return;
      }
      CHECKED_ELSE(c.Kernel("ObReferenceObjectByHandle", {c.Load32(handle_ptr), 0, object_ptr}) ==
                   0) {
        FAIL_CHECK("the check above failed");
        return;
      }
      const u32 body = c.Load32(object_ptr);
      REQUIRE(body != 0);
      CHECK(c.Load8(body + 2) == (options == 0x20u ? 0x01 : 0x4D));
      CHECK(c.Load32(body + 4) == 0);
      CHECK(c.Load32(body + 0x1C) == 0);
      CHECK(c.Load32(body + 0x24) == 0xFFFFFFFF);
      CHECK(c.Load8(body + 0x28) == 1);
      CHECK(c.Load32(body + 0x30) == body + 0x30);
      CHECK(c.Load32(body + 0x34) == body + 0x30);
      CHECK(c.Load8(body + 0x38) == 0);
      CHECK(c.Load32(body + 0x3C) == 1);
      CHECK(c.Load32(body + 0x40) == body + 0x40);
      CHECK(c.Load32(body + 0x44) == body + 0x40);
      CHECK(c.Load8(body + 0x58) == 2);
    }
  });
}

REX_TEST_CASE("files: a file opened relative to a directory points at its body",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "s.bin", 12); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 object_ptr = c.Alloc(4);
    CHECKED_ELSE(c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("scratch:\\"),
                                           c.Alloc(8), 0, 0, 3, 1, 0x1}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 directory = c.Load32(handle_ptr);
    CHECKED_ELSE(c.Kernel("ObReferenceObjectByHandle", {directory, 0, object_ptr}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 directory_body = c.Load32(object_ptr);
    const u32 attributes = c.AllocAttributes("s.bin");
    c.Store32(attributes, directory);
    CHECKED_ELSE(c.Kernel("NtCreateFile", {handle_ptr, kReadWriteAccess, attributes, c.Alloc(8), 0,
                                           0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    CHECKED_ELSE(c.Kernel("ObReferenceObjectByHandle", {c.Load32(handle_ptr), 0, object_ptr}) ==
                 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    CHECK(c.Load32(c.Load32(object_ptr) + 0x1C) == directory_body);
  });
}

REX_TEST_CASE("files: sequential reads advance the position", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::ofstream out(root / "seq.bin", std::ios::binary);
    const char bytes[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    out.write(bytes, sizeof(bytes));
  });
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(
        c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("game:\\seq.bin"),
                                  status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 buffer = c.Alloc(4);
    CHECK(c.Kernel("NtReadFile", {handle, 0, 0, 0, status_block, buffer, 4, 0}) == 0);
    CHECK(c.Load32(buffer) == 0x00010203);
    CHECK(c.Kernel("NtReadFile", {handle, 0, 0, 0, status_block, buffer, 4, 0}) == 0);
    CHECK(c.Load32(buffer) == 0x04050607);
    c.Kernel("NtClose", {handle});
  });
}

REX_TEST_CASE("files: full attributes report the size", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::ofstream out(root / "size.bin", std::ios::binary);
    const char bytes[16] = {};
    out.write(bytes, sizeof(bytes));
  });
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 info = c.Alloc(0x38);
    CHECK(c.Kernel("NtQueryFullAttributesFile", {c.AllocAttributes("game:\\size.bin"), info}) == 0);
    CHECK(c.Load32(info + 0x2C) == 16);
  });
}

REX_TEST_CASE("files: a creation disposition above overwrite if is an invalid parameter",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "d.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    for (const u32 disposition : {6u, 0x101u}) {
      CHECK(c.Kernel("NtCreateFile",
                     {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\d.bin"),
                      status_block, 0, 0, 3, disposition, 0x20}) ==
            rex::kernel::X_STATUS_INVALID_PARAMETER);
    }
  });
}

REX_TEST_CASE("files: XamContentCreate fails when the content header cannot be written",
              "[kernel][files][content]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([&fixture](Caller& c) {
    constexpr u32 kTitleId = 0x52455831;
    const u64 xuid = rex::xam::CurrentXAM().GetUserProfile().GetXUID();
    const auto header_path = fixture.GetRoot() / std::format("{:016X}", xuid) /
                             std::format("{:08X}", kTitleId) / "Headers" /
                             std::format("{:08X}", 1u) / "rexsave.header";
    std::filesystem::create_directories(header_path);

    using rex::kernel::XCONTENT_AGGREGATE_DATA;
    const u32 data = c.Alloc(sizeof(XCONTENT_AGGREGATE_DATA));
    auto* host =
        StateOf(c.GetRuntime()).GetAddressSpace()->TranslateVirtual<XCONTENT_AGGREGATE_DATA*>(data);
    std::memset(static_cast<void*>(host), 0, sizeof(XCONTENT_AGGREGATE_DATA));
    host->device_id = 1;
    host->content_type = rex::kernel::XContentType::kSavedGame;
    std::memcpy(host->file_name_raw, "rexsave", 7);
    host->xuid = xuid;
    host->title_id = kTitleId;
    const u32 root = c.AllocString("save");

    const auto package_path = fixture.GetRoot() / std::format("{:016X}", xuid) /
                              std::format("{:08X}", kTitleId) / std::format("{:08X}", 1u) /
                              "rexsave";
    REQUIRE_FALSE(std::filesystem::exists(package_path));

    CHECK(c.XAM("XamContentCreateInternal", {root, data, 1, 0, 0, 0, 0, 0}) != 0);
    CHECK_FALSE(c.GetRuntime().GetContentManager().IsContentOpen(*host));
    CHECK_FALSE(std::filesystem::exists(package_path));
  });
}

REX_TEST_CASE("files: content is found under folders whose names differ in case",
              "[kernel][files][content][case]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([&fixture](Caller& c) {
    constexpr u32 kTitleId = 0xABCDEF01;
    constexpr u64 kXUID = 0xABCDEF0123456789;
    const auto title_dir = fixture.GetRoot() / "abcdef0123456789" / "abcdef01";
    std::filesystem::create_directories(title_dir / "00000001" / "ReXSave");
    std::filesystem::create_directories(title_dir / "headers" / "00000001");

    rex::kernel::XCONTENT_AGGREGATE_DATA data{};
    data.device_id = 1;
    data.content_type = rex::kernel::XContentType::kSavedGame;
    std::memcpy(data.file_name_raw, "rexsave", 7);
    data.xuid = kXUID;
    data.title_id = kTitleId;
    CHECK(c.GetRuntime().GetContentManager().HasContent(kXUID, data));
  });
}

REX_TEST_CASE("files: deleting a symbolic link names it as creating it does",
              "[kernel][files][case]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const auto ansi = [&c](std::string_view text) {
      const u32 address = c.Alloc(8);
      c.Store32(address, (static_cast<u32>(text.size()) << 16) | static_cast<u32>(text.size() + 1));
      c.Store32(address + 4, c.AllocString(text));
      return address;
    };
    const u32 target = ansi("\\Device\\Harddisk0\\Partition1");
    CHECK(c.Kernel("ObCreateSymbolicLink", {ansi("\\??\\Linked:"), target}) == 0);
    CHECK(c.Kernel("ObDeleteSymbolicLink", {ansi("\\??\\LINKED:")}) == 0);
    CHECK(c.Kernel("ObDeleteSymbolicLink", {ansi("\\??\\Linked:")}) != 0);
  });
}

REX_TEST_CASE("files: closing content with no link leaves other files open",
              "[kernel][files][content]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "k.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\k.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    c.GetRuntime().GetContentManager().CloseOpenedFilesFromContent("nolink");
    CHECK(c.GetRuntime().GetObjectTable().Get(handle));
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: closing content leaves a sibling root that shares its prefix open",
              "[kernel][files][content]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root / "conta");
    std::filesystem::create_directories(root / "contab");
    std::ofstream(root / "contab" / "k.bin", std::ios::binary) << "xxxx";
  });
  namespace fs = rex::filesystem;
  auto* file_system = StateOf(fixture.GetRuntime()).GetFileSystem();
  REQUIRE(file_system);
  REQUIRE(file_system->Mount({"\\Device\\ContA",
                              fs::ProviderType::kHostDirectory,
                              fixture.GetRoot() / "conta",
                              fs::MountFlags::kWritable,
                              {}}));
  REQUIRE(file_system->Mount({"\\Device\\ContAB",
                              fs::ProviderType::kHostDirectory,
                              fixture.GetRoot() / "contab",
                              fs::MountFlags::kWritable,
                              {}}));
  REQUIRE(file_system->Link("conta:", "\\Device\\ContA"));
  REQUIRE(file_system->Link("contab:", "\\Device\\ContAB"));
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(
        c.Kernel("NtCreateFile", {handle_ptr, kReadWriteAccess, c.AllocAttributes("contab:\\k.bin"),
                                  status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    c.GetRuntime().GetContentManager().CloseOpenedFilesFromContent("conta");
    CHECK(c.GetRuntime().GetObjectTable().Get(handle));
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE(
    "files: closing content closes a file when the link target is cased differently than the mount",
    "[kernel][files][content][case]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root / "conta");
    std::ofstream(root / "conta" / "k.bin", std::ios::binary) << "xxxx";
  });
  namespace fs = rex::filesystem;
  auto* file_system = StateOf(fixture.GetRuntime()).GetFileSystem();
  REQUIRE(file_system);
  REQUIRE(file_system->Mount({"\\Device\\ContA",
                              fs::ProviderType::kHostDirectory,
                              fixture.GetRoot() / "conta",
                              fs::MountFlags::kWritable,
                              {}}));
  REQUIRE(file_system->Link("conta:", "\\DEVICE\\CONTA"));
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(
        c.Kernel("NtCreateFile", {handle_ptr, kReadWriteAccess, c.AllocAttributes("conta:\\k.bin"),
                                  status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    c.GetRuntime().GetContentManager().CloseOpenedFilesFromContent("conta");
    CHECK_FALSE(c.GetRuntime().GetObjectTable().Get(handle));
  });
}

REX_TEST_CASE("files: an open with a root handle that does not resolve is an invalid handle",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "h.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    const u32 attributes = c.AllocAttributes("h.bin");
    c.Store32(attributes, 0x1234);
    CHECK(c.Kernel("NtCreateFile", {handle_ptr, kReadWriteAccess, attributes, status_block, 0, 0, 3,
                                    1, 0x20}) == kInvalidHandle);
    const u32 info = c.Alloc(56);
    CHECK(c.Kernel("NtQueryFullAttributesFile", {attributes, info}) == kInvalidHandle);
  });
}

REX_TEST_CASE("files: full attributes resolve a name under a root directory", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "s.bin", 12); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("scratch:\\"),
                                           status_block, 0, 0, 3, 1, 0x1}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 directory = c.Load32(handle_ptr);
    const u32 attributes = c.AllocAttributes("s.bin");
    c.Store32(attributes, directory);
    const u32 info = c.Alloc(56);
    CHECK(c.Kernel("NtQueryFullAttributesFile", {attributes, info}) == 0);
    CHECK(c.Load32(info + 44) == 12);
    CHECK(c.Kernel("NtClose", {directory}) == 0);
  });
}

REX_TEST_CASE("files: a symbolic link open ignores its root directory", "[kernel][files]") {
  KernelFixture fixture;
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 attributes = c.AllocAttributes("scratch:");
    c.Store32(attributes, 0x1234);
    c.Store32(attributes + 8, 0x40);
    CHECK(c.Kernel("NtOpenSymbolicLinkObject", {handle_ptr, attributes}) == 0);
    CHECK(c.Kernel("NtClose", {c.Load32(handle_ptr)}) == 0);
  });
}

REX_TEST_CASE("files: a symbolic link open takes any attributes", "[kernel][files]") {
  KernelFixture fixture;
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    for (const u32 flags : {0u, 0x240u}) {
      const u32 attributes = c.AllocAttributes("scratch:");
      c.Store32(attributes + 8, flags);
      CHECK(c.Kernel("NtOpenSymbolicLinkObject", {handle_ptr, attributes}) == 0);
      CHECK(c.Kernel("NtClose", {c.Load32(handle_ptr)}) == 0);
    }
  });
}

REX_TEST_CASE("files: a file path with the device prefix resolves like the bare path",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "s.bin", 12); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("\\??\\scratch:\\s.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    CHECK(c.Kernel("NtClose", {c.Load32(handle_ptr)}) == 0);
    const u32 info = c.Alloc(56);
    CHECK(c.Kernel("NtQueryFullAttributesFile",
                   {c.AllocAttributes("\\??\\scratch:\\s.bin"), info}) == 0);
    CHECK(c.Load32(info + 44) == 12);
    const u32 link = c.AllocAttributes("\\??\\scratch:");
    c.Store32(link + 8, 0x40);
    CHECK(c.Kernel("NtOpenSymbolicLinkObject", {handle_ptr, link}) == 0);
    CHECK(c.Kernel("NtClose", {c.Load32(handle_ptr)}) == 0);
  });
}

REX_TEST_CASE("files: an invalid information class is refused and the mode class checks its length",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "m.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\m.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 info = c.Alloc(8);
    CHECK(c.Kernel("NtQueryInformationFile", {handle, status_block, info, 8, 0x7F}) ==
          rex::kernel::X_STATUS_INVALID_INFO_CLASS);
    c.Store32(info, 0);
    CHECK(c.Kernel("NtSetInformationFile",
                   {handle, status_block, info, 3, rex::kernel::XFileModeInformation}) ==
          rex::kernel::X_STATUS_INFO_LENGTH_MISMATCH);
    CHECK(c.Kernel("NtSetInformationFile",
                   {handle, status_block, info, 4, rex::kernel::XFileModeInformation}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: a seek moves from each origin and sets the length there", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "p.bin", 10); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using rex::kernel::SeekOrigin;
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\p.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    {
      auto file = c.GetRuntime().GetObjectTable().Get<rex::kernel::FileObject>(handle);
      REQUIRE(file);
      CHECK(file->Seek(4, SeekOrigin::kBegin) == 4);
      CHECK(file->Seek(3, SeekOrigin::kCurrent) == 7);
      CHECK(file->Seek(-2, SeekOrigin::kCurrent) == 5);
      CHECK(file->Seek(-1, SeekOrigin::kEnd) == 9);
      CHECK(file->GetPosition() == 9);
      CHECK(file->SetLengthToPosition() == rex::kernel::X_STATUS_SUCCESS);
    }
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
  CHECK(std::filesystem::file_size(fixture.GetRoot() / "scratch" / "p.bin") == 9);
}

REX_TEST_CASE("files: a read queues its APC without a context", "[kernel][files][apc]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "r.bin", 8); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 routine = RecordingAPC(c);
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile",
                          {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\r.bin"),
                           status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 buffer = c.Alloc(4);
    CHECK(c.Kernel("NtReadFile", {handle, 0, routine, 0, status_block, buffer, 4, 0}) == 0);
    CHECK(DeliverAPCs(c) == rex::kernel::X_STATUS_USER_APC);
    CHECK(g_apc_calls == 1);
    CHECK(g_apc_context == 0);
    CHECK(g_apc_status_block == status_block);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: a failed write queues no APC", "[kernel][files][apc]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "w.bin", 8); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 routine = RecordingAPC(c);
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(
        c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("scratch:\\w.bin"),
                                  status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 handle = c.Load32(handle_ptr);
    const u32 buffer = c.Alloc(4);
    CHECK(c.Kernel("NtWriteFile", {handle, 0, routine, 0x1234, status_block, buffer, 4, 0}) != 0);
    CHECK(DeliverAPCs(c) == rex::kernel::X_STATUS_TIMEOUT);
    CHECK(g_apc_calls == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: a directory query signals its event and queues its APC",
              "[kernel][files][apc]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "d.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 routine = RecordingAPC(c);
    const u32 handle_ptr = c.Alloc(4);
    const u32 status_block = c.Alloc(8);
    CHECKED_ELSE(c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("scratch:\\"),
                                           status_block, 0, 0, 3, 1, 0x1}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 directory = c.Load32(handle_ptr);
    const u32 event = NewEvent(c);
    const u32 info = c.Alloc(0x100);
    CHECK(c.Kernel("NtQueryDirectoryFile",
                   {directory, event, routine, 0, status_block, info, 0x100, 0, 0}) == 0);
    CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) == 0);
    CHECK(DeliverAPCs(c) == rex::kernel::X_STATUS_USER_APC);
    CHECK(g_apc_calls == 1);
    CHECK(g_apc_status_block == status_block);
    CHECK(c.Kernel("NtClose", {event}) == 0);
    CHECK(c.Kernel("NtClose", {directory}) == 0);
  });
}

REX_TEST_CASE(
    "files: a device control writes its status block, signals its event and queues its "
    "APC",
    "[kernel][files][apc]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::ofstream out(root / "data.bin", std::ios::binary);
    out.write("0123456789ABCDEF", 16);
  });
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 routine = RecordingAPC(c);
    const u32 status_block = c.Alloc(8);
    c.Store32(status_block, 0xFFFFFFFF);
    c.Store32(status_block + 4, 0xFFFFFFFF);
    const u32 event = NewEvent(c);
    const u32 geometry = c.Alloc(8);
    CHECK(c.Kernel("NtDeviceIoControlFile", {0, event, routine, 0, status_block, 0x70000, 0, 0,
                                             geometry, 8}) == kInvalidHandle);
    const u32 handle_ptr = c.Alloc(4);
    CHECKED_ELSE(
        c.Kernel("NtCreateFile", {handle_ptr, 0x80100000, c.AllocAttributes("game:\\data.bin"),
                                  status_block, 0, 0, 3, 1, 0x20}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 device = c.Load32(handle_ptr);
    CHECK(c.Kernel("NtDeviceIoControlFile",
                   {device, event, routine, 0, status_block, 0x70000, 0, 0, geometry, 8}) == 0);
    CHECK(c.Load32(status_block) == 0);
    CHECK(c.Load32(status_block + 4) == 8);
    CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) == 0);
    CHECK(DeliverAPCs(c) == rex::kernel::X_STATUS_USER_APC);
    CHECK(g_apc_calls == 1);
    CHECK(g_apc_status_block == status_block);
    CHECK(c.Kernel("NtClose", {event}) == 0);
    CHECK(c.Kernel("NtClose", {device}) == 0);
  });
}

namespace {
constexpr u32 kPrefill = 0xA5A5A5A5;

u32 OpenScratch(Caller& c, const char* path, u32 create_options) {
  const u32 handle_ptr = c.Alloc(4);
  const u32 status_block = c.Alloc(8);
  CHECKED_ELSE(c.Kernel("NtCreateFile", {handle_ptr, kReadWriteAccess, c.AllocAttributes(path),
                                         status_block, 0, 0, 3, 1, create_options}) == 0) {
    FAIL_CHECK("the check above failed");
    return 0;
  }
  return c.Load32(handle_ptr);
}

u32 PrefilledBlock(Caller& c) {
  const u32 block = c.Alloc(8);
  c.Store32(block, kPrefill);
  c.Store32(block + 4, kPrefill);
  return block;
}
}  // namespace

REX_TEST_CASE("files: an async read returns its status and completes", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "a.bin", 8); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle = OpenScratch(c, "scratch:\\a.bin", 0);
    const u32 event = NewEvent(c);
    const u32 block = PrefilledBlock(c);
    const u32 buffer = c.Alloc(8);
    CHECK(c.Kernel("NtReadFile", {handle, event, 0, 0, block, buffer, 8, c.AllocQuad(0)}) == 0);
    CHECK(c.Load32(block) == 0);
    CHECK(c.Load32(block + 4) == 8);
    CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) == 0);
    CHECK(c.Kernel("NtClose", {event}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: an async read at end of file leaves its block and event alone",
              "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "e.bin", 8); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle = OpenScratch(c, "scratch:\\e.bin", 0);
    const u32 event = NewEvent(c);
    const u32 block = PrefilledBlock(c);
    const u32 buffer = c.Alloc(8);
    CHECK(c.Kernel("NtReadFile", {handle, event, 0, 0, block, buffer, 8, c.AllocQuad(8)}) ==
          rex::kernel::X_STATUS_END_OF_FILE);
    CHECK(c.Load32(block) == kPrefill);
    CHECK(c.Load32(block + 4) == kPrefill);
    CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) ==
          rex::kernel::X_STATUS_TIMEOUT);
    CHECK(c.Kernel("NtClose", {event}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: an async write returns its status", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "s.bin", 8); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle = OpenScratch(c, "scratch:\\s.bin", 0);
    const u32 block = PrefilledBlock(c);
    const u32 buffer = c.Alloc(4);
    CHECK(c.Kernel("NtWriteFile", {handle, 0, 0, 0, block, buffer, 4, c.AllocQuad(0)}) == 0);
    CHECK(c.Load32(block) == 0);
    CHECK(c.Load32(block + 4) == 4);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("files: a synchronous read error leaves its block alone", "[kernel][files]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "y.bin", 8); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle = OpenScratch(c, "scratch:\\y.bin", 0x20);
    const u32 block = PrefilledBlock(c);
    const u32 buffer = c.Alloc(8);
    CHECK(c.Kernel("NtReadFile", {handle, 0, 0, 0, block, buffer, 8, c.AllocQuad(8)}) ==
          rex::kernel::X_STATUS_END_OF_FILE);
    CHECK(c.Load32(block) == kPrefill);
    CHECK(c.Load32(block + 4) == kPrefill);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

namespace {

u64 LoadGuestTime(Caller& c, u32 address) {
  return (static_cast<u64>(c.Load32(address)) << 32) | c.Load32(address + 4);
}

}  // namespace

REX_TEST_CASE(
    "files: a file time reads back the same through GetFileAttributesExA and FindFirstFileA",
    "[kernel][files][xam]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "t.bin", 4); });
  MountScratch(fixture);
  auto stat = StateOf(fixture.GetRuntime()).GetFileSystem()->Stat("scratch:\\t.bin");
  REQUIRE(stat);
  const u64 write_time = stat->write_time;
  REQUIRE((write_time >> 32) != (write_time & 0xFFFFFFFF));
  fixture.RunOnGuestThread([&](Caller& c) {
    const u32 info = c.Alloc(36);
    CHECK(c.XAM("GetFileAttributesExA", {0, c.AllocString("scratch:\\t.bin"), info}) == 1);
    CHECK(LoadGuestTime(c, info + 4) == stat->create_time);
    CHECK(LoadGuestTime(c, info + 12) == stat->access_time);
    CHECK(LoadGuestTime(c, info + 20) == write_time);

    const u32 find = c.Alloc(0x140);
    const u32 handle = c.XAM("FindFirstFileA", {c.AllocString("scratch:\\t.bin"), find});
    REQUIRE(handle != rex::kernel::kXInvalidHandleValue);
    CHECK(LoadGuestTime(c, find + 4) == stat->create_time);
    CHECK(LoadGuestTime(c, find + 12) == stat->access_time);
    CHECK(LoadGuestTime(c, find + 20) == write_time);
    c.Kernel("NtClose", {handle});
  });
}

REX_TEST_CASE("files: CompareFileTime orders two times that differ only in the high half",
              "[kernel][files][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 lower = c.AllocQuad(0x0000000100000005);
    const u32 higher = c.AllocQuad(0x0000000200000005);
    CHECK(c.XAM("CompareFileTime", {lower, higher}) == 0xFFFFFFFFu);
    CHECK(c.XAM("CompareFileTime", {higher, lower}) == 1);
    CHECK(c.XAM("CompareFileTime", {lower, lower}) == 0);
    const u32 low_big = c.AllocQuad(0x00000001FFFFFFFF);
    CHECK(c.XAM("CompareFileTime", {low_big, higher}) == 0xFFFFFFFFu);
  });
}

namespace {

u32 NtToDos(rex::kernel::X_STATUS status) {
  return rex::kernel::xboxkrnl::RtlNtStatusToDosError(status);
}

rex::kernel::ICallingThread& CallingThread(Caller& c) {
  return *c.GetRuntime().GetThreadRegistry().GetCallingThread();
}

constexpr u32 kSentinelError = 0x4321;

}  // namespace

REX_TEST_CASE("files: CreateDirectoryA creates one level and fails on a missing parent",
              "[kernel][files][xam]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "t.bin", 4); });
  MountScratch(fixture);
  auto* file_system = StateOf(fixture.GetRuntime()).GetFileSystem();
  fixture.RunOnGuestThread([&](Caller& c) {
    CallingThread(c).SetLastError(kSentinelError);
    CHECK(c.XAM("CreateDirectoryA", {c.AllocString("scratch:\\one"), 0}) == 1);
    CHECK(file_system->Stat("scratch:\\one"));

    CallingThread(c).SetLastError(kSentinelError);
    CHECK(c.XAM("CreateDirectoryA", {c.AllocString("scratch:\\missing\\two"), 0}) == 0);
    CHECK(CallingThread(c).GetLastError() == NtToDos(rex::kernel::X_STATUS_OBJECT_PATH_NOT_FOUND));
    CHECK_FALSE(file_system->Stat("scratch:\\missing"));
  });
}

REX_TEST_CASE("files: CreateDirectoryA fails on an existing folder or file",
              "[kernel][files][xam]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "t.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    CHECK(c.XAM("CreateDirectoryA", {c.AllocString("scratch:\\dir"), 0}) == 1);
    CallingThread(c).SetLastError(kSentinelError);
    CHECK(c.XAM("CreateDirectoryA", {c.AllocString("scratch:\\dir"), 0}) == 0);
    CHECK(CallingThread(c).GetLastError() == NtToDos(rex::kernel::X_STATUS_OBJECT_NAME_COLLISION));
    CallingThread(c).SetLastError(kSentinelError);
    CHECK(c.XAM("CreateDirectoryA", {c.AllocString("scratch:\\t.bin"), 0}) == 0);
    CHECK(CallingThread(c).GetLastError() == NtToDos(rex::kernel::X_STATUS_OBJECT_NAME_COLLISION));
  });
}

REX_TEST_CASE("files: GetFileAttributesExA on a missing file sets the last error",
              "[kernel][files][xam]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root, "t.bin", 4); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 info = c.Alloc(36);
    CallingThread(c).SetLastError(kSentinelError);
    CHECK(c.XAM("GetFileAttributesExA", {0, c.AllocString("scratch:\\absent.bin"), info}) == 0);
    CHECK(CallingThread(c).GetLastError() == NtToDos(rex::kernel::X_STATUS_OBJECT_NAME_NOT_FOUND));
  });
}


// Authored Metro runtime regression cases using the pinned SDK's actual
// guest-thread, export-call, mapped memory and filesystem fixture.
REX_TEST_CASE("metro_io_runtime: device controls reject unsupported and invalid buffers",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root, "device.bin", 32);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 iosb = c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",
        {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\device.bin"),
         iosb, 0, 0, 3, 1, 0x20}) == 0);
    const u32 handle = c.Load32(handle_ptr);
    const u32 output = rex::test::PutFilled(c, 32);
    const u32 input = rex::test::PutFilled(c, 32);
    const u32 event = NewEvent(c);
    auto reset = [&] {
      c.Store32(iosb, 0x12345678);
      c.Store32(iosb+4, 0xabcdef01);
      c.Store32(output, 0xdeadbeef);
      c.Store32(output+4, 0xcafebabe);
    };
    auto unchanged = [&] {
      CHECK(c.Load32(iosb) == 0x12345678);
      CHECK(c.Load32(iosb+4) == 0xabcdef01);
      CHECK(c.Load32(output) == 0xdeadbeef);
      CHECK(c.Load32(output+4) == 0xcafebabe);
      CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) ==
            rex::kernel::X_STATUS_TIMEOUT);
    };
    reset();
    for (u32 code : {0x4D028u, 0x24010u, 0x2D000Cu, 0xFFFFFFFFu}) {
      CHECK(c.Kernel("NtDeviceIoControlFile",
            {handle, event, 0, 0, iosb, code, input, 32, output, 32}) ==
            rex::kernel::X_STATUS_NOT_SUPPORTED);
      unchanged();
    }
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, output, 4}) ==
          rex::kernel::X_STATUS_BUFFER_TOO_SMALL);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, 0, 8}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, iosb, 8}) ==
          rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, 0x1234, 0, 0, iosb, 0x70000, 0, 0, output, 8}) ==
          rex::kernel::X_STATUS_INVALID_HANDLE);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, output, 8}) == 0);
    CHECK(c.Load32(output) == 0x7f8);
    CHECK(c.Load32(output+4) == 512);
    CHECK(c.Load32(iosb) == 0);
    CHECK(c.Load32(iosb+4) == 8);
    CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) == 0);
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, 0, 0, 0, iosb, 0x74004, 0, 0, output, 16}) == 0);
    CHECK(c.Load32(output) == 0);
    CHECK(c.Load32(output+4) == 0);
    CHECK(c.Load32(output+8) == 0);
    CHECK(c.Load32(output+12) == 0xff000);
    CHECK(c.Load32(iosb+4) == 16);
    CHECK(c.Kernel("NtClose", {event}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("metro_io_runtime: explicit read and write positions own the shared cursor",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root / "scratch");
    std::ofstream out(root / "scratch" / "cursor.bin", std::ios::binary);
    const char bytes[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    out.write(bytes,sizeof(bytes));
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 h = c.Alloc(4), iosb = c.Alloc(8), data = c.Alloc(16);
    REQUIRE(c.Kernel("NtCreateFile",
        {h, kReadWriteAccess, c.AllocAttributes("scratch:\\cursor.bin"),
         iosb, 0, 0, 3, 1, 0x20}) == 0);
    const u32 handle=c.Load32(h);
    auto read = [&](u32 offset) {
      return c.Kernel("NtReadFile", {handle,0,0,0,iosb,data,4,offset});
    };
    REQUIRE(read(c.AllocQuad(8)) == 0);
    CHECK(c.Load32(data) == 0x08090a0b);
    REQUIRE(read(c.AllocQuad(0)) == 0);
    CHECK(c.Load32(data) == 0x00010203);
    REQUIRE(read(0) == 0);
    CHECK(c.Load32(data) == 0x04050607);
    c.Store32(data,0xdeadbeef);
    REQUIRE(c.Kernel("NtWriteFile", {handle,0,0,0,iosb,data,4,c.AllocQuad(0)}) == 0);
    REQUIRE(read(0) == 0);
    CHECK(c.Load32(data) == 0x04050607);
    REQUIRE(read(c.AllocQuad(0)) == 0);
    CHECK(c.Load32(data) == 0xdeadbeef);
    // A failed pointer check must not consume the file cursor.
    CHECK(c.Kernel("NtReadFile", {handle,0,0,0,iosb,data,4,0xFFFFFFFC}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtReadFile", {handle,0,0,0,0xFFFFFFFC,data,4,0}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    REQUIRE(read(0) == 0);
    CHECK(c.Load32(data) == 0x04050607);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}


REX_TEST_CASE("metro_io_runtime: checked create arguments and honest dismount status",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root, "storage.bin", 32);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 h=c.Alloc(4), iosb=c.Alloc(8);
    const u32 attrs=c.AllocAttributes("scratch:\\storage.bin");
    const u32 name=c.Load32(attrs+4);
    auto open=[&](u32 out,u32 attributes,u32 status) {
      return c.Kernel("NtCreateFile",
          {out,kReadWriteAccess,attributes,status,0,0,3,1,0x20});
    };
    auto unchanged=[&] {
      CHECK(c.Load32(h)==0xdeadbeef);
      CHECK(c.Load32(iosb)==0x12345678);
      CHECK(c.Load32(iosb+4)==0xabcdef01);
    };
    c.Store32(h,0xdeadbeef); c.Store32(iosb,0x12345678);
    c.Store32(iosb+4,0xabcdef01);
    CHECK(open(0,attrs,iosb)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    CHECK(open(0xfffffffc,attrs,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(open(h,0xfffffffc,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(open(h,attrs,0xfffffffc)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(open(iosb,attrs,iosb)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    c.Store32(attrs+4,0xfffffffc);
    CHECK(open(h,attrs,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    c.Store32(attrs+4,name);
    const u32 name_header=c.Load32(name);
    const u32 name_data=c.Load32(name+4);
    c.Store32(name,0x00020001);
    CHECK(open(h,attrs,iosb)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    c.Store32(name,name_header);
    c.Store32(name+4,0xfffffffc);
    CHECK(open(h,attrs,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    c.Store32(name+4,name_data);
    REQUIRE(open(h,attrs,iosb)==0);
    const u32 handle=c.Load32(h);
    CHECK(c.Kernel("IoDismountVolumeByFileHandle",{0x1234})==
          rex::kernel::X_STATUS_INVALID_HANDLE);
    const u32 event=NewEvent(c);
    CHECK(c.Kernel("IoDismountVolumeByFileHandle",{event})==
          rex::kernel::X_STATUS_OBJECT_TYPE_MISMATCH);
    CHECK(c.Kernel("IoDismountVolumeByFileHandle",{handle})==
          rex::kernel::X_STATUS_NOT_SUPPORTED);
    CHECK(c.Kernel("IoDismountVolumeByName",{0})==
          rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("IoDismountVolumeByName",{0xfffffffc})==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    // Dismount failure must not invalidate a live file.
    const u32 data=c.Alloc(4);
    CHECK(c.Kernel("NtReadFile",{handle,0,0,0,iosb,data,4,0})==0);
    CHECK(c.Kernel("NtClose",{event})==0);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}

REX_TEST_CASE("metro_io_runtime: empty storage stream preserves the destination",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 notification = c.Alloc(32);
    for (u32 offset = 0; offset < 32; offset += 4)
      c.Store32(notification + offset, 0x12340000u + offset);
    for (int attempt = 0; attempt < 2; ++attempt) {
      const u32 status = c.Kernel("DrvGetContentStorageNotification", {notification});
      CHECK(status == 0x8000001Au);
      CHECK((status & 0x80000000u) != 0);
      for (u32 offset = 0; offset < 32; offset += 4)
        CHECK(c.Load32(notification + offset) == 0x12340000u + offset);
    }
    CHECK(c.Kernel("DrvGetContentStorageNotification", {0}) == 0x8000001Au);
  });
}

REX_TEST_CASE("metro_io_runtime: isolated writable cache via physical path and game alias",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root/"cache-provider");
    std::ofstream(root/"immutable.bin",std::ios::binary) << "firmware";
  });
  namespace fs=rex::filesystem;
  auto& mounts=fixture.GetRuntime().GetFileSystem();
  REQUIRE(mounts.Mount({"\\Device\\MetroHddCache",fs::ProviderType::kHostDirectory,
                        fixture.GetRoot()/"cache-provider",fs::MountFlags::kWritable,{}}));
  REQUIRE(mounts.Link("\\Device\\Harddisk0\\Partition1\\Cache","\\Device\\MetroHddCache"));
  REQUIRE(mounts.Stat("\\Device\\Harddisk0\\Partition1\\Cache"));
  REQUIRE(mounts.Stat("game:\\Cache"));
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 h=c.Alloc(4), iosb=c.Alloc(8), data=c.Alloc(4);
    c.Store32(data,0x11223344);
    REQUIRE(c.Kernel("NtCreateFile",
        {h,kReadWriteAccess,c.AllocAttributes("\\Device\\Harddisk0\\Partition1\\Cache\\entry.bin"),
         iosb,0,0,3,3,0x20})==0);
    REQUIRE(c.Kernel("NtWriteFile",{c.Load32(h),0,0,0,iosb,data,4,0})==0);
    REQUIRE(c.Kernel("NtClose",{c.Load32(h)})==0);
    REQUIRE(c.Kernel("NtCreateFile",
        {h,0x80100000,c.AllocAttributes("game:\\Cache\\entry.bin"),iosb,0,0,3,1,0x20})==0);
    REQUIRE(c.Kernel("NtReadFile",{c.Load32(h),0,0,0,iosb,data,4,0})==0);
    CHECK(c.Load32(data)==0x11223344);
    REQUIRE(c.Kernel("NtClose",{c.Load32(h)})==0);
  });
  CHECK(std::filesystem::file_size(fixture.GetRoot()/"cache-provider"/"entry.bin")==4);
  CHECK_FALSE(std::filesystem::exists(fixture.GetRoot()/"Cache"/"entry.bin"));
  CHECK(std::filesystem::file_size(fixture.GetRoot()/"immutable.bin")==8);
}

REX_TEST_CASE("metro_io_runtime: resource file metadata is populated and bounded",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root,"metadata.bin",64);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(64);
    REQUIRE(c.Kernel("NtCreateFile",{h,kReadWriteAccess,c.AllocAttributes("scratch:\\metadata.bin"),
         iosb,0,0,3,1,0x20})==0);
    const u32 handle=c.Load32(h);
    for(u32 off=0;off<64;off+=4)c.Store32(out+off,0xDEADBEEF);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,out,64,4})==0);
    CHECK(c.Load32(iosb+4)==40);
    CHECK(c.Load32(out+40)==0xDEADBEEF);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,out,64,19})==0);
    CHECK(c.Load32(iosb+4)==8);
    CHECK(c.Load32(out+4)>=64);
    CHECK(c.Load32(out+40)==0xDEADBEEF);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,iosb,0xfffffffc,40,4})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,0xfffffffc,out,40,4})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,out+4,out,40,4})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,iosb,out,7,19})==X_STATUS_INFO_LENGTH_MISMATCH);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}
REX_TEST_CASE("metro_io_runtime: scatter explicit zero and short read preserve exact cursor",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root/"scratch");
    std::ofstream out(root/"scratch"/"scatter.bin",std::ios::binary);
    for(unsigned i=0;i<4096;++i)out.put(char(0x11));
    for(unsigned i=0;i<16;++i)out.put(char(0x22));
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),a=c.Alloc(4096),b=c.Alloc(4096),list=c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",{h,kReadWriteAccess,c.AllocAttributes("scratch:\\scatter.bin"),
         iosb,0,0,3,1,0x20})==0);
    const u32 handle=c.Load32(h);
    REQUIRE(c.Kernel("NtReadFile",{handle,0,0,0,iosb,a,4,c.AllocQuad(8)})==0);
    c.Store32(list,a);c.Store32(list+4,b);c.Store32(b+16,0xCAFEBABE);
    REQUIRE(c.Kernel("NtReadFileScatter",{handle,0,0,0,iosb,list,8192,c.AllocQuad(0)})==0);
    CHECK(c.Load32(iosb+4)==4112);
    CHECK(c.Load32(a)==0x11111111);
    CHECK(c.Load32(a+4092)==0x11111111);
    CHECK(c.Load32(b)==0x22222222);
    CHECK(c.Load32(b+12)==0x22222222);
    CHECK(c.Load32(b+16)==0xCAFEBABE);
    const u32 pos=c.Alloc(8);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,pos,8,14})==0);
    CHECK(c.Load32(pos+4)==4112);
    CHECK(c.Kernel("NtReadFileScatter",{handle,0,0,0,iosb,0xfffffffc,8192,c.AllocQuad(0)})==X_STATUS_ACCESS_VIOLATION);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,pos,8,14})==0);
    CHECK(c.Load32(pos+4)==4112);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}

#include <rex/kernel/object/file_object.h>
#include <rex/kernel/object/object_table.h>
REX_TEST_CASE("metro_io_runtime: original six-argument file open keeps r7 share separate from r8 flags",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root,"font.xtt",64);
    std::filesystem::create_directories(root/"scratch"/"folder");
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    auto& table=c.GetRuntime().GetObjectTable();
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),data=c.Alloc(4);
    // Exact r4/r7/r8 values from original 922186D0.
    for(u32 share:{0u,1u,3u}) {
      REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\font.xtt"),
                                    iosb,share,0x60})==0);
      const u32 handle=c.Load32(h);
      auto file=table.Get<FileObject>(handle);
      REQUIRE(file);
      CHECK(file->is_synchronous);
      REQUIRE(c.Kernel("NtReadFile",{handle,0,0,0,iosb,data,4,0})==0);
      CHECK(c.Load32(iosb+4)==4);
      REQUIRE(c.Kernel("NtClose",{handle})==0);
    }
    // The last argument alone controls synchronous versus asynchronous.
    REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\font.xtt"),iosb,1,0x40})==0);
    {
      auto file=table.Get<FileObject>(c.Load32(h));
      REQUIRE(file);
      CHECK_FALSE(file->is_synchronous);
    }
    REQUIRE(c.Kernel("NtClose",{c.Load32(h)})==0);
    CHECK(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\folder"),iosb,1,0x60})!=0);
  });
}

REX_TEST_CASE("metro_io_runtime: directory overflow retries and reports exact bytes",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root/"scratch"/"profiles");
    std::ofstream(root/"scratch"/"profiles"/"profile-fixture.bin") << "synthetic";
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(128);
    REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\profiles"),iosb,1,1})==0);
    const u32 handle=c.Load32(h);
    const auto query=[&](u32 output,u32 length,u32 name,u32 restart) {
      return c.Kernel("NtQueryDirectoryFile",{handle,0,0,0,iosb,output,length,name,restart});
    };
    c.Store32(out,0xCAFEBABE);c.Store32(iosb,0x12345678);
    CHECK(query(0xfffffffc,128,0,0)==X_STATUS_ACCESS_VIOLATION);
    CHECK(query(out,128,0xfffffffc,0)==X_STATUS_ACCESS_VIOLATION);
    CHECK(query(iosb,72,0,0)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(iosb)==0x12345678);
    CHECK(query(out,72,0,0)==X_STATUS_BUFFER_OVERFLOW);
    CHECK(c.Load32(out)==0xCAFEBABE);
    REQUIRE(query(out,128,0,0)==0);
    CHECK(c.Load32(out+60)==19);
    CHECK(c.Load32(iosb+4)==83);
    CHECK(query(out,128,0,0)==X_STATUS_NO_MORE_FILES);
    REQUIRE(query(out,128,0,1)==0);
    CHECK(c.Load32(iosb+4)==83);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}
REX_TEST_CASE("metro_io_runtime: full attributes and volume query check guest spans",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root,"volume.bin",32); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 attrs=c.AllocAttributes("scratch:\\volume.bin"),h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(128);
    CHECK(c.Kernel("NtQueryFullAttributesFile",{0,out})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtQueryFullAttributesFile",{attrs,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryFullAttributesFile",{0xfffffffc,out})==X_STATUS_ACCESS_VIOLATION);
    REQUIRE(c.Kernel("NtQueryFullAttributesFile",{attrs,out})==0);
    REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,attrs,iosb,1,0x60})==0);
    const u32 handle=c.Load32(h);
    for(u32 offset=0;offset<128;offset+=4)c.Store32(out+offset,0xCAFEBABE);
    REQUIRE(c.Kernel("NtQueryVolumeInformationFile",{handle,iosb,out,128,XFileFsSizeInformation})==0);
    CHECK(c.Load32(iosb+4)==24);
    CHECK(c.Load32(out+24)==0xCAFEBABE);
    CHECK(c.Kernel("NtQueryVolumeInformationFile",{handle,iosb,0xfffffffc,24,XFileFsSizeInformation})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryVolumeInformationFile",{handle,out+4,out,24,XFileFsSizeInformation})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: STFS device requests are checked before any state changes",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 request=c.Alloc(88);
    for (u32 off=0;off<88;off+=4) c.Store32(request+off,0xA5A50000u+off);
    CHECK(c.Kernel("StfsCreateDevice",{0,88})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("StfsCreateDevice",{request,87})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("StfsCreateDevice",{request,89})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("StfsCreateDevice",{0xFFFFFFFCu,88})==X_STATUS_ACCESS_VIOLATION);
    for (u32 selector : {0u, 4u, 5u, 255u}) {
      const u32 original_word=(selector<<24)|0x00a50050u;
      c.Store32(request+80,original_word);
      // The cache count is checked first, then the backing handle (+0x18), as retail 800B04C8.
      CHECK(c.Kernel("StfsCreateDevice",{request,88})==
            (selector<5 ? X_STATUS_INVALID_PARAMETER : X_STATUS_INVALID_HANDLE));
      CHECK(c.Load32(request+80)==original_word);
      for (u32 off=0;off<88;off+=4)
        if (off!=80) CHECK(c.Load32(request+off)==0xA5A50000u+off);
    }
    for (u32 command=0;command<=5;++command)
      CHECK(c.Kernel("StfsControlDevice",{request,command,0})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("StfsControlDevice",{request,6,0})==X_STATUS_INVALID_DEVICE_REQUEST);
  });
}

namespace {

// Builds XAM's 88-byte request (docs/stfs-driver.md) for a package file handle.
u32 StfsRequest(Caller& c, std::string_view device, u32 package, u32 descriptor_from = 0) {
  const u32 request=c.Alloc(88);
  for (u32 off=0;off<88;off+=4) c.Store32(request+off,0);
  c.Store32(request,static_cast<u32>(device.size()<<16|device.size()));
  c.Store32(request+4,c.AllocString(device));
  c.Store64(request+0x08,0xA000);       // header rounded up to 4 KB
  c.Store64(request+0x10,0x100000);     // 1 MB: 256 blocks
  c.Store32(request+0x18,package);
  if (descriptor_from)
    for (u32 off=0;off<0x24;off+=4) c.Store32(request+0x1C+off,c.Load32(descriptor_from+off));
  c.Store32(request+0x44,0x20);         // XAM's private area
  c.Store32(request+0x50,0x05000000);   // five cache entries
  return request;
}

u32 OpenGuest(Caller& c, std::string_view name, u32 disposition) {
  const u32 handle_ptr=c.Alloc(4), status_block=c.Alloc(8);
  const u32 status=c.Kernel("NtCreateFile",{handle_ptr,kReadWriteAccess,c.AllocAttributes(name),
                                            status_block,0,0,0,disposition,0x20});
  return status==0 ? c.Load32(handle_ptr) : 0;
}

}  // namespace

REX_TEST_CASE("metro_io_runtime: an STFS device serves, commits and describes its package",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root,"profile.pkg",0); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    constexpr std::string_view kDevice="\\Device\\Content_Test";
    const u32 package=OpenGuest(c,"scratch:\\profile.pkg",1);
    REQUIRE(package);
    const u32 request=StfsRequest(c,kDevice,package);
    REQUIRE(c.Kernel("StfsCreateDevice",{request,88})==0);
    const u32 device=c.Load32(request+0x48);
    REQUIRE(device);
    const u32 extension=c.Load32(device+0x18);
    CHECK(c.Load32(request+0x4C)==extension+0xC8+5*8);
    CHECK(c.Load32(extension+0x28)==package);

    // XAM reaches the volume through a link it makes in the system DosDevices directory.
    auto ansi=[&](std::string_view text){
      const u32 string=c.Alloc(8);
      c.Store32(string,static_cast<u32>(text.size()<<16|text.size()));
      c.Store32(string+4,c.AllocString(text));
      return string;
    };
    REQUIRE(c.Kernel("ObCreateSymbolicLink",{ansi("\\System??\\_randtest:"),ansi(std::string(kDevice)+"\\")})==0);
    const u32 file=OpenGuest(c,"_randtest:\\Account",2);
    REQUIRE(file);
    const u32 status_block=c.Alloc(8), data=c.AllocString("gamertag");
    REQUIRE(c.Kernel("NtWriteFile",{file,0,0,0,status_block,data,8,c.AllocQuad(0)})==0);
    CHECK(c.Kernel("NtClose",{file})==0);

    const u32 descriptor=c.Alloc(0x24);
    CHECK(c.Kernel("StfsControlDevice",{device,0,0})==0);
    CHECK(c.Kernel("StfsControlDevice",{device,2,0})==0);
    CHECK(c.Kernel("StfsControlDevice",{device,3,descriptor})==0);
    // XAM writes the descriptor into the header, then acknowledges it (81680F64).
    CHECK(c.Kernel("StfsControlDevice",{device,4,descriptor})==0);
    CHECK(c.Kernel("StfsControlDevice",{device,1,0})==0);
    CHECK(c.Load8(descriptor)==0x24);
    CHECK(c.Load32(descriptor+0x1C)>=2);  // total blocks: directory and data
    CHECK(c.Kernel("IoDismountVolume",{device})==0);
    c.Kernel("IoDeleteDevice",{device});
    CHECK(OpenGuest(c,"\\Device\\Content_Test\\Account",1)==0);

    // The descriptor XAM writes into the header reopens the committed volume.
    const u32 again=StfsRequest(c,kDevice,package,descriptor);
    REQUIRE(c.Kernel("StfsCreateDevice",{again,88})==0);
    const u32 reopened=OpenGuest(c,"\\Device\\Content_Test\\Account",1);
    REQUIRE(reopened);
    const u32 buffer=c.Alloc(8);
    REQUIRE(c.Kernel("NtReadFile",{reopened,0,0,0,status_block,buffer,8,c.AllocQuad(0)})==0);
    CHECK(c.Load32(buffer)==0x67616D65u);  // "game"
    CHECK(c.Kernel("NtClose",{reopened})==0);
    const u32 second=c.Load32(again+0x48);
    CHECK(c.Kernel("IoDismountVolume",{second})==0);
    c.Kernel("IoDeleteDevice",{second});
    CHECK(c.Kernel("NtClose",{package})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: XeCryptRandom uses system entropy and preserves exact guest extent",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 buffer=c.Alloc(72);
    c.Store32(buffer,0x13579BDF);
    c.Store32(buffer+68,0x2468ACE0);
    std::array<u32,16> first{},second{};
    for (u32 offset=4;offset<68;offset+=4) c.Store32(buffer+offset,0xFDFDFDFD);
    c.Kernel("XeCryptRandom",{buffer+4,64});
    for (u32 i=0;i<16;++i) first[i]=c.Load32(buffer+4+i*4);
    c.Kernel("XeCryptRandom",{buffer+4,64});
    for (u32 i=0;i<16;++i) second[i]=c.Load32(buffer+4+i*4);
    const bool independent=first!=second;
    bool varied=false;
    for (auto word:first) if (word!=first.front()) varied=true;
    // Only assert boolean properties; do not print entropy bytes.
    CHECK(independent);
    CHECK(varied);
    CHECK(c.Load32(buffer)==0x13579BDF);
    CHECK(c.Load32(buffer+68)==0x2468ACE0);
    c.Kernel("XeCryptRandom",{buffer+4,0});
    c.Kernel("XeCryptRandom",{0,0});
    bool unchanged=true;
    for (u32 i=0;i<16;++i) if (c.Load32(buffer+4+i*4)!=second[i]) unchanged=false;
    CHECK(unchanged);
    // Also exercise a request larger than one OS-call chunk.
    constexpr u32 size=256*1024+16;
    const u32 large=c.Alloc(size+8);
    c.Store32(large,0x12345678);c.Store32(large+size+4,0x87654321);
    c.Kernel("XeCryptRandom",{large+4,size});
    CHECK(c.Load32(large)==0x12345678);
    CHECK(c.Load32(large+size+4)==0x87654321);
  });
}


REX_TEST_CASE("metro_io_runtime: profile persistence metadata rejects malformed requests",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root,"persist.bin",32); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4), iosb=c.Alloc(8), info=c.Alloc(40);
    REQUIRE(c.Kernel("NtOpenFile",{h,kReadWriteAccess,c.AllocAttributes("scratch:\\persist.bin"),iosb,1,0x20})==0);
    const u32 handle=c.Load32(h);
    auto set=[&](u32 address,u32 len,u32 cls,u32 status) {
      return c.Kernel("NtSetInformationFile",{handle,status,address,len,cls});
    };
    c.Store32(iosb,0x12345678);c.Store32(iosb+4,0xCAFEBABE);
    CHECK(set(0xfffffffc,8,XFileEndOfFileInformation,iosb)==X_STATUS_ACCESS_VIOLATION);
    CHECK(set(info,8,XFileEndOfFileInformation,0xfffffffc)==X_STATUS_ACCESS_VIOLATION);
    CHECK(set(info,8,XFilePositionInformation,info)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(iosb)==0x12345678);
    CHECK(c.Load32(iosb+4)==0xCAFEBABE);
    c.Store32(info,0xffffffff);c.Store32(info+4,0xffffffff);
    for(u32 cls:{XFilePositionInformation,XFileEndOfFileInformation,XFileAllocationInformation})
      CHECK(set(info,8,cls,iosb)==X_STATUS_INVALID_PARAMETER);
    c.Store32(info,0);c.Store32(info+4,16);
    REQUIRE(set(info,8,XFileEndOfFileInformation,iosb)==0);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,info,8,XFileAllocationInformation})==0);
    // Counted rename string points outside guest memory; no host dereference.
    c.Store32(info,0);c.Store32(info+4,0);c.Store32(info+8,0x00040004);c.Store32(info+12,0xfffffffc);
    CHECK(set(info,16,XFileRenameInformation,iosb)==X_STATUS_ACCESS_VIOLATION);
    c.Store32(info,0);
    CHECK(set(info,4,XFileIoPriorityInformation,iosb)==X_STATUS_NOT_SUPPORTED);
    REQUIRE(c.Kernel("NtClose",{handle})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: offline device endpoint opens without authenticating or exposing disk data",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  namespace fs=rex::filesystem;
  auto& mounts=fixture.GetRuntime().GetFileSystem();
  REQUIRE(mounts.Mount({"\\Device\\DeviceAuth",fs::ProviderType::kOfflineEndpoint,{},fs::MountFlags::kNone,{}}));
  CHECK_FALSE(mounts.Mount({"\\Device\\InvalidEndpoint",fs::ProviderType::kOfflineEndpoint,{},fs::MountFlags::kWritable,{}}));
  CHECK_FALSE(mounts.Open("\\Device\\DeviceAuth\\child",{}));
  CHECK_FALSE(mounts.Open("\\Device\\DeviceAuth",{.disposition=fs::Disposition::kOverwrite}));
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(64);
    REQUIRE(c.Kernel("NtOpenFile",{h,3,c.AllocAttributes("\\Device\\DeviceAuth"),iosb,0,0})==0);
    const u32 handle=c.Load32(h);
    auto file=c.GetRuntime().GetObjectTable().Get<FileObject>(handle);
    REQUIRE(file);
    CHECK(rex::HasFlags(file->file->GetInfo().attributes,rex::filesystem::FileAttributes::kDevice));
    std::array<u8,8> bytes{};
    CHECK_FALSE(file->file->Read(bytes,0));
    CHECK_FALSE(file->file->Write(bytes,0));
    CHECK_FALSE(file->file->SetLength(0));
    CHECK_FALSE(file->file->Flush());
    const u32 event=NewEvent(c);
    c.Store32(out,0xCAFEBABE);c.Store32(iosb,0x12345678);c.Store32(iosb+4,0x87654321);
    for(u32 code:{0u,0x70000u,0x74004u,0xffffffffu}) {
      CHECK(c.Kernel("NtDeviceIoControlFile",{handle,event,0,0,iosb,code,0,0,out,64})==X_STATUS_NOT_SUPPORTED);
      CHECK(c.Load32(out)==0xCAFEBABE);
      CHECK(c.Load32(iosb)==0x12345678);
      CHECK(c.Load32(iosb+4)==0x87654321);
    }
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{event,1,0,c.AllocQuad(0)})==X_STATUS_TIMEOUT);
    CHECK(c.Kernel("NtQueryVolumeInformationFile",{handle,iosb,out,64,XFileFsSizeInformation})==X_STATUS_NOT_SUPPORTED);
    CHECK(c.Load32(out)==0xCAFEBABE);
    const u32 request_iosb=c.Alloc(8);
    c.Store32(request_iosb,0x12345678);
    c.Store32(request_iosb+4,0x87654321);
    auto wait_for_device=[&](u32 file_handle,u32 output,u32 size) {
      return c.Kernel("NtDeviceIoControlFile",{file_handle,0,0x816E7410,0x4000,
          request_iosb,0x00474000,0,0,output,size});
    };
    CHECK(wait_for_device(handle,out,3)==X_STATUS_BUFFER_TOO_SMALL);
    CHECK(wait_for_device(handle,0,4)==X_STATUS_ACCESS_VIOLATION);
    CHECK(wait_for_device(handle,request_iosb+4,4)==X_STATUS_INVALID_PARAMETER);
    REQUIRE(wait_for_device(handle,out,4)==X_STATUS_PENDING);
    CHECK(wait_for_device(handle,out,4)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(out)==0xCAFEBABE);
    CHECK(c.Load32(request_iosb)==0x12345678);
    CHECK(c.Load32(request_iosb+4)==0x87654321);
    CHECK(c.Kernel("NtClose",{event})==0);
    file={};
    CHECK(c.Kernel("NtClose",{handle})==0);
    CHECK(wait_for_device(handle,out,4)==X_STATUS_INVALID_HANDLE);
    REQUIRE(c.Kernel("NtOpenFile",{h,3,c.AllocAttributes("\\Device\\DeviceAuth"),iosb,0,0})==0);
    const u32 reopened=c.Load32(h);
    CHECK(wait_for_device(reopened,out,4)==X_STATUS_PENDING);
    CHECK(c.Kernel("NtClose",{reopened})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: original counted ANSI path append preserves all bytes and capacity",
              "[kernel][rtl][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 dst=c.Alloc(8),src=c.Alloc(8),buffer=c.Alloc(24),input=c.Alloc(8);
    auto desc=[&](u32 address,u32 length,u32 capacity,u32 pointer) {
      c.Store32(address,(length<<16)|capacity);c.Store32(address+4,pointer);
    };
    auto append=[&] {return c.Kernel("RtlAppendStringToString",{dst,src});};
    c.Store32(buffer,0x41424344);
    c.Store32(buffer+4,0xDEADBEEF);
    c.Store32(buffer+8,0xCAFEF00D);
    c.Store32(input,0x45004647); // embedded NUL is part of a counted string.
    desc(dst,4,8,buffer);desc(src,4,4,input);
    REQUIRE(append()==X_STATUS_SUCCESS);
    CHECK(c.Load32(dst)==0x00080008);
    CHECK(c.Load32(dst+4)==buffer);
    CHECK(c.Load32(buffer)==0x41424344);
    CHECK(c.Load32(buffer+4)==0x45004647);
    CHECK(c.Load32(buffer+8)==0xCAFEF00D);
    // Exact fit is valid; another byte must not truncate or change anything.
    desc(src,1,1,input);
    CHECK(append()==X_STATUS_BUFFER_TOO_SMALL);
    CHECK(c.Load32(dst)==0x00080008);
    CHECK(c.Load32(buffer+4)==0x45004647);
    CHECK(c.Load32(buffer+8)==0xCAFEF00D);
    // Self-buffer append and overlapping ranges use the actual counted bytes.
    desc(dst,4,12,buffer);desc(src,4,4,buffer+2);
    REQUIRE(append()==X_STATUS_SUCCESS);
    CHECK(c.Load32(buffer+4)==0x43444500);
    CHECK(c.Load32(buffer+8)==0xCAFEF00D);
    // Empty source is a no-op, even with no buffer.
    desc(src,0,0,0);
    REQUIRE(append()==X_STATUS_SUCCESS);
    CHECK(c.Load32(dst)==0x0008000C);
    desc(src,3,2,input);
    CHECK(append()==X_STATUS_INVALID_PARAMETER);
    desc(src,2,2,0xFFFFFFFF);
    CHECK(append()==X_STATUS_ACCESS_VIOLATION);
    desc(dst,0,4,0xFFFFFFFF);desc(src,2,2,input);
    CHECK(append()==X_STATUS_ACCESS_VIOLATION);
    desc(dst,0,8,dst+2);
    CHECK(append()==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(dst)==0x00000008);
    CHECK(c.Load32(dst+4)==dst+2);
    CHECK(c.Kernel("RtlAppendStringToString",{0,src})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("RtlAppendStringToString",{dst,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
  });
}

REX_TEST_CASE("metro_io_runtime: utility device allocation matches original caller extent",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 result = c.Alloc(8);
    c.Store32(result, 0x12345678);
    c.Store32(result+4, 0xabcdef01);
    CHECK(c.Kernel("IoCreateDevice", {0,24,0,36,0,0xfffffffc}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("IoCreateDevice", {0,0xffffffff,0,36,0,result}) ==
          rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(result) == 0x12345678);
    REQUIRE(c.Kernel("IoCreateDevice", {0,24,0,36,0,result}) == 0);
    const u32 device=c.Load32(result);
    REQUIRE(device != 0);
    const u32 extension=c.Load32(device+24);
    REQUIRE(extension != 0);
    CHECK(c.Load32(device+36) == 0);
    CHECK(c.Load32(extension+20) == 0);
    c.Store32(device+32,512);
    c.Store32(device+36,3);
    c.Store32(extension+20,0xfeedface);
    CHECK(c.Load32(device+36) == 3);
    CHECK(c.Load32(extension+20) == 0xfeedface);
    CHECK(c.Load32(result+4) == 0xabcdef01);
    // A forged guest extension pointer must not redirect deletion.
    c.Store32(device+24,result);
    (void)c.Kernel("IoDeleteDevice",{device});
    (void)c.Kernel("IoDeleteDevice",{device});
    (void)c.Kernel("IoDeleteDevice",{result});
    CHECK(c.Load32(result+4) == 0xabcdef01);
    REQUIRE(c.Kernel("IoCreateDevice", {0,0x2000,0,36,0,result}) == 0);
    const u32 next=c.Load32(result);
    REQUIRE(next != 0);
    const u32 larger=c.Load32(next+24);
    REQUIRE(larger != 0);
    CHECK(c.Load32(next+36) == 0);
    CHECK(c.Load32(larger+0x1ffc) == 0);
    (void)c.Kernel("IoDeleteDevice",{next});
  });
}

REX_TEST_CASE("metro_io_runtime: mount alias queries validate counted destinations",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(4),attrs=c.AllocAttributes("scratch:");
    c.Store32(out,0x12345678);
    CHECK(c.Kernel("NtOpenSymbolicLinkObject",{0xfffffffc,attrs})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtOpenSymbolicLinkObject",{out,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(out)==0x12345678);
    REQUIRE(c.Kernel("NtOpenSymbolicLinkObject",{out,attrs})==0);
    const u32 handle=c.Load32(out);
    const u32 desc=c.Alloc(8),buffer=c.Alloc(64);
    auto query=[&] {return c.Kernel("NtQuerySymbolicLinkObject",{handle,desc});};
    c.Store32(desc,0x00040040);
    c.Store32(desc+4,0xfffffffc);
    CHECK(query()==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(desc)==0x00040040);
    c.Store32(desc+4,desc);
    CHECK(query()==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(desc)==0x00040040);
    CHECK(c.Load32(desc+4)==desc);
    CHECK(c.Kernel("NtQuerySymbolicLinkObject",{handle,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    c.Store32(desc+4,buffer);
    c.Store32(buffer+4,0xabcdef01);
    c.Store32(desc,4); // four-byte capacity, preserve legacy counted truncation.
    REQUIRE(query()==0);
    CHECK(c.Load32(desc)==0x00040004);
    CHECK(c.Load32(buffer)==0x5c446576); // "\\Dev"
    CHECK(c.Load32(buffer+4)==0xabcdef01);
    c.Store32(desc,64);
    REQUIRE(query()==0);
    CHECK(c.Load32(desc)==0x000f0040); // "\\Device\\Scratch" is 15 bytes.
    REQUIRE(c.Kernel("NtClose",{handle})==0);

    auto translate=[&](u32 name,u32 target) {
      return c.Kernel("ObTranslateSymbolicLink",{name,target});
    };
    c.Store32(desc,64);
    REQUIRE(translate(attrs,desc)==X_STATUS_SUCCESS);
    CHECK(c.Load32(desc)==0x000f0040);
    CHECK(c.Load32(buffer)==0x5c446576);

    // Original XAM translates the whole package path, then creates that file.
    c.Store32(desc,64);
    const u32 package=c.AllocAttributes("scratch:\\profile.bin");
    REQUIRE(translate(package,desc)==X_STATUS_SUCCESS);
    CHECK(c.Load32(desc)==0x001b0040);
    const u32 translated=c.AllocAttributes("unused:");
    c.Store32(translated+4,desc);
    const u32 status=c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",{out,kReadWriteAccess,translated,
                                     status,0,0x80,1,2,0x60})==X_STATUS_SUCCESS);
    REQUIRE(c.Kernel("NtClose",{c.Load32(out)})==X_STATUS_SUCCESS);
    REQUIRE(c.Kernel("NtOpenFile",{out,kReadWriteAccess,package,status,1,0x60})==
            X_STATUS_SUCCESS);
    REQUIRE(c.Kernel("NtClose",{c.Load32(out)})==X_STATUS_SUCCESS);

    // A name on a mounted device, with no link on the way, translates to itself.
    c.Store32(desc,64);
    const u32 device_name=c.AllocAttributes("\\Device\\Scratch\\profile.bin");
    REQUIRE(translate(device_name,desc)==X_STATUS_SUCCESS);
    CHECK(c.Load32(desc)==0x001b0040);
    CHECK(translate(c.AllocAttributes("\\Device\\Nowhere\\x.bin"),desc)==
          X_STATUS_OBJECT_NAME_NOT_FOUND);

    c.Store32(desc,0x000f0040);
    const u32 missing=c.AllocAttributes("missing:");
    CHECK(translate(missing,desc)==X_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(c.Load32(desc)==0x000f0040);
    CHECK(translate(0xfffffffc,desc)==X_STATUS_ACCESS_VIOLATION);
    CHECK(translate(attrs,0xfffffffc)==X_STATUS_ACCESS_VIOLATION);
    c.Store32(desc+4,desc);
    CHECK(translate(attrs,desc)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(desc+4)==desc);
  });
}

REX_TEST_CASE("metro_io_runtime: flush validates completion destination before touching the file",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root,"flush.bin",16);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(4),iosb=c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",{out,kReadWriteAccess,c.AllocAttributes("scratch:\\flush.bin"),
                                    iosb,0,0,3,1,0x20})==0);
    const u32 handle=c.Load32(out);
    CHECK(c.Kernel("NtFlushBuffersFile",{handle,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    c.Store32(iosb,0x12345678);
    c.Store32(iosb+4,0x87654321);
    REQUIRE(c.Kernel("NtFlushBuffersFile",{handle,iosb})==0);
    CHECK(c.Load32(iosb)==0);
    CHECK(c.Load32(iosb+4)==0);
    REQUIRE(c.Kernel("NtFlushBuffersFile",{handle,0})==0);
    REQUIRE(c.Kernel("NtClose",{handle})==0);
  });
}

#include <chrono>
REX_TEST_CASE("metro_io_runtime: completion output faults preserve pending records and full timeout",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(8), key=c.Alloc(8), context=c.Alloc(8), status=c.Alloc(12);
    c.Store32(out,0x12345678); c.Store32(out+4,0x89abcdef);
    CHECK(c.Kernel("NtCreateIoCompletion",{0,0x1F0003,0,1})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtCreateIoCompletion",{0xfffffffc,0x1F0003,0,1})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(out)==0x12345678);
    REQUIRE(c.Kernel("NtCreateIoCompletion",{out,0x1F0003,0,1})==0);
    CHECK(c.Load32(out+4)==0x89abcdef);
    const u32 port=c.Load32(out);
    c.Store32(key,0x11111111); c.Store32(key+4,0x22222222);
    c.Store32(context,0x33333333); c.Store32(context+4,0x44444444);
    c.Store32(status,0x55555555); c.Store32(status+4,0x66666666);
    c.Store32(status+8,0x77777777);
    const u32 poll=c.AllocQuad(0);
    REQUIRE(c.Kernel("NtSetIoCompletion",{port,11,22,0,33})==0);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,0xfffffffc,context,status,poll})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,0xfffffffc,status,poll})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,0xfffffffc,poll})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(key)==0x11111111);
    CHECK(c.Load32(context)==0x33333333);
    CHECK(c.Load32(status)==0x55555555);
    REQUIRE(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==0);
    CHECK(c.Load32(key)==11);
    CHECK(c.Load32(context)==22);
    CHECK(c.Load32(status)==0);
    CHECK(c.Load32(status+4)==33);
    CHECK(c.Load32(key+4)==0x22222222);
    CHECK(c.Load32(context+4)==0x44444444);
    CHECK(c.Load32(status+8)==0x77777777);
    const u32 relative=c.AllocQuad(static_cast<u64>(-400000ll)); // 40 ms
    const auto before=std::chrono::steady_clock::now();
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,relative})==X_STATUS_TIMEOUT);
    CHECK(std::chrono::steady_clock::now()-before>=std::chrono::milliseconds(20));
    CHECK(c.Load32(key)==11);
    CHECK(c.Load32(status+4)==33);
    REQUIRE(c.Kernel("NtClose",{port})==0);
  });
}

REX_TEST_CASE("metro_io_runtime: completion queue capacity preserves FIFO and recovers",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    constexpr u32 capacity=1024;
    const u32 out=c.Alloc(4), key=c.Alloc(4), context=c.Alloc(4), status=c.Alloc(8);
    const u32 poll=c.AllocQuad(0);
    REQUIRE(c.Kernel("NtCreateIoCompletion",{out,0x1F0003,0,1})==0);
    const u32 port=c.Load32(out);
    for (u32 i=0;i<capacity;++i)
      REQUIRE(c.Kernel("NtSetIoCompletion",{port,i,i+1,0,i+2})==0);
    CHECK(c.Kernel("NtSetIoCompletion",{port,0xdeadbeef,0,0,0})==X_STATUS_INSUFFICIENT_RESOURCES);
    for (u32 i=0;i<capacity;++i) {
      REQUIRE(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==0);
      CHECK(c.Load32(key)==i);
      CHECK(c.Load32(context)==i+1);
      CHECK(c.Load32(status+4)==i+2);
    }
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==X_STATUS_TIMEOUT);
    REQUIRE(c.Kernel("NtSetIoCompletion",{port,0xabcdef01,0,0,9})==0);
    REQUIRE(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==0);
    CHECK(c.Load32(key)==0xabcdef01);
    CHECK(c.Load32(status+4)==9);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==X_STATUS_TIMEOUT);
    REQUIRE(c.Kernel("NtClose",{port})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: retail RTL compares matching prefix bytes and ignores partial word",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    constexpr u32 pattern=0x12345678;
    const u32 buffer=c.Alloc(64);
    REQUIRE(buffer%4==0);
    for (u32 mismatch=0;mismatch<=16;++mismatch) {
      for (u32 i=0;i<16;++i)
        c.Store32(buffer+4*i,i==mismatch?pattern^1:pattern);
      for (u32 length=0;length<=67;++length) {
        const u32 prefix=4*(mismatch<length/4?mismatch:length/4);
        CHECK(c.Kernel("RtlCompareMemoryUlong",{buffer,length,pattern})==prefix);
      }
    }
  });
}


REX_TEST_CASE("metro_io_runtime: retail RTL byte comparison stops at first mismatch",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 left=c.Alloc(64), right=c.Alloc(64);
    for (u32 mismatch=0;mismatch<=16;++mismatch) {
      for (u32 i=0;i<16;++i) {
        c.Store32(left+4*i,0x12345678);
        u32 value=0x12345678;
        if (mismatch/4==i)
          value^=0x80u<<(24-8*(mismatch%4));
        c.Store32(right+4*i,value);
      }
      for (u32 length=0;length<=32;++length) {
        const u32 expected=mismatch<length?mismatch:length;
        CHECK(c.Kernel("RtlCompareMemory",{left,right,length})==expected);
      }
    }
  });
}

REX_TEST_CASE("metro_io_runtime: retail counted RTL comparison and Unicode copy",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 left=c.Alloc(32), right=c.Alloc(32);
    c.Store32(left,0x41424344); c.Store32(left+4,0x45464748); c.Store32(left+8,0);
    c.Store32(right,0x61626364); c.Store32(right+4,0x65666768); c.Store32(right+8,0);
    for (u32 fold=0;fold<=1;++fold)
      for (u32 n1=0;n1<=8;++n1)
        for (u32 n2=0;n2<=8;++n2) {
          const u32 expected=(!fold&&n1&&n2)?static_cast<u32>(-32):n1-n2;
          CHECK(static_cast<u32>(c.Kernel("RtlCompareStringN",{left,n1,right,n2,fold}))==expected);
        }
    const u32 src=c.Alloc(64),dst=c.Alloc(64),desc=c.Alloc(16);
    for (u32 i=0;i<8;++i) c.Store32(src+4*i,((65+2*i)<<16)|(66+2*i));
    for (u32 length=0;length<=16;length+=2)
      for (u32 capacity=0;capacity<=20;capacity+=2) {
        for (u32 i=0;i<16;++i)c.Store32(dst+4*i,0x5a5a5a5a);
        c.Store32(desc,capacity*2);c.Store32(desc+4,dst);
        c.Store32(desc+8,(length*2<<16)|((length+1)*2));c.Store32(desc+12,src);
        c.Kernel("RtlCopyUnicodeString",{desc,desc+8});
        const u32 count=std::min(length,capacity);
        CHECK(c.Load32(desc)==((count*2<<16)|capacity*2));
        CHECK(c.Load32(desc+4)==dst);
        for(u32 i=0;i<16;++i) {
          const auto unit=[&](u32 j)->u32 {return j<count?65+j:(j==count&&capacity>count)?0:0x5a5a;};
          CHECK(c.Load32(dst+4*i)==((unit(2*i)<<16)|unit(2*i+1)));
        }
      }
    c.Store32(desc,(4u<<16)|8u);c.Store32(dst,0x5a5a5a5a);
    c.Kernel("RtlCopyUnicodeString",{desc,0});
    CHECK(c.Load32(desc)==8);CHECK(c.Load32(dst)==0x5a5a5a5a);
  });
}

REX_TEST_CASE("metro_io_runtime: retail CRC incremental seeds",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 input=c.Alloc(16);
    c.Store32(input,0x31323334);c.Store32(input+4,0x35363738);c.Store32(input+8,0x39000000);
    CHECK(c.Kernel("RtlComputeCrc32",{0,input,9})==0xcbf43926u);
    const u32 seed=0x12345678;
    CHECK(c.Kernel("RtlComputeCrc32",{seed,input,0})==seed);
    const u32 prefix=c.Kernel("RtlComputeCrc32",{seed,input,4});
    CHECK(c.Kernel("RtlComputeCrc32",{prefix,input+4,5})==c.Kernel("RtlComputeCrc32",{seed,input,9}));
  });
}


REX_TEST_CASE("metro_io_runtime: genuine PIRS public verification and strict guest key contract",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 key=c.Alloc(0x118),length=c.Alloc(4);
    for (u32 i=0;i<0x118;i+=4)c.Store32(key+i,0xA5A5A5A5u);
    for (u32 size:{0u,271u,273u}) {
      c.Store32(length,size);
      CHECK(c.Kernel("XeKeysGetKey",{0x39,key,length})==X_STATUS_BUFFER_TOO_SMALL);
      CHECK(c.Load32(length)==size);
      CHECK(c.Load32(key)==0xA5A5A5A5u);
    }
    c.Store32(length,0x110);
    CHECK(c.Kernel("XeKeysGetKey",{0xFFFF,key,length})==X_STATUS_NOT_SUPPORTED);
    CHECK(c.Kernel("XeKeysGetKey",{0x39,0,length})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("XeKeysGetKey",{0x39,key,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("XeKeysGetKey",{0x39,length,length})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(key)==0xA5A5A5A5u);
    // The master public key (0x3C) comes from the same hypervisor table (HV + 0x11318).
    c.Store32(length,0x110);
    REQUIRE(c.Kernel("XeKeysGetKey",{0x3C,key,length})==0);
    CHECK(c.Load32(key)==32);
    CHECK(c.Load32(key+4)==3);
    CHECK(c.Load32(key+16)==0xDD5F496Fu);
    CHECK(c.Kernel("XeKeysGetKey",{0x3D,key,length})==X_STATUS_NOT_SUPPORTED);
    // The hosted XMACS public key (0x41): 2048-bit, exponent 65537.
    REQUIRE(c.Kernel("XeKeysGetKey",{0x41,key,length})==0);
    CHECK(c.Load32(key)==32);
    CHECK(c.Load32(key+4)==0x10001);
    // The serial number (0x14) is 12 decimal digits; the certificate (0x36) starts with its size.
    const u32 serial=c.Alloc(0x1B0);
    c.Store32(length,12);
    REQUIRE(c.Kernel("XeKeysGetKey",{0x14,serial,length})==0);
    for (u32 i=0;i<12;++i) {
      const u8 digit=c.GetBase()[serial+i];
      CHECK((digit>='0' && digit<='9'));
    }
    c.Store32(length,0x1A8);
    REQUIRE(c.Kernel("XeKeysGetKey",{0x36,serial,length})==0);
    CHECK(c.GetBase()[serial]==0x01);
    CHECK(c.GetBase()[serial+1]==0xA8);
    c.Store32(length,0x110);
    REQUIRE(c.Kernel("XeKeysGetKey",{0x39,key,length})==0);
    CHECK(c.Load32(length)==0x110);
    CHECK(c.Load32(key)==32);
    CHECK(c.Load32(key+4)==3);
    CHECK(c.Load32(key+8)==0);
    CHECK(c.Load32(key+12)==0);
    CHECK(c.Load32(key+0x110)==0xA5A5A5A5u);
    CHECK(c.Load32(key+0x114)==0xA5A5A5A5u);
    constexpr u32 input_words[]={
    0xB124DEFDu, 0x6D29C666u, 0xFAFC3A39u, 0x71F65F4Du, 0x49334F90u, 0xC32F0BCFu, 0xC310CECAu, 0xE458A707u,
    0x84939E31u, 0x2DE62B5Cu, 0x9672D125u, 0xD9E67F0Fu, 0xD6434B27u, 0x2ED8EBE4u, 0x5AC944B0u, 0xFDFAD23Fu,
    0xE4168C4Eu, 0xE3FEA1C9u, 0x0DCD306Cu, 0x696E34B6u, 0xA45ABB2Eu, 0x926831E9u, 0x4C4ABCF6u, 0xA6BCE9D5u,
    0xFA79E731u, 0x1CCA5059u, 0xF29925F8u, 0x24E27376u, 0x043784CBu, 0xEE8F4995u, 0xA1CC3E9Du, 0x3D75C941u,
    0xA79EE565u, 0x0AEE4255u, 0x19E9E0A8u, 0xE35A5473u, 0x208C4EC7u, 0xEFE8FBBFu, 0x2B2AA28Eu, 0x5BB2C4A8u,
    0x4388D237u, 0x4848722Cu, 0x2898479Fu, 0x585C4D9Bu, 0x4B0B8A9Cu, 0xE0C91B7Au, 0xB802AEE6u, 0xEA62C334u,
    0x274EF50Du, 0xA1AD5EBCu, 0x1849D341u, 0x6F0E8A64u, 0x36190C55u, 0x3EC0CB31u, 0x11CC6A18u, 0x05E605E1u,
    0x30F60C1Au, 0x8615FCD8u, 0x1EF9C051u, 0xA4A1B911u, 0x1702C009u, 0xE4C2BAF9u, 0x00265C1Du, 0x0FF1B759u
    };
    constexpr u32 expected_words[]={
    0x8F1E64A3u, 0xBD241BE6u, 0xB8C51C33u, 0xC2E6BEC7u, 0x0BC85B8Au, 0x19E0BF27u, 0x00055D91u, 0x3A583BCAu,
    0xE6EFDD8Cu, 0x055576D4u, 0x0A883427u, 0x49B7431Eu, 0xC71C09DCu, 0x66A99A4Eu, 0x3D5C3A23u, 0x8E81FC3Fu,
    0xD9DA117Fu, 0x0841E54Au, 0x5AC663C7u, 0xB620D497u, 0x8D4E51B6u, 0x16A93F07u, 0xAB6A2834u, 0xCC6FDE10u,
    0x648D6DD9u, 0xA0BD4CB0u, 0xDD9D2F5Du, 0x33409354u, 0xBA85481Du, 0x66D6D0A4u, 0xCF1DE4B5u, 0xEDF032FCu,
    0x9EBEDC19u, 0x5F1527C6u, 0x8F9490A5u, 0x8D06D352u, 0x614725A8u, 0xAB79B887u, 0xAB6AA1C3u, 0x6D1A11F6u,
    0x5955312Du, 0x2B66DB89u, 0x9DCC0F64u, 0x39BE2352u, 0x9719828Cu, 0xF7919D0Bu, 0xC864793Au, 0xAA2E551Bu,
    0xA23E8EB5u, 0xA0628762u, 0x7C24654Du, 0x73787C45u, 0x85DD4221u, 0x6BEBE680u, 0x538A7326u, 0x3F82B839u,
    0xF5BD6FCFu, 0x3BFC0D8Eu, 0x1D4229EAu, 0x634ADA5Cu, 0x481E0BFBu, 0xA3EEAB01u, 0x0B056F1Du, 0xEA8EE98Eu
    };
    const u32 in=c.Alloc(256),out=c.Alloc(256),hash=c.Alloc(20),salt=c.Alloc(12);
    for (u32 i=0;i<64;++i) {
      c.Store32(in+i*4,input_words[i]);
      c.Store32(out+i*4,0xA5A5A5A5u);
    }
    REQUIRE(c.Kernel("XeCryptBnQwNeRsaPubCrypt",{in,out,key})==1);
    for (u32 i=0;i<64;++i)CHECK(c.Load32(out+i*4)==expected_words[i]);
    // A present public key is not permission to accept an invalid signature.
    for (u32 i=0;i<256;i+=4)c.Store32(in+i,0);
    for (u32 i=0;i<20;i+=4)c.Store32(hash+i,0);
    for (u32 i=0;i<12;i+=4)c.Store32(salt+i,0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{in,hash,salt,key})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: original encoded public signature e=3",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 key=c.Alloc(272),sig=c.Alloc(256),hash=c.Alloc(20),salt=c.Alloc(12);
    constexpr u32 key_words[]={
    0x00000020u, 0x00000003u, 0x00000000u, 0x00000000u, 0x4E10104Bu, 0x9ECD6511u, 0x8C1BFF7Cu, 0xBC3CCB93u,
    0x3477C02Fu, 0x76B44142u, 0x0BD46FC9u, 0x66B9FAD2u, 0xBA9449BEu, 0x88109B68u, 0x8EAA1026u, 0x79A95882u,
    0x21270371u, 0xE1BB16A4u, 0x867A7183u, 0xE1D7AD11u, 0x44DBE93Fu, 0xC31D9F66u, 0xD56F909Bu, 0xC22888EEu,
    0xCA5229FCu, 0xE5616C71u, 0x8F2EEFA1u, 0xDE959F0Du, 0x2CCE9BEAu, 0x4C54803Cu, 0x80E4DFD5u, 0x5CEDF4F6u,
    0xC67D39C6u, 0x13F8CC48u, 0xC72A9E4Fu, 0xCEA8117Bu, 0xAFC16179u, 0x6A6CCA49u, 0xB0B3021Eu, 0x369BED66u,
    0x6EEAA516u, 0x1C3CC02Du, 0xA2D503E3u, 0x5357DFB2u, 0xB39978C4u, 0xFB100CADu, 0xAAB5120Cu, 0x04899E62u,
    0xD6306DDDu, 0x9E8E1463u, 0x1127E7B2u, 0xFC546E56u, 0x44986FF2u, 0x8C4FD900u, 0x1FB6289Fu, 0xA7F52C50u,
    0xF93E0D23u, 0xBE97B452u, 0x470912D4u, 0x54A1A114u, 0x367BC0B3u, 0x59AF052Du, 0xC1B12636u, 0x8A83EEAAu,
    0xFE35B35Du, 0x5FFCBF51u, 0xE13BA01Cu, 0x923DFA01u
    };
    constexpr u32 sig_words[]={
    0x813F965Eu, 0xEE8E2F83u, 0x2B6ED39Du, 0x47C0C770u, 0x1DF3BC56u, 0x0DE9BCE2u, 0x518708C6u, 0x5F54BD36u,
    0x7EA4A14Eu, 0xF2D05C9Au, 0x2A41FC7Du, 0x86C9EBE9u, 0x1FCE683Cu, 0x1BB02178u, 0x934211B5u, 0x4E4E88CDu,
    0x94EC8CD3u, 0x5FA2AF2Cu, 0xB5A05501u, 0x9F919D4Fu, 0x44ABE7CAu, 0xC42E202Fu, 0x0651F78Du, 0xAC386A40u,
    0x53118EEEu, 0xAD96B50Cu, 0xA37356DEu, 0x33FB1762u, 0x614AEB83u, 0xC11E98FEu, 0xE6EBCC5Fu, 0x65EA7037u,
    0xEEC45C11u, 0x47BE6F61u, 0x148DDF5Au, 0xF69CEBC1u, 0xF7F1CDE6u, 0x3691BE48u, 0x714C6FBDu, 0x414EEDD9u,
    0x767DD1D3u, 0xD7E45FFAu, 0x6AA75F10u, 0x8630B812u, 0x8BD8D6D4u, 0x1D6C546Au, 0xACF55513u, 0x9840C832u,
    0x43FFB4A7u, 0xEEC762A9u, 0x264BDB8Bu, 0xA3A2F8F4u, 0xE2307F12u, 0x8BDB7CD4u, 0x0D14F504u, 0xAE7BECC1u,
    0x8143F5B5u, 0x842EF71Eu, 0xB2B38EBAu, 0xADD8FE6Bu, 0x538D3774u, 0x12738071u, 0x709D0D58u, 0xFED8E454u
    };
    constexpr u32 hash_words[]={
    0xF71A4AC5u, 0xCBAA6C4Au, 0x4B06C391u, 0x6559738Bu, 0xE48C644Du
    };
    constexpr u32 salt_words[]={
    0x54455354u, 0x5F534947u, 0x30310000u
    };
    for (u32 i=0;i<68;++i)c.Store32(key+i*4,key_words[i]);
    for (u32 i=0;i<64;++i)c.Store32(sig+i*4,sig_words[i]);
    for (u32 i=0;i<5;++i)c.Store32(hash+i*4,hash_words[i]);
    for (u32 i=0;i<3;++i)c.Store32(salt+i*4,salt_words[i]);
    REQUIRE(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
    for (u32 i=0;i<64;++i)CHECK(c.Load32(sig+i*4)==sig_words[i]);
    for (u32 i=0;i<68;++i)CHECK(c.Load32(key+i*4)==key_words[i]);
    for (u32 i:{0u,7u,32u,63u}) {
      c.Store32(sig+i*4,sig_words[i]^1u);
      CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
      c.Store32(sig+i*4,sig_words[i]);
    }
    c.Store32(hash,hash_words[0]^1u);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(hash,hash_words[0]);
    c.Store32(salt,salt_words[0]^1u);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(salt,salt_words[0]);
    c.Store32(key+4,5);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(key+4,3);
    c.Store32(key+20,key_words[5]&~1u);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(key+20,key_words[5]);
    for (u32 i=0;i<64;++i)c.Store32(sig+i*4,key_words[i+4]);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{0,hash,salt,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,0xfffffffc,salt,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,0xfffffffc,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,0xfffffffc})==0);
    for (u32 i=0;i<64;++i)c.Store32(sig+i*4,sig_words[i]);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
  });
}


REX_TEST_CASE("metro_io_runtime: original encoded public signature e=65537",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 key=c.Alloc(272),sig=c.Alloc(256),hash=c.Alloc(20),salt=c.Alloc(12);
    constexpr u32 key_words[]={
    0x00000020u, 0x00010001u, 0x00000000u, 0x00000000u, 0xFC5F37DEu, 0x94B01009u, 0x576CA9FEu, 0x3292024Au,
    0x50EB7C43u, 0xABE90A15u, 0x21BC0C34u, 0xE83A6F60u, 0x794DC6D0u, 0xC7FF4527u, 0x85575A82u, 0xCBF6E882u,
    0xA20E86FFu, 0xF29D8F5Cu, 0xC0756208u, 0x967EB6BEu, 0x5D40B176u, 0xE9397DF8u, 0xF1967A7Cu, 0x7BDCA0AEu,
    0x89B23269u, 0x28F56B67u, 0xAD609BE7u, 0x97D91FBAu, 0x9C949CD9u, 0x6D1F8B27u, 0x1AC93130u, 0x2CCF7C7Au,
    0xCC56EDA9u, 0x022E9E3Bu, 0xC1FA4063u, 0x30927E6Fu, 0xD44B752Cu, 0x00A62E5Du, 0x253B10A8u, 0xB5319C70u,
    0x98A8FE72u, 0x287266B9u, 0xD1CA324Du, 0x4065DFB7u, 0xC8114C61u, 0x2C6D3703u, 0xBBC76B61u, 0xD72C6A72u,
    0xC2D08765u, 0xDD107FDCu, 0xE327C4DEu, 0xACEFA440u, 0x532443AEu, 0x21A97EA7u, 0x0FC98886u, 0x27FAA338u,
    0x1E413F5Fu, 0x8A5A3374u, 0x2A3A5A73u, 0x4FF88537u, 0x3B12B311u, 0x1DE6A904u, 0x52D6E1ADu, 0x7F16728Eu,
    0x5AF45A12u, 0x5DDEB7E6u, 0xE56FAD27u, 0x678A07B5u
    };
    constexpr u32 sig_words[]={
    0x70C801DDu, 0x59E5B756u, 0x14307427u, 0xD81A1DC2u, 0xF0E6FC66u, 0x1D84048Cu, 0x1C360C26u, 0x79433420u,
    0x6AF78354u, 0x7EBE51F7u, 0xFA69E275u, 0x9C73C615u, 0x3B587834u, 0xE95E87B5u, 0x5CF8AF43u, 0xECEFA05Cu,
    0x8EC8F18Fu, 0xC6559493u, 0x4E07D75Eu, 0x7C83D186u, 0xE976B6E3u, 0x22D949FEu, 0xBFB99361u, 0xACE039F3u,
    0x8DDA6B1Fu, 0xD2CCEA19u, 0x7055B4A8u, 0xE4E51E8Fu, 0xD6A2B63Eu, 0xC125CDB9u, 0x5BE18CF9u, 0x60853A30u,
    0xE66D0DDDu, 0xE314E2CFu, 0xD97726BAu, 0xCCAE5D32u, 0x11CB3AB3u, 0x4B06D6C6u, 0xEEF159FEu, 0x2A0A4B6Bu,
    0x1024C22Eu, 0x8607D0F0u, 0x0A648D5Cu, 0xBB359D76u, 0x96A3678Au, 0x2788A2BBu, 0xBCD4FAB7u, 0x8D3D1076u,
    0x050A046Eu, 0xBF26E377u, 0x567F02C4u, 0xB3B757E6u, 0xFB22873Au, 0xF152A05Cu, 0x83BE3FCAu, 0x51D043F2u,
    0xFCAF8A46u, 0x5E7CC485u, 0x2206240Cu, 0x26F36C5Cu, 0xC783FB73u, 0x540711CBu, 0x78CFB6AEu, 0x7DF3C317u
    };
    constexpr u32 hash_words[]={
    0xF71A4AC5u, 0xCBAA6C4Au, 0x4B06C391u, 0x6559738Bu, 0xE48C644Du
    };
    constexpr u32 salt_words[]={
    0x54455354u, 0x5F534947u, 0x30310000u
    };
    for (u32 i=0;i<68;++i)c.Store32(key+i*4,key_words[i]);
    for (u32 i=0;i<64;++i)c.Store32(sig+i*4,sig_words[i]);
    for (u32 i=0;i<5;++i)c.Store32(hash+i*4,hash_words[i]);
    for (u32 i=0;i<3;++i)c.Store32(salt+i*4,salt_words[i]);
    REQUIRE(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
    for (u32 i=0;i<64;++i)CHECK(c.Load32(sig+i*4)==sig_words[i]);
    for (u32 i=0;i<68;++i)CHECK(c.Load32(key+i*4)==key_words[i]);
    for (u32 i:{0u,7u,32u,63u}) {
      c.Store32(sig+i*4,sig_words[i]^1u);
      CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
      c.Store32(sig+i*4,sig_words[i]);
    }
    c.Store32(hash,hash_words[0]^1u);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(hash,hash_words[0]);
    c.Store32(salt,salt_words[0]^1u);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(salt,salt_words[0]);
    c.Store32(key+4,5);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(key+4,65537);
    c.Store32(key+20,key_words[5]&~1u);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    c.Store32(key+20,key_words[5]);
    for (u32 i=0;i<64;++i)c.Store32(sig+i*4,key_words[i+4]);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{0,hash,salt,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,0xfffffffc,salt,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,0xfffffffc,key})==0);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,0xfffffffc})==0);
    for (u32 i=0;i<64;++i)c.Store32(sig+i*4,sig_words[i]);
    CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
  });
}


#include "kernel_fixture.h"
#include "kernel/title_state.h"
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/types/status.h>
#include <rex/platform/file.h>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <tuple>
#include <rex/kernel/module.h>

namespace {
std::atomic<u32> metro_gfx_calls{0},metro_gfx_event{0},metro_gfx_pointer{0};
std::atomic<u32> metro_gfx_thread{0},metro_gfx_first{0},metro_gfx_last{0};
void MetroGraphicsProbe(PPCContext& ctx,u8* base) {
  metro_gfx_event=ctx.r4.u32;
  metro_gfx_pointer=ctx.r5.u32;
  auto* thread=rex::kernel::KernelThread::GetCallingThread();
  metro_gfx_thread=thread?thread->GetThreadState()->GetThreadID():0;
  metro_gfx_first=base[ctx.r5.u32];
  metro_gfx_last=base[ctx.r5.u32+(ctx.r4.u32==1?63:7)];
  metro_gfx_calls.fetch_add(1);
}
}

REX_TEST_CASE("metro_graphics_notification: original registration and synchronous 64/8 byte ABI",
              "[kernel][metro_graphics_notification]") {
  using namespace rex::kernel;
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& state=StateOf(c.GetRuntime());
    auto* dispatcher=state.GetFunctionDispatcher();
    const u32 callback=0x816CBFD8;
    REQUIRE(dispatcher->InitializeFunctionTable(0x816C0000,0x10000,0x816C0000,0x10000));
    REQUIRE(dispatcher->SetFunction(callback,&MetroGraphicsProbe));
    metro_gfx_calls=0;
    const u32 payload=c.Alloc(64);
    c.Store32(payload,0xab000000);
    c.Store32(payload+4,0x000000ef);
    c.Store32(payload+60,0x000000cd);
    // A mapped but non-retail registration must not acquire this private
    // system callback contract. The fixture explicitly selects the test scope.
    c.Kernel("VdRegisterXamGraphicsNotification",{callback});
    CHECK(state.metro_xam_graphics_callback.load()==0);
    state.retail_xam_hmodule=1;
    struct Reset { decltype(state)& value; ~Reset(){value.retail_xam_hmodule=0;value.metro_xam_graphics_callback.store(0);} } reset{state};
    c.Kernel("VdRegisterXamGraphicsNotification",{0xdeadbeec});
    CHECK(state.metro_xam_graphics_callback.load()==0);
    c.Kernel("VdRegisterXamGraphicsNotification",{callback});
    REQUIRE(state.metro_xam_graphics_callback.load()==callback);
    REQUIRE(c.Kernel("VdCallGraphicsNotificationRoutines",{1,payload})==X_STATUS_SUCCESS);
    CHECK(metro_gfx_calls.load()==1);
    CHECK(metro_gfx_event.load()==1);
    CHECK(metro_gfx_pointer.load()==payload);
    CHECK(metro_gfx_first.load()==0xab);
    CHECK(metro_gfx_last.load()==0xcd);
    CHECK(metro_gfx_thread.load()==KernelThread::GetCallingThread()->GetThreadState()->GetThreadID());
    REQUIRE(c.Kernel("VdCallGraphicsNotificationRoutines",{9,payload})==X_STATUS_SUCCESS);
    CHECK(metro_gfx_calls.load()==2);
    CHECK(metro_gfx_event.load()==9);
    CHECK(metro_gfx_last.load()==0xef);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{9,0})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{1,0xfffffff0})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{10,payload})==X_STATUS_NOT_SUPPORTED);
    CHECK(metro_gfx_calls.load()==2);
    c.Kernel("VdRegisterXamGraphicsNotification",{0});
    CHECK(state.metro_xam_graphics_callback.load()==0);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{1,payload})==X_STATUS_SUCCESS);
    CHECK(metro_gfx_calls.load()==2);
  });
}

REX_TEST_CASE("metro_graphics_notification: genuine original HUD resource XEX maps byte for byte",
              "[kernel][metro_graphics_notification][metro_hud_skin]") {
  using namespace rex::kernel;
  const char* root=std::getenv("METRO_ORIGINAL_HUD_SKIN_FIXTURES");
  REQUIRE(root);
  const std::filesystem::path source(root);
  const auto decoded=rex::platform::ReadHostFile(source/"huduiskin.decoded");
  REQUIRE(decoded);
  REQUIRE(decoded->size()==233472);
  rex::test::KernelFixture fixture([&](const std::filesystem::path& dir) {
    std::filesystem::copy_file(source/"huduiskin.xex",dir/"huduiskin.xex");
  });
  fixture.RunOnGuestThread([&](rex::test::Caller& c) {
    const auto path=c.AllocString("game:\\huduiskin.xex");
    const u32 out=c.Alloc(4),data=c.Alloc(4),size=c.Alloc(4);
    REQUIRE(c.Kernel("XexLoadImage",{path,0x40000008,0,out})==X_STATUS_SUCCESS);
    const u32 handle=c.Load32(out);
    REQUIRE(handle);
    auto& memory=c.GetRuntime().GetGuestMemory();
    const auto span=memory.GetReadOnlySpan(0x90F90000,233472);
    REQUIRE(span);
    REQUIRE(std::memcmp(span->data(),decoded->data(),decoded->size())==0);
    CHECK_FALSE(c.GetRuntime().FindFunction(0x90F90000));
    for (const auto& item : {std::tuple<const char*,u32,u32>{"skin",0x90F90000,75851},
                            {"xam",0x90FA2880,156069}}) {
      REQUIRE(c.Kernel("XexGetModuleSection",{handle,c.AllocString(std::get<0>(item)),data,size})==X_STATUS_SUCCESS);
      CHECK(c.Load32(data)==std::get<1>(item));
      CHECK(c.Load32(size)==std::get<2>(item));
      CHECK(c.Load32(c.Load32(data))==0x5855495a);
    }
    REQUIRE(c.Kernel("XexUnloadImage",{handle})==X_STATUS_SUCCESS);
    CHECK_FALSE(c.GetRuntime().GetModuleRegistry().FindUserModule("huduiskin.xex"));
  });
}

REX_TEST_CASE("metro_graphics_notification: system records follow GPU progress and wrap",
              "[kernel][metro_graphics_notification]") {
  using namespace rex::kernel;
  const char* previous = std::getenv("X360_METRO_GUIDE_LAUNCH");
  const std::optional<std::string> saved =
      previous ? std::optional<std::string>{previous} : std::nullopt;
  auto update = [](const char* value) {
#ifdef _WIN32
    return _putenv_s("X360_METRO_GUIDE_LAUNCH", value ? value : "");
#else
    return value ? setenv("X360_METRO_GUIDE_LAUNCH",value,1) : unsetenv("X360_METRO_GUIDE_LAUNCH");
#endif
  };
  struct Restore {
    decltype(update) set;
    const std::optional<std::string>& saved;
    ~Restore() { set(saved ? saved->c_str() : nullptr); }
  } restore{update,saved};
  REQUIRE(update("1")==0);
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& runtime = c.GetRuntime();
    auto& state = StateOf(runtime);
    state.retail_xam_hmodule = 1;
    struct Reset {
      decltype(state)& value;
      ~Reset() { value.retail_xam_hmodule=0; value.metro_system_buffers.Reset(); }
    } reset{state};
    const auto progress = runtime.GetGuestMemory().Allocate(4,4096,GuestProtect::kReadWrite,
                                                           GuestHeap::kPhysical);
    REQUIRE(progress);
    c.Store32(*progress,0);
    const u32 descriptor = c.Alloc(0x94), output = c.Alloc(0x98), token = c.Alloc(4);
    c.Store32(output+0x94,0xa1b2c3d4);
    c.Kernel("VdSetSystemCommandBufferGpuIdentifierAddress",{*progress});
    c.Kernel("VdGetSystemCommandBuffer",{output,token});
    CHECK(c.Load32(output)==0);
    CHECK(c.Load32(token)==3);
    CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0})==0);
    c.Store32(*progress,3);
    REQUIRE(c.Kernel("VdQuerySystemCommandBuffer",{0})==1);
    for (u32 cycle=0; cycle<5; ++cycle) {
      c.Store32(descriptor,0x1000+cycle*4);
      c.Store32(descriptor+0x90,0x12340000+cycle);
      c.Kernel("VdSetSystemCommandBuffer",{descriptor});
      c.Kernel("VdGetSystemCommandBuffer",{output,token});
      CHECK(c.Load32(token)==5+cycle*2);
      CHECK(c.Load32(output)==0x1000+cycle*4);
      CHECK(c.Load32(output+0x90)==0x12340000+cycle);
      CHECK(c.Load32(output+0x94)==0xa1b2c3d4);
      c.Store32(*progress,c.Load32(token));
      CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0})==1);
    }
    const u32 texture = c.Alloc(0x34);
    c.Store32(texture+0x20,0xa0100026);
    c.Store32(texture+0x30,0x12345678);
    c.Store32(descriptor+8,0xa0100000);
    c.Store32(descriptor+12,0x26);
    auto& ctx=c.GetContext();
    const auto lr=ctx.lr;
    const auto previous_r31=ctx.r31.u64;
    ctx.lr=0x81842BFC;
    ctx.r31.u64=texture;
    c.Kernel("VdSetSystemCommandBuffer",{descriptor});
    ctx.lr=lr;
    ctx.r31.u64=previous_r31;
    c.Kernel("VdGetSystemCommandBuffer",{output,token});
    {
      auto& buffers=state.metro_system_buffers;
      std::lock_guard lock(buffers.mutex);
      const auto& scanout=buffers.scanouts[buffers.read];
      REQUIRE(scanout);
      CHECK((*scanout)[1]==0xa0100026);
      CHECK((*scanout)[5]==0x12345678);
    }
    CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0xfffffff0})==0);
    c.Kernel("VdSetSystemCommandBufferGpuIdentifierAddress",{0});
    CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0})==0);
    REQUIRE(runtime.GetGuestMemory().Free(*progress));
  });
}
// Real original font authentication: only locally staged, verified original
// public signed payloads. Never print the signature, digest or font bytes.
#include <cstdlib>
#include <rex/platform/file.h>

REX_TEST_CASE("metro_io_runtime: actual original XTT signatures through native guest exports",
              "[kernel][crypt][metro_original_fonts]") {
  const char* root=std::getenv("METRO_ORIGINAL_FONT_FIXTURES");
  REQUIRE(root!=nullptr);
  struct Case { const char* name; u32 length; };
  constexpr Case cases[]={
    {"SegoeXbox-Light.xtt.bin",3836},
    {"XenonCLatin.xtt.bin",48892},
    {"XenonJKLatin.xtt.bin",98044},
  };
  for (const auto& item:cases) {
    INFO(item.name);
    const auto data=rex::platform::ReadHostFile(std::filesystem::path(root)/item.name);
    REQUIRE(data);
    REQUIRE(data->size()==288u+item.length);
    KernelFixture fixture;
    fixture.RunOnGuestThread([&](Caller& c) {
      const u32 key=c.Alloc(272),length=c.Alloc(4),sig=c.Alloc(256),
                salt=c.Alloc(12),hash=c.Alloc(20),payload=c.Alloc(item.length);
      auto word=[&](u32 offset) {
        return (u32((*data)[offset])<<24)|(u32((*data)[offset+1])<<16)|
               (u32((*data)[offset+2])<<8)|u32((*data)[offset+3]);
      };
      auto copy=[&](u32 target,u32 offset,u32 count) {
        for (u32 i=0;i<count;i+=4)c.Store32(target+i,word(offset+i));
      };
      copy(sig,0,256);
      copy(salt,256,12);
      copy(payload,288,item.length);
      c.Store32(length,272);
      REQUIRE(c.Kernel("XeKeysGetKey",{0x39,key,length})==0);
      c.Kernel("XeCryptRotSumSha",{payload,item.length,0,0,hash,20});
      // Keep mismatches opaque: only a boolean is printed on failure.
      bool hash_matches=true;
      for(u32 i=0;i<20;i+=4)hash_matches &= c.Load32(hash+i)==word(268+i);
      REQUIRE(hash_matches);
      REQUIRE(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
      const u32 offset=(item.length/2)&~3u;
      c.Store32(payload+offset,word(288+offset)^1u);
      c.Kernel("XeCryptRotSumSha",{payload,item.length,0,0,hash,20});
      CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==0);
      c.Store32(payload+offset,word(288+offset));
      c.Kernel("XeCryptRotSumSha",{payload,item.length,0,0,hash,20});
      CHECK(c.Kernel("XeCryptBnQwBeSigVerify",{sig,hash,salt,key})==1);
    });
  }
}

REX_TEST_CASE("metro_io_runtime: the hosted console ID is generated once and kept",
              "[kernel][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 raw = c.Alloc(8), text = c.Alloc(16), again = c.Alloc(8);
    for (u32 off = 0; off < 16; off += 4) c.Store32(text + off, 0x5A5A5A5Au);
    REQUIRE(c.Kernel("XeKeysGetConsoleID", {raw, text}) == 0);
    REQUIRE(c.Kernel("XeKeysGetConsoleID", {again, 0}) == 0);
    u64 value = 0;
    for (u32 i = 0; i < 5; ++i) {
      const u8 byte = static_cast<u8>(c.Load32(raw + i) >> 24);
      CHECK(byte == static_cast<u8>(c.Load32(again + i) >> 24));
      value = value << 8 | byte;
    }
    // Retail 80109010: "%011I64u%X" of (id >> 4, id & 0xF), 12 characters, no terminator.
    std::string expected = std::format("{:011}{:X}", value >> 4, value & 0xF);
    std::string written;
    for (u32 i = 0; i < 12; ++i) written.push_back(static_cast<char>(c.Load32(text + i) >> 24));
    CHECK(written == expected);
    CHECK((c.Load32(text + 12) >> 24) == 0x5A);
    CHECK(c.Kernel("XeKeysGetConsoleID", {0, 0}) == 0);
  });
}

REX_TEST_CASE("metro_io_runtime: roaming obfuscation round-trips XAM's Account record",
              "[kernel][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    // XAM's profile Account: 0x17C bytes in, 0x194 out (81686978).
    const u32 plain = c.Alloc(0x17C), sealed = c.Alloc(0x194), opened = c.Alloc(0x17C);
    const u32 sealed_size = c.Alloc(4), opened_size = c.Alloc(4);
    for (u32 off = 0; off < 0x17C; off += 4) c.Store32(plain + off, 0x01020304u * (off + 1));
    REQUIRE(c.Kernel("XeKeysObfuscate", {1, plain, 0x17C, sealed, sealed_size}) == 0);
    CHECK(c.Load32(sealed_size) == 0x194);
    bool differs = false;
    for (u32 off = 0; off < 0x17C; off += 4)
      differs |= c.Load32(sealed + 0x18 + off) != c.Load32(plain + off);
    CHECK(differs);
    REQUIRE(c.Kernel("XeKeysUnObfuscate", {1, sealed, 0x194, opened, opened_size}) == 1);
    CHECK(c.Load32(opened_size) == 0x17C);
    for (u32 off = 0; off < 0x17C; off += 4) CHECK(c.Load32(opened + off) == c.Load32(plain + off));
    // Any changed byte fails the hash.
    c.Store32(sealed + 0x100, c.Load32(sealed + 0x100) ^ 1);
    CHECK(c.Kernel("XeKeysUnObfuscate", {1, sealed, 0x194, opened, opened_size}) == 0);
    CHECK(c.Kernel("XeKeysUnObfuscate", {1, sealed, 0x17, opened, opened_size}) == 0);
    // Console-bound obfuscation uses the hosted console's own key: it round-trips on this
    // console and does not open as roaming data.
    REQUIRE(c.Kernel("XeKeysObfuscate", {0, plain, 0x17C, sealed, sealed_size}) == 0);
    CHECK(c.Kernel("XeKeysUnObfuscate", {1, sealed, 0x194, opened, opened_size}) == 0);
    REQUIRE(c.Kernel("XeKeysUnObfuscate", {0, sealed, 0x194, opened, opened_size}) == 1);
    for (u32 off = 0; off < 0x17C; off += 4) CHECK(c.Load32(opened + off) == c.Load32(plain + off));
    // XNet seals the machine account with an HMAC keyed by the same console key (0x17).
    const u32 digest = c.Alloc(0x14), again = c.Alloc(0x14);
    REQUIRE(c.Kernel("XeKeysHmacSha", {0x17, plain, 8, 0, 0, 0, 0, digest, 0x14}) == 0);
    REQUIRE(c.Kernel("XeKeysHmacSha", {0x17, plain, 8, 0, 0, 0, 0, again, 0x14}) == 0);
    for (u32 off = 0; off < 0x14; off += 4) CHECK(c.Load32(digest + off) == c.Load32(again + off));
    CHECK(c.Kernel("XeKeysHmacSha", {0x18, plain, 8, 0, 0, 0, 0, digest, 0x14}) != 0);
  });
}

REX_TEST_CASE("metro_io_runtime: the hosted console signs and verifies package hashes",
              "[kernel][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 hash = c.Alloc(0x14), signature = c.Alloc(0x228), cert = c.Alloc(0x1A8);
    const u32 same = c.Alloc(4), id = c.Alloc(8);
    for (u32 off = 0; off < 0x14; off += 4) c.Store32(hash + off, 0x11223344u + off);
    REQUIRE(c.Kernel("XeKeysConsolePrivateKeySign", {hash, signature}) == 0);
    REQUIRE(c.Kernel("XeKeysGetConsoleCertificate", {cert}) == 0);
    REQUIRE(c.Kernel("XeKeysGetConsoleID", {id, 0}) == 0);
    // Retail layout: certificate size, then the console ID; the signature carries the certificate.
    CHECK((c.Load32(cert) >> 16) == 0x1A8);
    for (u32 i = 0; i < 5; ++i) CHECK((c.Load32(cert + 2 + i) >> 24) == (c.Load32(id + i) >> 24));
    for (u32 off = 0; off < 0x1A8; off += 4) CHECK(c.Load32(signature + off) == c.Load32(cert + off));
    c.Store32(same, 0xFFFFFFFFu);
    CHECK(c.Kernel("XeKeysConsoleSignatureVerification", {hash, signature, same}) == 1);
    CHECK(c.Load32(same) == 1);
    CHECK(c.Kernel("XeKeysConsoleSignatureVerification", {hash, signature, 0}) == 1);
    // A different hash, a changed signature or a changed certificate fails.
    c.Store32(hash, c.Load32(hash) ^ 1);
    CHECK(c.Kernel("XeKeysConsoleSignatureVerification", {hash, signature, 0}) == 0);
    c.Store32(hash, c.Load32(hash) ^ 1);
    c.Store32(signature + 0x1C0, c.Load32(signature + 0x1C0) ^ 0x100);
    CHECK(c.Kernel("XeKeysConsoleSignatureVerification", {hash, signature, 0}) == 0);
    c.Store32(signature + 0x1C0, c.Load32(signature + 0x1C0) ^ 0x100);
    c.Store32(signature + 0x40, c.Load32(signature + 0x40) ^ 1);
    CHECK(c.Kernel("XeKeysConsoleSignatureVerification", {hash, signature, same}) == 0);
    CHECK(c.Load32(same) == 0);
  });
}

REX_TEST_CASE("metro_io_runtime: security detection masks follow the kernel contract",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    // No counter measure is active on a console that has not been told to activate one,
    // so XAM keeps a Live sign-in a Live sign-in.
    CHECK(c.Kernel("XeKeysSecuritySetActivated",{0})==X_STATUS_SUCCESS);
    CHECK(c.Kernel("XeKeysSecurityGetActivated",{})==0u);
    CHECK(c.Kernel("XeKeysSecuritySetDetected",{0x40})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("XeKeysSecuritySetDetected",{5})==X_STATUS_SUCCESS);
    CHECK((c.Kernel("XeKeysSecurityGetDetected",{})&0x20u)==0x20u);
    CHECK(c.Kernel("XeKeysSecuritySetActivated",{0x24})==X_STATUS_SUCCESS);
    CHECK(c.Kernel("XeKeysSecurityGetActivated",{})==0x24u);
    CHECK(c.Kernel("XeKeysSecuritySetActivated",{0})==X_STATUS_SUCCESS);
  });
}

REX_TEST_CASE("metro_io_runtime: only the system process records the last KDC time",
              "[kernel][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 type = c.Kernel("KeGetCurrentProcessType", {});
    const u32 result = c.Kernel("XexSetLastKdcTime", {0x01DB4C2A12345678ull});
    CHECK(result == (type == 2 ? X_STATUS_SUCCESS : X_STATUS_ACCESS_DENIED));
  });
}

REX_TEST_CASE("metro_io_runtime: Diffie-Hellman in the default 768-bit group",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 exponent = c.Alloc(0x60), output = c.Alloc(0x60), base = c.Alloc(0x60);
    auto store8 = [&c](u32 address, u8 value) {
      const u32 word = address & ~3u, shift = 8 * (3 - (address & 3));
      c.Store32(word, (c.Load32(word) & ~(0xFFu << shift)) | (u32{value} << shift));
    };
    for (u32 i = 0; i < 0x60; ++i) store8(exponent + i, static_cast<u8>(i + 1));
    REQUIRE(c.Kernel("XeCryptBnDwLeDhModExp", {0, exponent, output, 0}) == 1);
    // pow(2, exponent, Oakley group 1 prime), little-endian.
    const char* expected =
        "44e07d10000a2b308c8f13ae8179565000cd33ae4dcb793b9d677d1922e275069e9ed262dad3c72a"
        "ff744e71fc8c2651a5749e761b1c3dfceb3ff8e3a1aadc39043162f5a74425a91d493fc230bbc931"
        "a0f77b20dce7b6788f4364c27a8eaf2c";
    for (u32 i = 0; i < 0x60; ++i) {
      const u32 byte = std::stoul(std::string(expected + i * 2, 2), nullptr, 16);
      CHECK(c.Load8(output + i) == byte);
    }
    // An explicit base: 3^2 = 9.
    for (u32 i = 0; i < 0x60; ++i) { store8(base + i, 0); store8(exponent + i, 0); }
    store8(base, 3); store8(exponent, 2);
    REQUIRE(c.Kernel("XeCryptBnDwLeDhModExp", {base, exponent, output, 0}) == 1);
    CHECK(c.Load8(output) == 9);
    for (u32 i = 1; i < 0x60; ++i) CHECK(c.Load8(output + i) == 0);
    // A public value must lie strictly between 1 and the prime minus 1; 9 is fine, 1 is not.
    CHECK(c.Kernel("XeCryptBnDwLeDhInvalBase", {output, 0}) == 0);
    store8(base, 1);
    CHECK(c.Kernel("XeCryptBnDwLeDhInvalBase", {base, 0}) == 1);
    // The generator is 2.
    CHECK(c.Kernel("XeCryptBnDwLeDhEqualBase", {base, 0}) == 0);
    store8(base, 2);
    CHECK(c.Kernel("XeCryptBnDwLeDhEqualBase", {base, 0}) == 1);
    CHECK(c.Kernel("XeCryptBnDwLeDhInvalBase", {base, 0}) == 0);
    // Only 768- and 1024-bit groups.
    const u32 group = c.Alloc(8 + 0x100);
    c.Store32(group, 8);
    CHECK(c.Kernel("XeCryptBnDwLeDhModExp", {base, exponent, output, group}) == 0);
  });
}


REX_TEST_CASE("metro_io_runtime: XeKeysVerifyRSASignature checks the system manifest key",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    // The SHA1 of the 17559 system.manifest body and its signature, as the manifest holds them.
    constexpr u32 hash_words[]={
    0x4F47E834u, 0xDAF7DACEu, 0xF9B9FFF6u, 0xC0624FCEu, 0xBAD4ADCBu
    };
    constexpr u32 signature_words[]={
    0x3C1B9F51u, 0x8A9D402Fu, 0xE3907B13u, 0x65095919u, 0xFCD2A037u, 0x659A6591u, 0x3916AF2Eu, 0x48E02FB4u,
    0x4EA8C2D2u, 0xBB7BAFE8u, 0x66C48863u, 0x70DD837Fu, 0x2C903844u, 0x24970C15u, 0xFE877263u, 0x8F0731CBu,
    0x6E3E3B4Eu, 0x5F48FA4Au, 0xAB76263Au, 0x1F68E5EDu, 0x3D86260Bu, 0xAA1BE338u, 0x68FD649Cu, 0xE8F6767Cu,
    0xA164ECF5u, 0xDCCF8060u, 0x71538F47u, 0xB5720ED6u, 0x4C637A0Fu, 0x6DCC5916u, 0xAE9F4619u, 0xF6B9C504u,
    0x4BF6516Eu, 0x6FC633F0u, 0xF3B8BD65u, 0x60A08CBFu, 0x47277A13u, 0x309FC1BEu, 0xB6725192u, 0x505DE11Bu,
    0x62C486CCu, 0x93E57429u, 0x68B2F7EAu, 0x19DE8C3Eu, 0x63D6277Fu, 0x61DAA3B9u, 0x2A5EA6AFu, 0xC6E70F44u,
    0x36555FFDu, 0x6501A0B5u, 0x8DA74B8Fu, 0x04AB1692u, 0xBB1D7A5Eu, 0x0B4A50B7u, 0x6E3E32CFu, 0x43E70EF6u,
    0xDC7FD2CAu, 0xC3E3BD94u, 0x0A115ABCu, 0xD42CAD3Du, 0x81919D9Bu, 0xFF9C9428u, 0x8E2E8143u, 0x2404AE78u
    };
    const u32 hash=c.Alloc(20),signature=c.Alloc(0x100);
    for (u32 i=0;i<5;++i) c.Store32(hash+i*4,hash_words[i]);
    for (u32 i=0;i<64;++i) c.Store32(signature+i*4,signature_words[i]);
    CHECK(c.Kernel("XeKeysVerifyRSASignature",{0,hash,signature})==1);
    CHECK(c.Kernel("XeKeysVerifyRSASignature",{1,hash,signature})==0);
    c.Store32(hash,hash_words[0]^1);
    CHECK(c.Kernel("XeKeysVerifyRSASignature",{0,hash,signature})==0);
    CHECK(c.Kernel("XeKeysVerifyRSASignature",{0,0,signature})==0);
  });
}

REX_TEST_CASE("metro_io_runtime: XeKeysVerifyRSASignature checks Live content with key 1",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    // The XSigner signature of an Epix page epix.xbox.com served in December 2026
    // (DashGamesMP-London.xml, at +0x30 of its header) and the hash it signs.
    constexpr u32 hash_words[]={
    0x4D2A0F8Du, 0xB064F9EEu, 0xE3B0DAC2u, 0x7702BEA6u, 0x260B7EC1u
    };
    constexpr u32 signature_words[]={
    0x8CE9BB63u, 0x8459EEEDu, 0x8C90A979u, 0x6F145BD0u, 0x462B7F77u, 0x3AC039C0u, 0xF8BD6EB1u, 0xECCA8C55u,
    0x30C11375u, 0xD5259C7Au, 0x99501551u, 0xD1833136u, 0x3F5C1F75u, 0x04F7C4D9u, 0xA25E46E0u, 0x642661B5u,
    0x381C4158u, 0xFE960474u, 0x10722521u, 0x0489AE10u, 0x2352FE2Bu, 0x2C2A513Cu, 0x112C96F3u, 0xAE99EBECu,
    0xB1A3F7A7u, 0x0BB1BD3Cu, 0x3E4D6CD5u, 0x6BB4FED8u, 0x633B3DB7u, 0x3FB7FE74u, 0x302A7DFBu, 0xBDFBAA6Au,
    0xC1ED170Cu, 0x6ABEE50Du, 0xF11519E3u, 0x2A019CE3u, 0xC32A1CE5u, 0x880D14C5u, 0x4DD0AC52u, 0xA3B44E74u,
    0x105622E7u, 0x3F6E9FF4u, 0x7D1D66EBu, 0x26C7258Cu, 0xCF729144u, 0xE11127EDu, 0x8768C39Cu, 0x6CCEF3CCu,
    0x8A2DE495u, 0xF84B92AFu, 0x20693CE8u, 0x0E324C75u, 0x565A777Au, 0xF634F459u, 0x93B8ECD2u, 0x232B1F5Fu,
    0x8FA2F6C1u, 0xA6023E9Au, 0x9E2A574Eu, 0x3E0A1CCAu, 0xD8F5C310u, 0x277DBE1Fu, 0x9EAA0500u, 0x3CFBBD12u
    };
    const u32 hash=c.Alloc(20),signature=c.Alloc(0x100);
    for (u32 i=0;i<5;++i) c.Store32(hash+i*4,hash_words[i]);
    for (u32 i=0;i<64;++i) c.Store32(signature+i*4,signature_words[i]);
    CHECK(c.Kernel("XeKeysVerifyRSASignature",{1,hash,signature})==1);
    for (u32 index : {0u,2u,3u,4u})
      CHECK(c.Kernel("XeKeysVerifyRSASignature",{index,hash,signature})==0);
    c.Store32(hash,hash_words[0]^1);
    CHECK(c.Kernel("XeKeysVerifyRSASignature",{1,hash,signature})==0);
  });
}

REX_TEST_CASE("metro_io_runtime: the kernel reports the 17559 version and its base",
              "[kernel][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    // XboxKrnlVersion (0x158) and XboxKrnlBaseVersion (0x157): u16 major, minor, build, qfe.
    const u32 version = ExportedType(c, 0x158), base = ExportedType(c, 0x157);
    REQUIRE(version);
    REQUIRE(base);
    CHECK(c.Load32(version) == 0x00020000u);
    CHECK(c.Load32(version + 4) == (17559u << 16));
    CHECK(c.Load32(base) == 0x00020000u);
    CHECK(c.Load32(base + 4) == (1888u << 16));
  });
}

// A guest ANSI_STRING naming path (XexLoadImageHeaders takes a counted string).
u32 AnsiName(Caller& c, const char* path) {
  const u32 text = c.AllocString(path), name = c.Alloc(8);
  const u32 length = static_cast<u32>(std::strlen(path));
  c.Store32(name, length << 16 | (length + 1));
  c.Store32(name + 4, text);
  return name;
}

REX_TEST_CASE("metro_io_runtime: XexLoadImageHeaders reads and checks XEX2 headers",
              "[kernel][xex][metro_io_runtime]") {
  // A header with a bad signature, a short file and a file that is not XEX2.
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::vector<char> header(0x1000, 0);
    std::memcpy(header.data(), "XEX2", 4);
    header[8] = 0x00; header[9] = 0x00; header[10] = 0x10; header[11] = 0x00;  // 0x1000 bytes
    header[0x10] = 0x00; header[0x11] = 0x00; header[0x12] = 0x02; header[0x13] = 0x00;
    header[0x200] = 0x00; header[0x201] = 0x00; header[0x202] = 0x01; header[0x203] = 0x84;
    header[0x308] = 0x00; header[0x309] = 0x00; header[0x30A] = 0x01; header[0x30B] = 0x74;
    std::ofstream(root / "unsigned.xex", std::ios::binary).write(header.data(), header.size());
    std::ofstream(root / "short.xex", std::ios::binary).write(header.data(), 0x100);
    header[0] = 'M';
    std::ofstream(root / "other.xex", std::ios::binary).write(header.data(), header.size());
  });
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 buffer = c.Alloc(0x2000);
    CHECK(c.Kernel("XexLoadImageHeaders", {AnsiName(c, "game:\\unsigned.xex"), buffer, 0x7FF}) ==
          0xC0000023u);
    CHECK(c.Kernel("XexLoadImageHeaders", {AnsiName(c, "game:\\unsigned.xex"), buffer, 0x800}) ==
          0xC0000023u);
    CHECK(c.Kernel("XexLoadImageHeaders", {AnsiName(c, "game:\\unsigned.xex"), buffer, 0x2000}) ==
          0xC0000221u);
    CHECK(c.Kernel("XexLoadImageHeaders", {AnsiName(c, "game:\\short.xex"), buffer, 0x2000}) ==
          0xC000007Bu);
    CHECK(c.Kernel("XexLoadImageHeaders", {AnsiName(c, "game:\\other.xex"), buffer, 0x2000}) ==
          0xC000007Bu);
    CHECK(c.Kernel("XexLoadImageHeaders", {AnsiName(c, "game:\\absent.xex"), buffer, 0x2000}) ==
          0xC0000034u);
  });
}

REX_TEST_CASE("metro_io_runtime: launching another title is refused, not reported as done",
              "[kernel][xex][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 headers = c.Alloc(0x1000);
    CHECK(c.Kernel("XexVerifyImageHeaders", {headers, 0x1000}) == 0xC000007Bu);
    c.Store32(headers, 0x58455832);  // XEX2
    CHECK(c.Kernel("XexVerifyImageHeaders", {headers, 0x7FF}) == 0xC0000023u);
    CHECK(c.Kernel("XexVerifyImageHeaders", {headers, 0x1000}) == 0xC00000BBu);
  });
}

REX_TEST_CASE("metro_io_runtime: only a title the host can start may replace this one",
              "[kernel][xex][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.GetRuntime().AllowTitleLaunch(0x584D07D1);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 headers = c.Alloc(0x1000);
    c.Store32(headers, 0x58455832);  // XEX2
    c.Store32(headers + 0x14, 2);    // optional headers: the entry point and the execution info
    c.Store32(headers + 0x18, 0x00010100);
    c.Store32(headers + 0x20, 0x00040006);
    c.Store32(headers + 0x24, 0x400);
    c.Store32(headers + 0x40C, 0x584D07D1);
    CHECK(c.Kernel("XexVerifyImageHeaders", {headers, 0x1000}) == 0u);
    c.Store32(headers + 0x40C, 0x584807E1);
    CHECK(c.Kernel("XexVerifyImageHeaders", {headers, 0x1000}) == 0xC00000BBu);
    c.Store32(headers + 0x24, 0xFFFFFFF8);  // execution info outside the headers
    CHECK(c.Kernel("XexVerifyImageHeaders", {headers, 0x1000}) == 0xC00000BBu);
  });
}

// An original 17559 XEX, staged locally only (METRO_ORIGINAL_XEX names one, such as dash.xex from
// the system update): its headers verify under the system key and the security info offset
// becomes the buffer address of the security info.
REX_TEST_CASE("metro_io_runtime: an original XEX's headers verify",
              "[kernel][xex][metro_original_xex]") {
  const char* original = std::getenv("METRO_ORIGINAL_XEX");
  REQUIRE(original != nullptr);
  const std::filesystem::path source(original);
  KernelFixture fixture([source](const std::filesystem::path& root) {
    std::filesystem::copy_file(source, root / "original.xex");
  });
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 buffer = c.Alloc(0x10000);
    REQUIRE(c.Kernel("XexLoadImageHeaders",
                     {AnsiName(c, "game:\\original.xex"), buffer, 0x10000}) == 0);
    const u32 security = c.Load32(buffer + 0x10);
    CHECK(security > buffer);
    CHECK(security < buffer + c.Load32(buffer + 8));
  });
}
