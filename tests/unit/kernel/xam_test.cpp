/**
 * @file        tests/unit/kernel/xam_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <cstring>

#include <rex/kernel/types/content.h>
#include <rex/kernel/title_runtime.h>
#include <rex/xam/content_manager.h>
#include <rex/xam/user_profile.h>
#include <rex/kernel/thread_state.h>
#include <rex/kernel/heap.h>
#include <rex/kernel/types/status.h>
#include <rex/kernel/object/object_table.h>

#include "kernel_fixture.h"
#include "kernel/title_state.h"
#include "xam/xam_state.h"
#include <atomic>
#include <rex/kernel/title_exit.h>
#include <rex/kernel/xboxkrnl.h>
#include <rex/title.h>

using rex::test::Caller;
using rex::test::KernelFixture;

REX_TEST_CASE("XAM: a content resolve reports the content as not found", "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 buffer = c.Alloc(260);
    CHECK(c.XAM("XamContentResolve", {0, c.Alloc(0x134), buffer, 260, 0, 0, 0}) ==
          rex::kernel::X_ERROR_NOT_FOUND);
  });
}

REX_TEST_CASE("XAM: a launch with no name ends the title", "[kernel][xam]") {
  KernelFixture fixture;
  rex::kernel::ThreadState host_state(0, 0, 0, StateOf(fixture.GetRuntime()).GetAddressSpace(),
                                      &fixture.GetRuntime());
  rex::kernel::ThreadState* previous = rex::kernel::ThreadState::Get();
  rex::kernel::ThreadState::Bind(&host_state);
  Caller c(*host_state.GetContext(),
           StateOf(fixture.GetRuntime()).GetAddressSpace()->GetVirtualMembase(),
           fixture.GetRuntime());
  c.XAM("XamLoaderLaunchTitle", {0, 0});
  rex::kernel::ThreadState::Bind(previous);
  CHECK(StateOf(fixture.GetRuntime()).IsTerminatingTitle());
}

namespace {
constexpr u32 kKnownSetting = 0x10040003;
constexpr u32 kUnknownSetting = 0x10040FFF;
constexpr u32 kBinarySetting = 0x63E80100;
constexpr u32 kHeaderSize = 8;
constexpr u32 kEntrySize = 40;

u32 ReadProfile(Caller& c, u32 user_index, u32 xuid_count, u32 xuids, u32 setting_count,
                u32 setting_ids, u32 buffer) {
  const u32 size_ptr = c.Alloc(4);
  c.Store32(size_ptr, 0);
  c.XAM("XamUserReadProfileSettings",
        {0, user_index, xuid_count, xuids, setting_count, setting_ids, size_ptr, 0, 0});
  return c.XAM("XamUserReadProfileSettings",
               {0, user_index, xuid_count, xuids, setting_count, setting_ids, size_ptr, buffer, 0});
}
}  // namespace

REX_TEST_CASE("XAM: a profile read writes 1 entry per XUID and setting", "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u64 own = rex::xam::CurrentXAM().GetUserProfile().GetXUID();
    const u64 other = own + 1;
    const u32 xuids = c.Alloc(16);
    c.Store64(xuids, own);
    c.Store64(xuids + 8, other);
    const u32 setting_ids = c.Alloc(4);
    c.Store32(setting_ids, kKnownSetting);
    const u32 buffer = c.Alloc(0x200);
    REQUIRE(ReadProfile(c, 0, 2, xuids, 1, setting_ids, buffer) == 0);
    CHECK(c.Load32(buffer) == 2);
    const u32 first = buffer + kHeaderSize;
    const u32 second = first + kEntrySize;
    CHECK(c.Load32(first) != 0);
    CHECK(c.Load32(first + 12) == static_cast<u32>(own));
    CHECK(c.Load32(first + 32) == 3);
    CHECK(c.Load32(second) == 0);
    CHECK(c.Load32(second + 12) == static_cast<u32>(other));
    CHECK(c.Load32(second + 16) == kKnownSetting);
    CHECK(c.Load32(second + 32) == 0);
  });
}

REX_TEST_CASE("XAM: an unknown profile setting reads as no value", "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 setting_ids = c.Alloc(8);
    c.Store32(setting_ids, kKnownSetting);
    c.Store32(setting_ids + 4, kUnknownSetting);
    const u32 buffer = c.Alloc(0x200);
    REQUIRE(ReadProfile(c, 0, 0, 0, 2, setting_ids, buffer) == 0);
    CHECK(c.Load32(buffer) == 2);
    const u32 second = buffer + kHeaderSize + kEntrySize;
    CHECK(c.Load32(buffer + kHeaderSize) != 0);
    CHECK(c.Load32(second) == 0);
    CHECK(c.Load32(second + 16) == kUnknownSetting);
  });
}

namespace {
u32 CreateSession(Caller& c) {
  const u32 handle_ptr = c.Alloc(4);
  REQUIRE(c.XAM("XamSessionCreateHandle", {handle_ptr}) == 0);
  return c.Load32(handle_ptr);
}

bool HandleResolves(Caller& c, u32 handle) {
  return static_cast<bool>(c.GetRuntime().GetObjectTable().Get(handle));
}
}  // namespace

REX_TEST_CASE("XAM: a session reference holds the session until its dereference", "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 session = CreateSession(c);
    const u32 object_ptr = c.Alloc(4);
    REQUIRE(c.XAM("XamSessionRefObjByHandle", {session, object_ptr}) == 0);
    const u32 object = c.Load32(object_ptr);
    CHECK(object != 0);
    CHECK(c.Kernel("NtClose", {session}) == 0);
    CHECK_FALSE(HandleResolves(c, session));
    CHECK(static_cast<bool>(c.GetRuntime().GetObjectTable().GetByAddress(object)));
    c.Kernel("ObDereferenceObject", {object});
    CHECK_FALSE(static_cast<bool>(c.GetRuntime().GetObjectTable().GetByAddress(object)));
  });
}

REX_TEST_CASE("XAM: a session dereference and close release the session", "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 session = CreateSession(c);
    const u32 object_ptr = c.Alloc(4);
    REQUIRE(c.XAM("XamSessionRefObjByHandle", {session, object_ptr}) == 0);
    c.Kernel("ObDereferenceObject", {c.Load32(object_ptr)});
    CHECK(HandleResolves(c, session));
    CHECK(c.Kernel("NtClose", {session}) == 0);
    CHECK_FALSE(HandleResolves(c, session));
  });
}

REX_TEST_CASE("XAM: a session reference refuses a handle that is not a session", "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 object_ptr = c.Alloc(4);
    CHECK(c.XAM("XamSessionRefObjByHandle", {0xF8001234, object_ptr}) ==
          rex::kernel::X_ERROR_INVALID_HANDLE);
    const u32 event_ptr = c.Alloc(4);
    REQUIRE(c.Kernel("NtCreateEvent", {event_ptr, 0, 0, 0}) == 0);
    const u32 event = c.Load32(event_ptr);
    CHECK(c.XAM("XamSessionRefObjByHandle", {event, object_ptr}) ==
          rex::kernel::X_ERROR_INVALID_HANDLE);
    CHECK(c.Kernel("NtClose", {event}) == 0);
  });
}

REX_TEST_CASE("XAM: a binary profile setting of size 0 is stored with no bytes", "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    constexpr u32 kBinaryType = 6;
    const u32 entry = c.Alloc(kEntrySize);
    c.Store32(entry + 16, kBinarySetting);
    c.Store32(entry + 24, kBinaryType << 24);
    c.Store32(entry + 32, 0);
    c.Store32(entry + 36, c.Alloc(4));
    REQUIRE(c.XAM("XamUserWriteProfileSettings", {0, 0, 1, entry, 0}) == 0);

    const u32 setting_ids = c.Alloc(4);
    c.Store32(setting_ids, kBinarySetting);
    const u32 buffer = c.Alloc(0x200);
    REQUIRE(ReadProfile(c, 0, 0, 0, 1, setting_ids, buffer) == 0);
    const u32 first = buffer + kHeaderSize;
    CHECK(c.Load8(first + 24) == kBinaryType);
    CHECK(c.Load32(first + 32) == 0);
  });
}

namespace {
constexpr u32 kXAMApp = 0xFE;
constexpr u32 kQueryVolumeDeviceType = 0x00020021;
constexpr u32 kQueryMessageSize = 0x4C;
constexpr u32 kSentinel = 0x5A5A5A5A;

u32 QueryVolumeDeviceType(Caller& c, const char* root, u32 result_ptr) {
  const u32 message = c.Alloc(kQueryMessageSize);
  for (u32 i = 0; root[i] != '\0'; ++i) {
    c.Store32(message + (i & ~3u),
              c.Load32(message + (i & ~3u)) |
                  (static_cast<u32>(static_cast<u8>(root[i])) << (24 - 8 * (i & 3))));
  }
  c.Store32(message + 0x44, result_ptr);
  return c.XAM("XMsgInProcessCall", {kXAMApp, kQueryVolumeDeviceType, message, kQueryMessageSize});
}
}  // namespace

REX_TEST_CASE("XAM: opening content reads the license from the header of the package owner",
              "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    constexpr u32 kHDD = 1;
    constexpr u32 kOtherTitleId = 0x52455831;
    constexpr u32 kLicense = 5;
    auto& manager = c.GetRuntime().GetContentManager();
    const u64 xuid = rex::xam::CurrentXAM().GetUserProfile().GetXUID();
    rex::kernel::XCONTENT_AGGREGATE_DATA data{};
    data.device_id = kHDD;
    data.content_type = rex::kernel::XContentType::kSavedGame;
    std::memcpy(data.file_name_raw, "rexsave", 7);
    data.xuid = xuid;
    data.title_id = kOtherTitleId;
    REQUIRE(manager.CreateContent("save", xuid, data));
    REQUIRE(manager.WriteContentHeaderFile(xuid, data, kLicense));
    REQUIRE(manager.CloseContent("save"));
    auto opened = manager.OpenContent("again", xuid, data);
    REQUIRE(opened);
    CHECK(*opened == kLicense);
  });
}

REX_TEST_CASE("XAM: a new title numbers its content devices from the first again",
              "[kernel][xam]") {
  const auto device_of_first_package = [] {
    std::string device;
    KernelFixture fixture;
    fixture.RunOnGuestThread([&device](Caller& c) {
      constexpr u32 kHDD = 1;
      const u64 xuid = rex::xam::CurrentXAM().GetUserProfile().GetXUID();
      rex::kernel::XCONTENT_AGGREGATE_DATA data{};
      data.device_id = kHDD;
      data.content_type = rex::kernel::XContentType::kSavedGame;
      std::memcpy(data.file_name_raw, "rexsave", 7);
      data.xuid = xuid;
      data.title_id = 0x52455831;
      REQUIRE(c.GetRuntime().GetContentManager().CreateContent("save", xuid, data));
      const auto link = c.GetRuntime().GetFileSystem().FindLink("save:");
      REQUIRE(link.has_value());
      device = *link;
    });
    return device;
  };
  const std::string first = device_of_first_package();
  const std::string second = device_of_first_package();
  CHECK_FALSE(first.empty());
  CHECK(first == second);
}

REX_TEST_CASE("XAM: the volume device type of a content root is the type of its device",
              "[kernel][xam]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    constexpr u32 kHDD = 1;
    constexpr u32 kTitleId = 0x52455831;
    const u64 xuid = rex::xam::CurrentXAM().GetUserProfile().GetXUID();
    rex::kernel::XCONTENT_AGGREGATE_DATA data{};
    data.device_id = kHDD;
    data.content_type = rex::kernel::XContentType::kSavedGame;
    std::memcpy(data.file_name_raw, "rexsave", 7);
    data.xuid = xuid;
    data.title_id = kTitleId;
    REQUIRE(c.GetRuntime().GetContentManager().CreateContent("save", xuid, data));

    const u32 result = c.Alloc(4);
    c.Store32(result, kSentinel);
    CHECK(QueryVolumeDeviceType(c, "save", result) == rex::kernel::X_E_SUCCESS);
    CHECK(c.Load32(result) == kHDD);

    c.Store32(result, kSentinel);
    CHECK(QueryVolumeDeviceType(c, "game", result) == rex::kernel::X_E_INVALIDARG);
    CHECK(c.Load32(result) == kSentinel);
  });
}

namespace xekeys_tests {

using rex::test::Caller;
using rex::test::KernelFixture;

REX_TEST_CASE("xekeys: the console sign export writes certificate and signature, refuses null",
              "[kernel][crypt]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 hash = c.Alloc(0x14);
    const u32 output = c.Alloc(0x228 + 4);
    for (u32 offset = 0; offset < 0x22C; offset += 4) c.Store32(output + offset, 0xCDCDCDCD);
    CHECK(c.Kernel("XeKeysConsolePrivateKeySign", {hash, output}) == 0);
    CHECK((c.Load32(output) >> 16) == 0x1A8);
    CHECK(c.Load32(output + 0x228) == 0xCDCDCDCD);  // nothing past the 0x80-byte signature
    CHECK(c.Kernel("XeKeysConsolePrivateKeySign", {hash, 0}) != 0);
    CHECK(c.Kernel("XeKeysConsolePrivateKeySign", {0, output}) != 0);
  });
}

}  // namespace xekeys_tests

using rex::kernel::TitleExitReason;

REX_TEST_CASE("KeBugCheckEx never returns and reports a bug check", "[kernel][bugcheck]") {
  static std::atomic<bool> g_returned;
  static std::atomic<int> g_reported;
  g_returned = false;
  g_reported = -1;
  KernelFixture fixture;
  auto exit_guard = fixture.GetRuntime().OnTitleExit(
      [](rex::kernel::TitleExitReason reason) { g_reported = static_cast<int>(reason); });
  fixture.RunUntilGuestThreadEnds([](Caller& c) {
    c.Kernel("KeBugCheckEx", {0x1234, 1, 2, 3, 4});
    g_returned = true;
  });
  CHECK_FALSE(g_returned);
  CHECK(g_reported == static_cast<int>(rex::kernel::TitleExitReason::kBugCheck));
}

REX_TEST_CASE("KeBugCheck never returns and reports a bug check", "[kernel][bugcheck]") {
  static std::atomic<bool> g_returned;
  static std::atomic<int> g_reported;
  g_returned = false;
  g_reported = -1;
  KernelFixture fixture;
  auto exit_guard = fixture.GetRuntime().OnTitleExit(
      [](rex::kernel::TitleExitReason reason) { g_reported = static_cast<int>(reason); });
  fixture.RunUntilGuestThreadEnds([](Caller& c) {
    c.Kernel("KeBugCheck", {0x1234});
    g_returned = true;
  });
  CHECK_FALSE(g_returned);
  CHECK(g_reported == static_cast<int>(rex::kernel::TitleExitReason::kBugCheck));
}

REX_TEST_CASE("VdQueryVideoMode returns the runtime video mode", "[kernel][video]") {
  rex::test::KernelFixture fixture;
  const rex::VideoMode expected = StateOf(fixture.GetRuntime()).GetVideoMode();
  fixture.RunOnGuestThread([expected](rex::test::Caller&) {
    rex::kernel::X_VIDEO_MODE mode{};
    rex::kernel::xboxkrnl::VdQueryVideoMode(&mode);
    CHECK(static_cast<rex::u32>(mode.display_width) == expected.width);
    CHECK(static_cast<rex::u32>(mode.display_height) == expected.height);
    CHECK(static_cast<f32>(mode.refresh_rate) == expected.refresh_rate);
    CHECK(static_cast<rex::u32>(mode.is_widescreen) == 1);
    CHECK(static_cast<rex::u32>(mode.is_hi_def) == 1);
    CHECK(static_cast<rex::u32>(mode.is_interlaced) == 0);
  });
}


#include "kernel_fixture.h"
#include <rex/kernel/types/status.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/title_runtime.h>

REX_TEST_CASE("metro_xconfig: console preference widths and read-write round trips",
              "[kernel][metro_xconfig]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const u32 buffer=c.Alloc(8), required=c.Alloc(4);
    struct Case {u32 selector,width,initial,replacement;};
    const Case cases[]={
      {1,2,0x1000,0x000a},
      {2,2,0,0x0168},
      {4,4,1,0x1234},
      {7,2,0,1},
      {0x12,1,0,1},
      {0x13,4,0,0x12345678},
    };
    auto get=[&](u32 selector,u32 ptr,u32 size,u32 length) {
      return c.Kernel("ExGetXConfigSetting",{7,selector,ptr,size,length});
    };
    auto set=[&](u32 selector,u32 ptr,u32 size) {
      return c.Kernel("ExSetXConfigSetting",{7,selector,ptr,size});
    };
    auto value=[&](u32 width) {
      u32 n=0;
      for(u32 i=0;i<width;++i)n=(n<<8)|c.Load8(buffer+i);
      return n;
    };
    for(auto item:cases) {
      INFO(item.selector);
      c.Store32(buffer,0xdeadbeef); c.Store32(required,0xabcd1234);
      REQUIRE(get(item.selector,0,0,required)==0);
      CHECK(c.Load32(required)==(item.width<<16|0x1234));
      REQUIRE(get(item.selector,buffer,item.width,required)==0);
      CHECK(value(item.width)==item.initial);
      CHECK(c.Load8(buffer+item.width)==(item.width==1?0xad:item.width==2?0xbe:0));
      c.Store32(buffer,item.replacement<<(8*(4-item.width)));
      REQUIRE(set(item.selector,buffer,item.width)==0);
      c.Store32(buffer,0);
      REQUIRE(get(item.selector,buffer,item.width,required)==0);
      CHECK(value(item.width)==item.replacement);
      c.Store32(buffer,0xdeadbeef);
      CHECK(get(item.selector,buffer,item.width-1,required)==rex::kernel::X_STATUS_BUFFER_TOO_SMALL);
      CHECK(c.Load32(buffer)==0xdeadbeef);
      CHECK(set(item.selector,buffer,item.width+1)==rex::kernel::X_STATUS_INVALID_PARAMETER);
      REQUIRE(get(item.selector,buffer,item.width,required)==0);
      CHECK(value(item.width)==item.replacement);
    }
    CHECK(get(1,0,2,required)==rex::kernel::X_STATUS_INVALID_PARAMETER_3);
    CHECK(get(0xffff,buffer,4,required)==rex::kernel::X_STATUS_INVALID_PARAMETER_2);
    c.Store32(buffer,0xdeadbeef);
    CHECK(get(1,buffer,2,0xfffffffc)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(buffer)==0xdeadbeef);
    CHECK(get(1,0xfffffffc,2,required)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(get(1,buffer,2,buffer)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(buffer)==0xdeadbeef);
    CHECK(set(1,0xfffffffc,2)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(set(1,buffer,2)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("ExSetXConfigSetting",{2,2,buffer,4})==rex::kernel::X_STATUS_INVALID_PARAMETER_1);
    REQUIRE(get(1,buffer,2,required)==0);
    CHECK(value(2)==0xa);
    // Restore app preference defaults after the test.
    for(auto item:cases) {
      c.Store32(buffer,item.initial<<(8*(4-item.width)));
      REQUIRE(set(item.selector,buffer,item.width)==0);
    }
  });
}

#include <rex/path_settings.h>
#include <filesystem>

REX_TEST_CASE("metro_xconfig: flag words keep the original code's changes",
              "[kernel][metro_xconfig]") {
  rex::test::KernelFixture fixture;
  // The flag words live in <user root>/xconfig; set aside any the test machine already has.
  const auto folder=REX_PATHS().user_root.Get()/"xconfig";
  const char* names[]={"category3-setting0C.bin","category3-setting0F.bin","category7-setting0B.bin"};
  for (auto* name:names) {
    std::error_code ec;
    std::filesystem::rename(folder/name,folder/(std::string(name)+".test-saved"),ec);
  }
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 buffer=c.Alloc(8);
    auto get32=[&](u32 category,u32 setting) {
      c.Store32(buffer,0xdeadbeef);
      REQUIRE(c.Kernel("ExGetXConfigSetting",{category,setting,buffer,4,0})==0);
      return c.Load32(buffer);
    };
    // A console set up through OOBE with the Microsoft user notice accepted.
    CHECK(get32(3,0x0C)==0x44u);
    CHECK(get32(7,0x0B)==0u);
    c.Store32(buffer,0xdeadbeef);
    REQUIRE(c.Kernel("ExGetXConfigSetting",{3,0x0F,buffer,1,0})==0);
    CHECK(c.Load8(buffer)==0u);
    // XamIsOobeCompleted-style clear and the dashboard's notice acceptance.
    CHECK(c.Kernel("ExReadModifyWriteXConfigSettingUlong",{3,0x0C,0xFFFFFFFBu,0})==0);
    CHECK(get32(3,0x0C)==0x40u);
    CHECK(c.Kernel("ExReadModifyWriteXConfigSettingUlong",{3,0x0C,0xFFFFFFFBu,4})==0);
    CHECK(get32(3,0x0C)==0x44u);
    CHECK(c.Kernel("ExReadModifyWriteXConfigSettingUlong",{7,0x0B,0xFFFFFFFBu,4})==0);
    CHECK(get32(7,0x0B)==4u);
    c.Store32(buffer,0x00000001u);
    CHECK(c.Kernel("ExSetXConfigSetting",{7,0x0B,buffer,4})==0);
    CHECK(get32(7,0x0B)==1u);
    CHECK(c.Kernel("ExReadModifyWriteXConfigSettingUlong",{3,0x0F,0,1})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("ExReadModifyWriteXConfigSettingUlong",{3,0x30,0,1})==X_STATUS_INVALID_PARAMETER_2);
  });
  CHECK(std::filesystem::exists(folder/"category3-setting0C.bin"));
  for (auto* name:names) {
    std::error_code ec;
    std::filesystem::remove(folder/name,ec);
    std::filesystem::rename(folder/(std::string(name)+".test-saved"),folder/name,ec);
  }
}
