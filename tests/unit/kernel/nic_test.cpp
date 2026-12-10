/**
 * @file        tests/unit/kernel/nic_test.cpp
 * @brief       The hosted Ethernet adapter behind the Nic* exports
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include <cstddef>

#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/types/thread.h>

#include "kernel_fixture.h"
#include "kernel/kernel.h"
#include "kernel/title_state.h"

using rex::u32;
using rex::u8;
using rex::test::Caller;
using rex::test::KernelFixture;

namespace {

constexpr u8 kStationMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};

std::mutex g_mutex;
std::vector<std::vector<u8>> g_frames;
std::vector<u32> g_kinds;
std::vector<u32> g_completed;
std::atomic<int> g_links{0};
std::atomic<u32> g_irql{0xFF};

void OnReceive(PPCContext& ctx, u8* base) {
  const u32 frame = ctx.r4.u32, length = ctx.r5.u32;
  std::lock_guard lock(g_mutex);
  g_frames.emplace_back(base + frame, base + frame + length);
  g_kinds.push_back(ctx.r7.u32);
  ctx.r3.u64 = 0;
}

void OnTransmitted(PPCContext& ctx, u8*) {
  std::lock_guard lock(g_mutex);
  g_completed.push_back(ctx.r4.u32);
  ctx.r3.u64 = 0;
}

void OnLink(PPCContext& ctx, u8* base) {
  g_irql = base[static_cast<u32>(ctx.r13.u64) + offsetof(rex::kernel::X_KPCR, current_irql)];
  ++g_links;
  ctx.r3.u64 = 0;
}

template <typename Pred>
bool WaitFor(Pred pred) {
  for (int i = 0; i < 400; ++i) {
    {
      std::lock_guard lock(g_mutex);
      if (pred()) return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return false;
}

std::vector<u8> DhcpDiscover() {
  const u8 options[] = {0x63, 0x82, 0x53, 0x63, 53, 1, 1, 255};
  std::vector<u8> f(14 + 20 + 8 + 236 + sizeof(options), 0);
  std::memset(f.data(), 0xFF, 6);
  std::memcpy(f.data() + 6, kStationMac, 6);
  f[12] = 0x08;
  u8* ip = f.data() + 14;
  u8* udp = ip + 20;
  u8* bootp = udp + 8;
  const u32 total = static_cast<u32>(f.size() - 14), udp_length = total - 20;
  ip[0] = 0x45;
  ip[2] = static_cast<u8>(total >> 8);
  ip[3] = static_cast<u8>(total);
  ip[8] = 64;
  ip[9] = 17;
  std::memset(ip + 16, 0xFF, 4);
  udp[1] = 68;
  udp[3] = 67;
  udp[4] = static_cast<u8>(udp_length >> 8);
  udp[5] = static_cast<u8>(udp_length);
  bootp[0] = 1;
  bootp[1] = 1;
  bootp[2] = 6;
  bootp[10] = 0x80;
  std::memcpy(bootp + 28, kStationMac, 6);
  std::memcpy(bootp + 236, options, sizeof(options));
  u32 sum = 0;
  for (int i = 0; i < 20; i += 2) sum += u32{ip[i]} << 8 | ip[i + 1];
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  ip[10] = static_cast<u8>(~sum >> 8);
  ip[11] = static_cast<u8>(~sum);
  return f;
}

}  // namespace

REX_TEST_CASE("hosted adapter attaches, transmits and receives in its DPC", "[kernel][nic]") {
  {
    std::lock_guard lock(g_mutex);
    g_frames.clear();
    g_kinds.clear();
    g_completed.clear();
  }
  g_links = 0;
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    auto* functions = rex::kernel::StateOf(c.GetRuntime()).GetFunctionDispatcher();
    const u32 receive = functions->AllocateThunk(&OnReceive, 0);
    const u32 transmitted = functions->AllocateThunk(&OnTransmitted, 0);
    const u32 link = functions->AllocateThunk(&OnLink, 0);

    // The system stack's attach: wired, second unicast address and broadcast.
    const u32 info = c.Alloc(0x1C), user_out = c.Alloc(4);
    c.Store32(info, 1);
    c.Store32(info + 4, 0x14);
    c.Store32(info + 8, 0xC0FFEE00);
    c.Store32(info + 0xC, receive);
    c.Store32(info + 0x10, transmitted);
    c.Store32(info + 0x14, link);
    c.Store32(info + 0x18, 0);
    CHECK(c.Kernel("NicGetLinkState", {1}) == 0);  // down until an attach starts the adapter
    CHECK(c.Kernel("NicAttach", {info, user_out}) == 0);
    const u32 user = c.Load32(user_out);
    REQUIRE(user != 0);
    CHECK(c.Load32(user + 0x20) == 1);
    CHECK(WaitFor([] { return g_links.load() == 1; }));
    CHECK(g_irql == 2);  // DISPATCH_LEVEL, as in the adapter's DPC
    // XNET_ETHERNET_LINK_ACTIVE | 100MBPS | FULL_DUPLEX, on the wired adapter (bit 0) only.
    CHECK(c.Kernel("NicGetLinkState", {1}) == 0x1000B);
    CHECK(c.Kernel("NicGetLinkState", {2}) == 0);

    const u32 value = c.Alloc(4), length = c.Alloc(4);
    c.Store32(length, 4);
    CHECK(c.Kernel("NicGetOpt", {user, 0x2733, value, length}) == 0);
    CHECK(c.Load32(value) == 1);
    CHECK(c.Kernel("NicGetOpt", {user, 0x2731, value, length}) == 0);
    CHECK(c.Load32(value) == 0x14);

    const u32 mac = c.Alloc(8);
    std::memcpy(c.GetBase() + mac, kStationMac, 6);
    c.Kernel("NicSetUnicastAddress", {1, mac, 0});

    const auto discover = DhcpDiscover();
    const u32 frame = c.Alloc(static_cast<u32>(discover.size()));
    std::memcpy(c.GetBase() + frame, discover.data(), discover.size());
    c.Kernel("NicXmit", {user, 0, frame, static_cast<u32>(discover.size()), 0x5A5A0001});
    CHECK(WaitFor([] { return !g_completed.empty() && !g_frames.empty(); }));
    std::lock_guard lock(g_mutex);
    REQUIRE(g_completed.size() == 1);
    CHECK(g_completed[0] == 0x5A5A0001);
    REQUIRE(g_frames.size() == 1);
    CHECK(g_kinds[0] == 4);  // the OFFER is broadcast
    const auto& offer = g_frames[0];
    REQUIRE(offer.size() > 14 + 28 + 240);
    CHECK(offer[14 + 20 + 3] == 68);
    CHECK(offer[14 + 28 + 16] == 10);  // yiaddr 10.36.0.100
    CHECK(offer[14 + 28 + 19] == 100);
    c.Kernel("NicDetach", {user});
  });
}
