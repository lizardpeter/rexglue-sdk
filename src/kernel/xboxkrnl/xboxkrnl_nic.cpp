/**
 * @file        kernel/xboxkrnl/xboxkrnl_nic.cpp
 * @brief       The hosted Ethernet adapter behind the Nic* exports
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 *
 * XAM runs the console's whole network stack (Ethernet, ARP, IP, DHCP, DNS, Kerberos and the
 * secure gateway) and reaches the wire only through these exports. Retail 17559 drives the
 * Ethernet MAC (CNicEmac) and the wireless adapter here; the hosted adapter stands in for the
 * wired one and carries frames to a VirtualRouter on the host.
 *
 * The contract, from the retail kernel and the XAM callers (CXnBase in xam):
 * - NicAttach(info, &user) copies the 0x1C-byte NIC_ATTACH_INFO: the adapters wanted (bit 0
 *   wired, bit 1 wireless), the receive filter (bit n accepts destination class n), the context,
 *   and the receive, transmit-complete and link-change callbacks. The user records the adapters
 *   that attached at +0x20 and the info at +0x24..+0x3B.
 * - Destination classes: 0 another station (promiscuous), 1 the first unicast address, 2 the
 *   second, 3 a joined multicast group, 4 broadcast. The system stack sets the second address
 *   (NicSetUnicastAddress with 0) and a title stack the first (with 1).
 * - Callbacks run in the driver's DPC: receive(context, frame, length, 1, class) with a buffer
 *   valid only during the call, transmit-complete(context, packet), link-change(context).
 * - NicGetLinkState(adapters) answers XNET_ETHERNET_LINK_* bits, with 0x10000 once the link is
 *   known. The MAC and its PHY start with
 *   the first attach, so the link is down until then and comes up afterwards with a link-change
 *   callback, as autonegotiation completes on the console. XNet configures IP (and starts DHCP)
 *   when it sees that change.
 * - NicGetOpt/NicSetOpt option 0x2731 is the receive filter, 0x2733 the attached adapters.
 */

#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <set>
#include <vector>

#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/kernel_settings.h>
#include <rex/kernel/thread_state.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/types/status.h>
#include <rex/ppc/hook.h>
#include <rex/types.h>

#include "kernel/categories.h"
#include "kernel/dispatcher.h"
#include "kernel/kernel.h"
#include "kernel/net/virtual_router.h"
#include "kernel/title_state.h"

namespace rex::kernel::net {

namespace {

constexpr u32 kAdapterWired = 0x01;
constexpr u32 kUserSize = 0x58;
constexpr u32 kAttachInfoSize = 0x1C;
constexpr u32 kOptionRecvFilter = 0x2731;
constexpr u32 kOptionAdapters = 0x2733;
constexpr u32 kMaxFrame = 1514;
// XNET_ETHERNET_LINK_ACTIVE | XNET_ETHERNET_LINK_100MBPS | XNET_ETHERNET_LINK_FULL_DUPLEX, and
// 0x10000, which the retail driver sets once the PHY has reported the link (NicGetLinkState
// 801056E0 keeps it from the MAC's state). XNet's DHCP timer (retail 8175F700) waits for it.
constexpr u32 kLinkUp100Full = 0x10000 | 0x01 | 0x02 | 0x08;
constexpr X_STATUS kStatusNoSuchDevice = 0xC000000E;

constexpr MacAddress kBroadcast{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

u32 Be32(const u8* p) { return u32{p[0]} << 24 | u32{p[1]} << 16 | u32{p[2]} << 8 | u32{p[3]}; }

}  // namespace

class HostedNic : public std::enable_shared_from_this<HostedNic> {
 public:
  struct User {
    u32 handle = 0;
    u32 adapters = 0;  // attached
    u32 filter = 0;
    u32 context = 0;
    u32 receive = 0;
    u32 transmitted = 0;
    u32 link_changed = 0;
  };

  explicit HostedNic(TitleState& state) : state_(state) {}

  void Start(VirtualNetworkConfig config) {
    std::weak_ptr<HostedNic> self = weak_from_this();
    router_ = std::make_unique<VirtualRouter>(std::move(config), [self](std::vector<u8> frame) {
      if (auto nic = self.lock()) nic->Receive(std::move(frame));
    });
  }

  void Stop() {
    std::unique_ptr<VirtualRouter> router;
    {
      std::lock_guard lock(mutex_);
      stopped_ = true;
      router = std::move(router_);
    }
    if (router) router->Stop();
  }

  bool Connected() const { return state_.GetKernelSettings().network.Get(); }

  X_STATUS Attach(u32 info, u32 handle_out) {
    auto& memory = state_.GetGuestMemory();
    auto raw = memory.GetReadOnlySpan(info, kAttachInfoSize);
    if (!raw || !memory.GetWritableSpan(handle_out, 4)) return X_STATUS_ACCESS_VIOLATION;
    const u8* in = reinterpret_cast<const u8*>(raw->data());
    User user;
    user.filter = Be32(in + 4);
    user.context = Be32(in + 8);
    user.receive = Be32(in + 0xC);
    user.transmitted = Be32(in + 0x10);
    user.link_changed = Be32(in + 0x14);
    if (!user.receive || !user.transmitted || !user.link_changed) return X_STATUS_INVALID_PARAMETER;
    user.adapters = (Be32(in) & kAdapterWired) && Connected() ? kAdapterWired : 0;
    auto block = memory.Allocate(kUserSize, 16, GuestProtect::kReadWrite, GuestHeap::kSystem);
    if (!block) return X_STATUS_NO_MEMORY;
    user.handle = *block;
    std::vector<std::byte> image(kUserSize);
    std::memcpy(image.data() + 0x20, in, kAttachInfoSize);
    image[0x20] = image[0x21] = image[0x22] = std::byte{0};
    image[0x23] = static_cast<std::byte>(user.adapters);
    (void)memory.CopyTo(user.handle, image);
    (void)memory.Store(handle_out, be_u32{user.handle});
    {
      std::lock_guard lock(mutex_);
      users_.push_back(user);
    }
    REXKRNL_INFO("NIC attach user={:08X} adapters={} filter={:02X} context={:08X}", user.handle,
                 user.adapters, user.filter, user.context);
    if (user.adapters) {
      // The adapter negotiates its link after the attach and reports it like any change.
      RunAtDispatch([this, user](ThreadState& thread, FunctionDispatcher& functions) {
        link_up_.store(true, std::memory_order_release);
        REXKRNL_INFO("NIC link up -> context={:08X}", user.context);
        u64 args[] = {user.context};
        functions.ExecuteTrap(&thread, user.link_changed, args, 1);
      });
    }
    return X_STATUS_SUCCESS;
  }

  void Detach(u32 handle) {
    {
      std::lock_guard lock(mutex_);
      std::erase_if(users_, [&](const User& u) { return u.handle == handle; });
    }
    (void)state_.GetGuestMemory().Free(handle);
  }

  std::optional<User> Find(u32 handle) {
    std::lock_guard lock(mutex_);
    for (const auto& u : users_)
      if (u.handle == handle) return u;
    return std::nullopt;
  }

  bool SetFilter(u32 handle, u32 filter) {
    std::lock_guard lock(mutex_);
    for (auto& u : users_)
      if (u.handle == handle) {
        u.filter = filter;
        (void)state_.GetGuestMemory().Store(handle + 0x24, be_u32{filter});
        return true;
      }
    return false;
  }

  bool SetAdapters(u32 handle, u32 wanted) {
    std::lock_guard lock(mutex_);
    for (auto& u : users_)
      if (u.handle == handle) {
        u.adapters = (wanted & kAdapterWired) && Connected() ? kAdapterWired : 0;
        (void)state_.GetGuestMemory().Store(handle + 0x20, be_u32{u.adapters});
        return true;
      }
    return false;
  }

  void SetUnicast(const MacAddress& address, bool primary) {
    std::lock_guard lock(mutex_);
    unicast_[primary ? 0 : 1] = address;
    REXKRNL_INFO("NIC unicast {} = {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                 primary ? "first" : "second", address[0], address[1], address[2], address[3],
                 address[4], address[5]);
  }

  void UpdateMulticast(const MacAddress& address, bool join) {
    std::lock_guard lock(mutex_);
    if (join) multicast_.insert(address);
    else multicast_.erase(address);
  }

  void Transmit(const User& user, u32 data, u32 length, u32 packet) {
    std::vector<u8> frame;
    if (length && length <= kMaxFrame) {
      if (auto bytes = state_.GetGuestMemory().GetReadOnlySpan(data, length)) {
        frame.resize(length);
        std::memcpy(frame.data(), bytes->data(), length);
      }
    }
    if (frame.empty()) {
      REXKRNL_WARN("NIC transmit of {} bytes at {:08X} dropped", length, data);
    } else {
      std::lock_guard lock(mutex_);
      ++transmitted_;
      if (router_) router_->Transmit(frame);
    }
    RunAtDispatch([user, packet](ThreadState& thread, FunctionDispatcher& functions) {
      u64 args[] = {user.context, packet};
      functions.ExecuteTrap(&thread, user.transmitted, args, 2);
    });
  }

  // A frame from the router, delivered in the adapter's DPC.
  void Receive(std::vector<u8> frame) {
    if (frame.size() < 14 || frame.size() > kMaxFrame) return;
    RunAtDispatch([this, frame = std::move(frame)](ThreadState& thread,
                                                   FunctionDispatcher& functions) {
      MacAddress destination;
      std::memcpy(destination.data(), frame.data(), 6);
      u32 kind = 0;
      std::vector<User> users;
      {
        std::lock_guard lock(mutex_);
        if (destination == kBroadcast) kind = 4;
        else if (destination[0] & 1) kind = multicast_.contains(destination) ? 3 : 5;
        else if (destination == unicast_[0]) kind = 1;
        else if (destination == unicast_[1]) kind = 2;
        if (kind == 5) return;  // a group the adapter has not joined
        users = users_;
        ++received_;
      }
      auto& memory = state_.GetGuestMemory();
      if (!receive_buffer_) {
        auto block = memory.Allocate(0x800, 64, GuestProtect::kReadWrite, GuestHeap::kSystem);
        if (!block) {
          REXKRNL_ERROR("NIC receive buffer allocation failed");
          return;
        }
        receive_buffer_ = *block;
      }
      for (const User& user : users) {
        if (!(user.adapters & kAdapterWired) || !(user.filter & (1u << kind))) {
          if (received_ <= 200)
            REXKRNL_INFO("NIC frame class {} not accepted by user {:08X} filter {:02X}", kind,
                         user.handle, user.filter);
          continue;
        }
        // The buffer is the adapter's: the stack copies what it keeps before returning.
        if (!memory.CopyTo(receive_buffer_, std::as_bytes(std::span(frame)))) return;
        u64 args[] = {user.context, receive_buffer_, frame.size(), 1, kind};
        functions.ExecuteTrap(&thread, user.receive, args, 5);
      }
    });
  }

  u32 LinkState(u32 adapters) const {
    return (adapters & kAdapterWired) && Connected() && link_up_.load(std::memory_order_acquire)
               ? kLinkUp100Full
               : 0;
  }

 private:
  void RunAtDispatch(rex::MoveOnlyFunction<void(ThreadState&, FunctionDispatcher&)> work) {
    std::weak_ptr<HostedNic> self = weak_from_this();
    state_.GetDispatcher().PostAtDispatchLevel(
        [self, work = std::move(work)](ThreadState& thread) mutable {
          auto nic = self.lock();
          if (!nic) return;
          {
            std::lock_guard lock(nic->mutex_);
            if (nic->stopped_) return;
          }
          if (auto* functions = nic->state_.GetFunctionDispatcher()) work(thread, *functions);
        });
  }

  TitleState& state_;
  mutable std::mutex mutex_;
  bool stopped_ = false;
  std::atomic<bool> link_up_{false};
  std::unique_ptr<VirtualRouter> router_;
  std::vector<User> users_;
  std::array<MacAddress, 2> unicast_{};
  std::set<MacAddress> multicast_;
  u32 receive_buffer_ = 0;
  u64 transmitted_ = 0;
  u64 received_ = 0;
};

void StopHostedNic(TitleState& state) {
  std::shared_ptr<HostedNic> nic;
  {
    std::lock_guard lock(state.hosted_nic_mutex);
    nic = std::move(state.hosted_nic);
  }
  if (nic) nic->Stop();
}

namespace {

std::shared_ptr<HostedNic> Nic(bool create) {
  auto& state = kernel::GetCurrentState();
  std::lock_guard lock(state.hosted_nic_mutex);
  if (!state.hosted_nic && create) {
    auto nic = std::make_shared<HostedNic>(state);
    VirtualNetworkConfig config;
    const auto& settings = state.GetKernelSettings();
    config.upstream_host = settings.live_host.Get();
    config.upstream_port_offset = settings.live_port_offset.Get();
    if (settings.network.Get()) nic->Start(std::move(config));
    state.hosted_nic = nic;
  }
  return state.hosted_nic;
}

std::optional<MacAddress> ReadMac(u32 address) {
  auto bytes = kernel::GetCurrent().GetGuestMemory().GetReadOnlySpan(address, 6);
  if (!bytes) return std::nullopt;
  MacAddress mac;
  std::memcpy(mac.data(), bytes->data(), 6);
  return mac;
}

}  // namespace
}  // namespace rex::kernel::net

namespace rex::kernel::xboxkrnl {

using net::Nic;

u32 NicAttach_entry(u32 info, u32 handle_out) {
  return Nic(true)->Attach(info, handle_out);
}

void NicDetach_entry(u32 handle) {
  if (auto nic = Nic(false)) nic->Detach(handle);
}

void NicXmit_entry(u32 handle, u32 /*flags*/, u32 data, u32 length, u32 packet) {
  auto nic = Nic(false);
  auto user = nic ? nic->Find(handle) : std::nullopt;
  if (!user) {
    REXKRNL_ERROR("NicXmit with unknown user {:08X}", handle);
    return;
  }
  nic->Transmit(*user, data, length, packet);
}

// Every transmit is handed to the router and completed at once, so nothing is ever queued.
void NicFlushXmitQueue_entry(u32 /*handle*/) {}

u32 NicGetLinkState_entry(u32 adapters) {
  auto nic = Nic(true);
  return nic->LinkState(adapters);
}

void NicSetUnicastAddress_entry(u32 /*adapters*/, u32 address, u32 primary) {
  auto mac = net::ReadMac(address);
  if (!mac) return;
  Nic(true)->SetUnicast(*mac, primary != 0);
}

u32 NicUpdateMcastMembership_entry(u32 handle, u32 address, u32 join) {
  auto nic = Nic(false);
  auto mac = net::ReadMac(address);
  if (!nic || !mac || !nic->Find(handle)) return net::kStatusNoSuchDevice;
  nic->UpdateMulticast(*mac, join != 0);
  return X_STATUS_SUCCESS;
}

u32 NicGetOpt_entry(u32 handle, u32 option, u32 value, u32 length_ptr) {
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  auto nic = Nic(false);
  auto user = nic ? nic->Find(handle) : std::nullopt;
  if (!user) return net::kStatusNoSuchDevice;
  if (option != net::kOptionRecvFilter && option != net::kOptionAdapters) {
    REXKRNL_WARN("NicGetOpt option {:04X} is not served by the hosted adapter", option);
    return net::kStatusNoSuchDevice;
  }
  auto length = memory.Load<be_u32>(length_ptr);
  if (!length) return X_STATUS_ACCESS_VIOLATION;
  X_STATUS status = X_STATUS_SUCCESS;
  if (*length < 4) {
    status = X_STATUS_BUFFER_TOO_SMALL;
  } else if (!memory.Store(value, be_u32{option == net::kOptionRecvFilter ? user->filter
                                                                            : user->adapters})) {
    return X_STATUS_ACCESS_VIOLATION;
  }
  (void)memory.Store(length_ptr, be_u32{4});
  return status;
}

u32 NicSetOpt_entry(u32 handle, u32 option, u32 value, u32 length) {
  auto nic = Nic(false);
  if (!nic || !nic->Find(handle)) return net::kStatusNoSuchDevice;
  if ((option != net::kOptionRecvFilter && option != net::kOptionAdapters)) {
    REXKRNL_WARN("NicSetOpt option {:04X} is not served by the hosted adapter", option);
    return net::kStatusNoSuchDevice;
  }
  if (length != 4) return X_STATUS_INVALID_PARAMETER;
  auto word = kernel::GetCurrent().GetGuestMemory().Load<be_u32>(value);
  if (!word) return X_STATUS_ACCESS_VIOLATION;
  if (option == net::kOptionRecvFilter) nic->SetFilter(handle, *word);
  else nic->SetAdapters(handle, *word);
  return X_STATUS_SUCCESS;
}

// NIC_STATS is 0x5C bytes; the hosted adapter has no hardware error counters, so they are zero.
void NicGetStats_entry(u32 /*adapters*/, u32 stats) {
  std::array<std::byte, 0x5C> zero{};
  (void)kernel::GetCurrent().GetGuestMemory().CopyTo(stats, zero);
}

void NicShutdown_entry() {
  net::StopHostedNic(kernel::GetCurrentState());
}

}  // namespace rex::kernel::xboxkrnl

REX_EXPORT(__imp__NicAttach, rex::kernel::xboxkrnl::NicAttach_entry)
REX_EXPORT(__imp__NicDetach, rex::kernel::xboxkrnl::NicDetach_entry)
REX_EXPORT(__imp__NicXmit, rex::kernel::xboxkrnl::NicXmit_entry)
REX_EXPORT(__imp__NicFlushXmitQueue, rex::kernel::xboxkrnl::NicFlushXmitQueue_entry)
REX_EXPORT(__imp__NicGetLinkState, rex::kernel::xboxkrnl::NicGetLinkState_entry)
REX_EXPORT(__imp__NicSetUnicastAddress, rex::kernel::xboxkrnl::NicSetUnicastAddress_entry)
REX_EXPORT(__imp__NicUpdateMcastMembership, rex::kernel::xboxkrnl::NicUpdateMcastMembership_entry)
REX_EXPORT(__imp__NicGetOpt, rex::kernel::xboxkrnl::NicGetOpt_entry)
REX_EXPORT(__imp__NicSetOpt, rex::kernel::xboxkrnl::NicSetOpt_entry)
REX_EXPORT(__imp__NicGetStats, rex::kernel::xboxkrnl::NicGetStats_entry)
REX_EXPORT(__imp__NicShutdown, rex::kernel::xboxkrnl::NicShutdown_entry)
