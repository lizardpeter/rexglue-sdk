/**
 * @file        kernel/net/virtual_router.h
 * @brief       The host side of the hosted Ethernet link: a small router for the guest's network
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <array>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <rex/platform/socket.h>
#include <rex/types.h>

namespace rex::kernel::net {

using MacAddress = std::array<u8, 6>;

/** An IPv4 address in host byte order. */
constexpr u32 MakeIpv4(u8 a, u8 b, u8 c, u8 d) {
  return u32{a} << 24 | u32{b} << 16 | u32{c} << 8 | u32{d};
}

/**
 * The network the guest sees on the other end of its Ethernet cable.
 *
 * The router answers ARP for its own addresses, leases addresses over DHCP, answers DNS, answers
 * ICMP echo, and carries UDP and TCP between the guest and one upstream host. Host names ending in
 * one of service_suffixes resolve to service; datagrams to service:port go to upstream_host at
 * port + upstream_port_offset, and the replies come back from service:port. A TCP connection to
 * service:port is carried over a host TCP connection to the same upstream port: the router ends
 * the guest's TCP itself (in-order data, no retransmission on the lossless link) and relays the
 * bytes. Every other name is NXDOMAIN, every other destination is dropped, and TCP connections
 * elsewhere, or that the upstream host refuses, are refused with a reset.
 */
struct VirtualNetworkConfig {
  MacAddress router_mac{0x02, 0x52, 0x45, 0x58, 0x4E, 0x01};
  u32 gateway = MakeIpv4(10, 36, 0, 1);
  u32 netmask = MakeIpv4(255, 255, 255, 0);
  u32 first_lease = MakeIpv4(10, 36, 0, 100);
  u32 service = MakeIpv4(10, 36, 0, 2);
  // Every Live host the dashboard contacts resolves to the service: the security gateway and
  // config under *.xboxlive.com/*.xbox.com, Windows Live ID under *.passport.com/*.live.com,
  // and the dashboard's Epix content images under *.xboxservices.com (cms-assets).
  std::vector<std::string> service_suffixes{"xboxlive.com", "xbox.com", "passport.com",
                                            "passport-int.com", "live.com", "live-int.com",
                                            "xboxservices.com"};
  std::string upstream_host = "127.0.0.1";
  i32 upstream_port_offset = 0;
  u32 lease_seconds = 86400;
};

/** Counters the router keeps, read with GetStats. */
struct VirtualNetworkStats {
  u64 frames_in = 0;
  u64 frames_out = 0;
  u64 dropped = 0;
  u64 arp_replies = 0;
  u64 dhcp_replies = 0;
  u64 dns_queries = 0;
  u64 udp_to_upstream = 0;
  u64 udp_from_upstream = 0;
  u64 tcp_resets = 0;
  u64 tcp_retransmits = 0;
  u64 tcp_connections = 0;
};

class VirtualRouter {
 public:
  /** Receives each frame the router sends to the guest, on any thread. */
  using DeliverFrame = std::function<void(std::vector<u8> frame)>;

  /**
   * Starts the router and the thread that reads the upstream sockets.
   *
   * @param config The network.
   * @param deliver Called with each frame for the guest.
   */
  VirtualRouter(VirtualNetworkConfig config, DeliverFrame deliver);
  ~VirtualRouter();

  VirtualRouter(const VirtualRouter&) = delete;
  VirtualRouter& operator=(const VirtualRouter&) = delete;

  /**
   * Takes a frame the guest sent. Answers to local services are delivered before it returns.
   *
   * @param frame The Ethernet frame, without the frame check sequence.
   */
  void Transmit(std::span<const u8> frame);

  /** Stops the upstream thread and closes the sockets. Later frames are dropped. */
  void Stop();

  const VirtualNetworkConfig& GetConfig() const { return config_; }

  VirtualNetworkStats GetStats() const;

 private:
  struct FlowKey {
    u32 guest_ip;
    u16 guest_port;
    u16 service_port;
    auto operator<=>(const FlowKey&) const = default;
  };
  struct Flow {
    rex::platform::Socket socket;
    std::chrono::steady_clock::time_point last_used;
  };
  struct TcpFlow {
    rex::platform::Socket socket;
    MacAddress guest_mac{};
    u32 send_next = 0;     // the router's next sequence number toward the guest
    u32 receive_next = 0;  // the next guest byte the router expects
    // Bytes the service sent that the guest has not acknowledged, from send_unacked on. The
    // first in_flight of them are on the wire; the rest wait for the guest's receive window.
    std::deque<u8> unacked;
    u32 send_unacked = 0;
    u32 in_flight = 0;
    u32 window = 0;  // the guest's advertised receive window (no window scaling is offered)
    u32 duplicate_acks = 0;
    bool guest_closed = false;
    bool upstream_closed = false;  // the service closed: a FIN follows the last byte
    bool fin_sent = false;
    bool fin_acked = false;
    std::chrono::steady_clock::duration retransmit_timeout{};
    std::chrono::steady_clock::time_point retransmit_at;
    std::chrono::steady_clock::time_point last_used;
  };
  struct FragmentKey {
    u32 source;
    u32 destination;
    u16 id;
    u8 protocol;
    auto operator<=>(const FragmentKey&) const = default;
  };
  struct Fragments {
    std::map<u32, std::vector<u8>> pieces;  // by byte offset
    u32 total = 0;                          // payload size once the last piece arrived
    std::chrono::steady_clock::time_point first_seen;
  };

  void HandleArp(std::span<const u8> frame);
  void HandleIpv4(std::span<const u8> frame);
  void HandleUdp(const MacAddress& source_mac, u32 source, u32 destination,
                 std::span<const u8> datagram);
  void HandleTcp(const MacAddress& source_mac, u32 source, u32 destination,
                 std::span<const u8> segment);
  void HandleIcmp(const MacAddress& source_mac, u32 source, u32 destination,
                  std::span<const u8> message);
  void HandleDhcp(const MacAddress& source_mac, std::span<const u8> message);
  void HandleDns(const MacAddress& source_mac, u32 source, u16 source_port,
                 std::span<const u8> message);
  void ForwardUpstream(u32 source, u16 source_port, u16 service_port,
                       std::span<const u8> payload);
  void ResetTcp(const MacAddress& mac, u32 source, u16 source_port, u32 destination,
                u16 destination_port, u32 sequence, u32 acknowledged, u8 flags, size_t data);
  void SendTcp(const MacAddress& mac, const FlowKey& key, const TcpFlow& flow, u8 flags,
               std::span<const u8> data = {}, u32 sequence = 0, bool syn = false);
  void ReadTcpUpstream(const FlowKey& key, TcpFlow& flow, std::vector<u8>& buffer);
  /** Sends queued service bytes (then the FIN) as far as the guest's window allows. */
  void PumpTcp(const FlowKey& key, TcpFlow& flow);
  /** Applies a guest acknowledgement: frees acknowledged bytes, retransmits after three
   * duplicates. */
  void AcknowledgeTcp(const FlowKey& key, TcpFlow& flow, u32 acknowledged, u32 window,
                      bool pure_ack);
  /** Resends everything unacknowledged when the retransmission timer expires. */
  void RetransmitTcp(const FlowKey& key, TcpFlow& flow);

  /** Sends an IPv4 packet to the guest, fragmenting it to the link MTU. */
  void SendIpv4(const MacAddress& destination_mac, u8 protocol, u32 source, u32 destination,
                std::span<const u8> payload);
  void SendUdp(const MacAddress& destination_mac, u32 source, u16 source_port, u32 destination,
               u16 destination_port, std::span<const u8> payload);
  void Deliver(std::vector<u8> frame);

  bool IsLocal(u32 address) const;
  bool MacForGuest(u32 address, MacAddress* mac);
  u32 LeaseFor(const MacAddress& mac);

  void UpstreamLoop();

  VirtualNetworkConfig config_;
  DeliverFrame deliver_;

  mutable std::mutex mutex_;
  std::condition_variable wake_;
  bool stopping_ = false;
  bool upstream_valid_ = false;
  std::array<u8, 16> upstream_address_{};  // sockaddr_in
  std::map<MacAddress, u32> leases_;
  std::map<u32, MacAddress> neighbours_;
  std::map<FlowKey, Flow> flows_;
  std::map<FlowKey, TcpFlow> tcp_flows_;
  std::map<FragmentKey, Fragments> fragments_;
  u16 next_ip_id_ = 1;
  VirtualNetworkStats stats_;
  std::thread upstream_thread_;
};

/** The internet checksum of data, as a 16-bit value to store big-endian. */
u16 InternetChecksum(std::span<const u8> data, u32 initial = 0);

/** True when name equals suffix or ends with "." + suffix, ignoring ASCII case. */
bool NameMatchesSuffix(std::string_view name, std::string_view suffix);

}  // namespace rex::kernel::net
