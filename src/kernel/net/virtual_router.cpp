/**
 * @file        kernel/net/virtual_router.cpp
 * @brief       The host side of the hosted Ethernet link: a small router for the guest's network
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "kernel/net/virtual_router.h"

#include <algorithm>
#include <cstring>
#include <format>
#include <thread>

#include <rex/platform.h>

#include "kernel/categories.h"

#if REX_PLATFORM_WIN32
#include <WinSock2.h>

#include <WS2tcpip.h>
#else
#include <netdb.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace rex::kernel::net {
namespace {

constexpr u16 kEtherTypeIpv4 = 0x0800;
constexpr u16 kEtherTypeArp = 0x0806;
constexpr u8 kProtocolIcmp = 1;
constexpr u8 kProtocolTcp = 6;
constexpr u8 kProtocolUdp = 17;
constexpr size_t kEthernetHeader = 14;
constexpr size_t kMtu = 1500;
constexpr u16 kDhcpServerPort = 67;
constexpr u16 kDhcpClientPort = 68;
constexpr u16 kDnsPort = 53;
constexpr u32 kDhcpMagic = 0x63825363;
constexpr auto kFlowIdle = std::chrono::minutes(5);
// TCP retransmission toward the guest: the first timeout, doubled per expiry up to the cap.
constexpr auto kRetransmitInitial = std::chrono::milliseconds(250);
constexpr auto kRetransmitMax = std::chrono::seconds(4);
constexpr size_t kTcpSegment = kMtu - 40;
constexpr auto kFragmentLife = std::chrono::seconds(30);
constexpr MacAddress kBroadcast{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

u16 Load16(const u8* p) { return static_cast<u16>(p[0] << 8 | p[1]); }
u32 Load32(const u8* p) {
  return u32{p[0]} << 24 | u32{p[1]} << 16 | u32{p[2]} << 8 | u32{p[3]};
}
void Store16(u8* p, u16 v) {
  p[0] = static_cast<u8>(v >> 8);
  p[1] = static_cast<u8>(v);
}
void Store32(u8* p, u32 v) {
  for (int i = 0; i < 4; ++i) p[i] = static_cast<u8>(v >> (24 - 8 * i));
}
void Put16(std::vector<u8>& out, u16 v) {
  out.push_back(static_cast<u8>(v >> 8));
  out.push_back(static_cast<u8>(v));
}
void Put32(std::vector<u8>& out, u32 v) {
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<u8>(v >> (24 - 8 * i)));
}

std::string Ip(u32 a) {
  return std::format("{}.{}.{}.{}", a >> 24, (a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF);
}

std::string Mac(const MacAddress& m) {
  return std::format("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", m[0], m[1], m[2], m[3], m[4],
                     m[5]);
}

MacAddress MacAt(const u8* p) {
  MacAddress m;
  std::memcpy(m.data(), p, 6);
  return m;
}

std::vector<u8> EthernetFrame(const MacAddress& destination, const MacAddress& source,
                              u16 type, std::span<const u8> payload) {
  std::vector<u8> frame;
  frame.reserve(kEthernetHeader + std::max<size_t>(payload.size(), 46));
  frame.insert(frame.end(), destination.begin(), destination.end());
  frame.insert(frame.end(), source.begin(), source.end());
  Put16(frame, type);
  frame.insert(frame.end(), payload.begin(), payload.end());
  if (frame.size() < 60) frame.resize(60, 0);  // minimum frame without the FCS
  return frame;
}

// The UDP or TCP checksum over the IPv4 pseudo header and the segment.
u16 TransportChecksum(u32 source, u32 destination, u8 protocol, std::span<const u8> segment) {
  u8 pseudo[12];
  Store32(pseudo, source);
  Store32(pseudo + 4, destination);
  pseudo[8] = 0;
  pseudo[9] = protocol;
  Store16(pseudo + 10, static_cast<u16>(segment.size()));
  u32 sum = 0;
  for (size_t i = 0; i < sizeof(pseudo); i += 2) sum += Load16(pseudo + i);
  return InternetChecksum(segment, sum);
}

#if REX_PLATFORM_WIN32
struct WinsockScope {
  WinsockScope() {
    WSADATA data;
    ok = WSAStartup(MAKEWORD(2, 2), &data) == 0;
  }
  ~WinsockScope() {
    if (ok) WSACleanup();
  }
  bool ok = false;
};
#endif

// A one-line description of a frame for the log.
std::string Describe(std::span<const u8> frame) {
  if (frame.size() < kEthernetHeader) return std::format("runt {} bytes", frame.size());
  const u16 type = Load16(frame.data() + 12);
  std::string text = std::format("{} -> {} type {:04X} {} bytes", Mac(MacAt(frame.data() + 6)),
                                 Mac(MacAt(frame.data())), type, frame.size());
  if (type == kEtherTypeIpv4 && frame.size() >= kEthernetHeader + 20) {
    const u8* ip = frame.data() + kEthernetHeader;
    text += std::format(" ip {} -> {} proto {}", Ip(Load32(ip + 12)), Ip(Load32(ip + 16)), ip[9]);
    const size_t header = (ip[0] & 0xF) * 4u;
    if ((ip[9] == kProtocolUdp || ip[9] == kProtocolTcp) &&
        frame.size() >= kEthernetHeader + header + 4 && !(Load16(ip + 6) & 0x1FFF))
      text += std::format(" ports {} -> {}", Load16(ip + header), Load16(ip + header + 2));
  } else if (type == kEtherTypeArp && frame.size() >= kEthernetHeader + 28) {
    const u8* arp = frame.data() + kEthernetHeader;
    text += std::format(" arp op {} {} asks {}", Load16(arp + 6), Ip(Load32(arp + 14)),
                        Ip(Load32(arp + 24)));
  }
  return text;
}

}  // namespace

u16 InternetChecksum(std::span<const u8> data, u32 initial) {
  u32 sum = initial;
  size_t i = 0;
  for (; i + 1 < data.size(); i += 2) sum += Load16(data.data() + i);
  if (i < data.size()) sum += u32{data[i]} << 8;
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return static_cast<u16>(~sum);
}

bool NameMatchesSuffix(std::string_view name, std::string_view suffix) {
  auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; };
  auto equal = [&](std::string_view a, std::string_view b) {
    return a.size() == b.size() &&
           std::equal(a.begin(), a.end(), b.begin(), [&](char x, char y) {
             return lower(x) == lower(y);
           });
  };
  if (!name.empty() && name.back() == '.') name.remove_suffix(1);
  if (equal(name, suffix)) return true;
  return name.size() > suffix.size() && name[name.size() - suffix.size() - 1] == '.' &&
         equal(name.substr(name.size() - suffix.size()), suffix);
}

VirtualRouter::VirtualRouter(VirtualNetworkConfig config, DeliverFrame deliver)
    : config_(std::move(config)), deliver_(std::move(deliver)) {
#if REX_PLATFORM_WIN32
  static WinsockScope winsock;
#endif
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* found = nullptr;
  if (getaddrinfo(config_.upstream_host.c_str(), nullptr, &hints, &found) == 0 && found) {
    std::memcpy(upstream_address_.data(), found->ai_addr,
                std::min<size_t>(found->ai_addrlen, upstream_address_.size()));
    upstream_valid_ = true;
    freeaddrinfo(found);
  } else {
    REXKRNL_ERROR("NET upstream host '{}' does not resolve; service traffic is dropped",
                  config_.upstream_host);
  }
  REXKRNL_INFO("NET router gateway={} service={} upstream={} port_offset={}",
               Ip(config_.gateway), Ip(config_.service), config_.upstream_host,
               config_.upstream_port_offset);
  upstream_thread_ = std::thread([this] { UpstreamLoop(); });
}

VirtualRouter::~VirtualRouter() { Stop(); }

void VirtualRouter::Stop() {
  {
    std::lock_guard lock(mutex_);
    if (stopping_ && !upstream_thread_.joinable()) return;
    stopping_ = true;
  }
  wake_.notify_all();
  if (upstream_thread_.joinable() && upstream_thread_.get_id() != std::this_thread::get_id())
    upstream_thread_.join();
  std::lock_guard lock(mutex_);
  flows_.clear();
  tcp_flows_.clear();
}

VirtualNetworkStats VirtualRouter::GetStats() const {
  std::lock_guard lock(mutex_);
  return stats_;
}

bool VirtualRouter::IsLocal(u32 address) const {
  return address == config_.gateway || address == config_.service;
}

bool VirtualRouter::MacForGuest(u32 address, MacAddress* mac) {
  auto it = neighbours_.find(address);
  if (it == neighbours_.end()) return false;
  *mac = it->second;
  return true;
}

u32 VirtualRouter::LeaseFor(const MacAddress& mac) {
  if (auto it = leases_.find(mac); it != leases_.end()) return it->second;
  const u32 address = config_.first_lease + static_cast<u32>(leases_.size());
  leases_[mac] = address;
  return address;
}

void VirtualRouter::Deliver(std::vector<u8> frame) {
  ++stats_.frames_out;
  if (stats_.frames_out <= 200) REXKRNL_INFO("NET rx {}", Describe(frame));
  if (deliver_) deliver_(std::move(frame));
}

void VirtualRouter::Transmit(std::span<const u8> frame) {
  std::unique_lock lock(mutex_);
  if (stopping_) return;
  ++stats_.frames_in;
  if (stats_.frames_in <= 200) REXKRNL_INFO("NET tx {}", Describe(frame));
  if (frame.size() < kEthernetHeader) {
    ++stats_.dropped;
    return;
  }
  const u16 type = Load16(frame.data() + 12);
  if (type == kEtherTypeArp) {
    HandleArp(frame);
  } else if (type == kEtherTypeIpv4) {
    HandleIpv4(frame);
  } else {
    ++stats_.dropped;
  }
}

void VirtualRouter::HandleArp(std::span<const u8> frame) {
  const u8* arp = frame.data() + kEthernetHeader;
  if (frame.size() < kEthernetHeader + 28 || Load16(arp) != 1 || Load16(arp + 2) != 0x0800 ||
      arp[4] != 6 || arp[5] != 4) {
    ++stats_.dropped;
    return;
  }
  const u16 op = Load16(arp + 6);
  const MacAddress sender_mac = MacAt(arp + 8);
  const u32 sender_ip = Load32(arp + 14);
  const u32 target_ip = Load32(arp + 24);
  if (sender_ip && (sender_ip & config_.netmask) == (config_.gateway & config_.netmask))
    neighbours_[sender_ip] = sender_mac;
  if (op != 1 || !IsLocal(target_ip)) return;  // replies and probes for other addresses
  u8 reply[28];
  Store16(reply, 1);
  Store16(reply + 2, 0x0800);
  reply[4] = 6;
  reply[5] = 4;
  Store16(reply + 6, 2);
  std::memcpy(reply + 8, config_.router_mac.data(), 6);
  Store32(reply + 14, target_ip);
  std::memcpy(reply + 18, sender_mac.data(), 6);
  Store32(reply + 24, sender_ip);
  ++stats_.arp_replies;
  Deliver(EthernetFrame(sender_mac, config_.router_mac, kEtherTypeArp, reply));
}

void VirtualRouter::HandleIpv4(std::span<const u8> frame) {
  const MacAddress source_mac = MacAt(frame.data() + 6);
  std::span<const u8> ip = frame.subspan(kEthernetHeader);
  if (ip.size() < 20 || (ip[0] >> 4) != 4) {
    ++stats_.dropped;
    return;
  }
  const size_t header = (ip[0] & 0xF) * 4u;
  const size_t total = Load16(ip.data() + 2);
  if (header < 20 || total < header || total > ip.size() ||
      InternetChecksum(ip.first(header)) != 0) {
    ++stats_.dropped;
    return;
  }
  ip = ip.first(total);
  const u16 id = Load16(ip.data() + 4);
  const u16 fragment = Load16(ip.data() + 6);
  const u8 protocol = ip[9];
  const u32 source = Load32(ip.data() + 12);
  const u32 destination = Load32(ip.data() + 16);
  if (source && (source & config_.netmask) == (config_.gateway & config_.netmask))
    neighbours_[source] = source_mac;
  std::span<const u8> payload = ip.subspan(header);

  std::vector<u8> reassembled;
  const bool more = fragment & 0x2000;
  const u32 offset = (fragment & 0x1FFF) * 8u;
  if (more || offset) {
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(fragments_, [&](const auto& e) { return now - e.second.first_seen > kFragmentLife; });
    auto& entry = fragments_[FragmentKey{source, destination, id, protocol}];
    if (entry.pieces.empty()) entry.first_seen = now;
    entry.pieces[offset].assign(payload.begin(), payload.end());
    if (!more) entry.total = offset + static_cast<u32>(payload.size());
    if (!entry.total) return;
    u32 covered = 0;
    for (const auto& [at, piece] : entry.pieces) {
      if (at > covered) return;  // a hole remains
      covered = std::max<u32>(covered, at + static_cast<u32>(piece.size()));
    }
    if (covered < entry.total) return;
    reassembled.resize(entry.total);
    for (const auto& [at, piece] : entry.pieces)
      std::memcpy(reassembled.data() + at, piece.data(),
                  std::min<size_t>(piece.size(), entry.total - at));
    fragments_.erase(FragmentKey{source, destination, id, protocol});
    payload = reassembled;
  }

  switch (protocol) {
    case kProtocolUdp: HandleUdp(source_mac, source, destination, payload); break;
    case kProtocolTcp: HandleTcp(source_mac, source, destination, payload); break;
    case kProtocolIcmp: HandleIcmp(source_mac, source, destination, payload); break;
    default: ++stats_.dropped; break;
  }
}

void VirtualRouter::HandleUdp(const MacAddress& source_mac, u32 source, u32 destination,
                              std::span<const u8> datagram) {
  if (datagram.size() < 8) {
    ++stats_.dropped;
    return;
  }
  const u16 source_port = Load16(datagram.data());
  const u16 destination_port = Load16(datagram.data() + 2);
  const u16 length = Load16(datagram.data() + 4);
  if (length < 8 || length > datagram.size()) {
    ++stats_.dropped;
    return;
  }
  const auto payload = datagram.subspan(8, length - 8u);
  // Broadcast and multicast (IGMP groups, UPnP discovery on 239.255.255.250) reach no host on
  // the hosted network; they are not routed and not worth a warning.
  const bool broadcast = destination == 0xFFFFFFFF ||
                         destination == (config_.gateway | ~config_.netmask) ||
                         (destination >> 28) == 0xE;
  if (destination_port == kDhcpServerPort && (broadcast || destination == config_.gateway)) {
    HandleDhcp(source_mac, payload);
  } else if (destination == config_.gateway && destination_port == kDnsPort) {
    HandleDns(source_mac, source, source_port, payload);
  } else if (destination == config_.service) {
    ForwardUpstream(source, source_port, destination_port, payload);
  } else {
    if (!broadcast)
      REXKRNL_WARN("NET drop UDP {}:{} -> {}:{} (no route)", Ip(source), source_port,
                   Ip(destination), destination_port);
    ++stats_.dropped;
  }
}

void VirtualRouter::ResetTcp(const MacAddress& mac, u32 source, u16 source_port, u32 destination,
                             u16 destination_port, u32 sequence, u32 acknowledged, u8 flags,
                             size_t data) {
  std::vector<u8> reset(20, 0);
  Store16(reset.data(), destination_port);
  Store16(reset.data() + 2, source_port);
  if (flags & 0x10) {
    Store32(reset.data() + 4, acknowledged);
    reset[13] = 0x04;
  } else {
    const u32 length = static_cast<u32>(data) + ((flags & 0x02) ? 1 : 0) + ((flags & 0x01) ? 1 : 0);
    Store32(reset.data() + 8, sequence + length);
    reset[13] = 0x14;
  }
  reset[12] = 5 << 4;
  Store16(reset.data() + 16, TransportChecksum(destination, source, kProtocolTcp, reset));
  ++stats_.tcp_resets;
  SendIpv4(mac, kProtocolTcp, destination, source, reset);
}

void VirtualRouter::SendTcp(const MacAddress& mac, const FlowKey& key, const TcpFlow& flow,
                            u8 flags, std::span<const u8> data, u32 sequence, bool syn) {
  std::vector<u8> segment(syn ? 24 : 20, 0);
  Store16(segment.data(), key.service_port);
  Store16(segment.data() + 2, key.guest_port);
  Store32(segment.data() + 4, syn ? sequence : flow.send_next);
  Store32(segment.data() + 8, flow.receive_next);
  segment[12] = static_cast<u8>((segment.size() / 4) << 4);
  segment[13] = flags;
  Store16(segment.data() + 14, 0xFFFF);
  if (syn) {  // maximum segment size: what fits the link MTU
    segment[20] = 2;
    segment[21] = 4;
    Store16(segment.data() + 22, static_cast<u16>(kMtu - 40));
  }
  segment.insert(segment.end(), data.begin(), data.end());
  Store16(segment.data() + 16,
          TransportChecksum(config_.service, key.guest_ip, kProtocolTcp, segment));
  SendIpv4(mac, kProtocolTcp, config_.service, key.guest_ip, segment);
}

void VirtualRouter::HandleTcp(const MacAddress& source_mac, u32 source, u32 destination,
                              std::span<const u8> segment) {
  if (segment.size() < 20 || (segment[12] >> 4) * 4u > segment.size()) {
    ++stats_.dropped;
    return;
  }
  const u16 source_port = Load16(segment.data());
  const u16 destination_port = Load16(segment.data() + 2);
  const u32 sequence = Load32(segment.data() + 4);
  const u32 acknowledged = Load32(segment.data() + 8);
  const u8 flags = segment[13];
  const auto data = segment.subspan((segment[12] >> 4) * 4u);
  const FlowKey key{source, source_port, destination_port};
  auto it = tcp_flows_.find(key);

  if (flags & 0x04) {  // the guest reset the connection: drop it, never answer
    if (it != tcp_flows_.end()) tcp_flows_.erase(it);
    return;
  }
  if (destination != config_.service) {
    REXKRNL_WARN("NET refuse TCP {}:{} -> {}:{} (no route)", Ip(source), source_port,
                 Ip(destination), destination_port);
    ResetTcp(source_mac, source, source_port, destination, destination_port, sequence,
             acknowledged, flags, data.size());
    return;
  }

  if ((flags & 0x02) && !(flags & 0x10)) {  // SYN
    if (it != tcp_flows_.end()) {  // a repeated SYN: answer it again
      SendTcp(source_mac, key, it->second, 0x12, {}, it->second.send_next - 1, true);
      return;
    }
    const i32 port = i32{destination_port} + config_.upstream_port_offset;
    auto socket = rex::platform::Socket::Create(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in to;
    std::memcpy(&to, upstream_address_.data(), sizeof(to));
    to.sin_port = htons(static_cast<u16>(port));
    if (!upstream_valid_ || port <= 0 || port > 0xFFFF || !socket.IsValid() ||
        socket.Connect(reinterpret_cast<const sockaddr*>(&to), sizeof(to)) != 0) {
      REXKRNL_WARN("NET refuse TCP {}:{} -> service:{} (upstream {}:{} refused)", Ip(source),
                   source_port, destination_port, config_.upstream_host, port);
      ResetTcp(source_mac, source, source_port, destination, destination_port, sequence,
               acknowledged, flags, data.size());
      return;
    }
#if REX_PLATFORM_WIN32
    u_long nonblocking = 1;
#else
    int nonblocking = 1;
#endif
    socket.IOCTL(static_cast<u32>(FIONBIO), reinterpret_cast<u8*>(&nonblocking));
    TcpFlow flow;
    flow.socket = std::move(socket);
    flow.guest_mac = source_mac;
    const u32 isn = 0x52455800u ^ (u32{source_port} << 8) ^ static_cast<u32>(stats_.frames_in);
    flow.send_next = isn + 1;
    flow.send_unacked = isn + 1;
    flow.window = Load16(segment.data() + 14);
    flow.retransmit_timeout = kRetransmitInitial;
    flow.receive_next = sequence + 1;
    flow.last_used = std::chrono::steady_clock::now();
    REXKRNL_INFO("NET TCP {}:{} -> service:{} via {}:{}", Ip(source), source_port,
                 destination_port, config_.upstream_host, port);
    ++stats_.tcp_connections;
    it = tcp_flows_.emplace(key, std::move(flow)).first;
    SendTcp(source_mac, key, it->second, 0x12, {}, isn, true);
    wake_.notify_all();
    return;
  }
  if (it == tcp_flows_.end()) {
    ResetTcp(source_mac, source, source_port, destination, destination_port, sequence,
             acknowledged, flags, data.size());
    return;
  }
  TcpFlow& flow = it->second;
  flow.last_used = std::chrono::steady_clock::now();
  if (flags & 0x10)
    AcknowledgeTcp(key, flow, acknowledged, Load16(segment.data() + 14),
                   data.empty() && !(flags & 0x03));
  if (sequence != flow.receive_next) {  // out of order or repeated: acknowledge what we have
    if (!data.empty() || (flags & 0x01)) SendTcp(source_mac, key, flow, 0x10);
    return;
  }
  if (!data.empty()) {
    size_t sent = 0;
    int stalls = 0;
    while (sent < data.size()) {
      const i32 n = flow.socket.Send(data.data() + sent, static_cast<i32>(data.size() - sent), 0);
      if (n <= 0) {
        // A full host send buffer (the socket is nonblocking): give the service a moment.
        if (n < 0 && ++stalls < 1000) {
          std::this_thread::sleep_for(std::chrono::milliseconds(1));
          continue;
        }
        REXKRNL_WARN("NET TCP send to service:{} failed (error {})", destination_port,
                     rex::platform::GetSocketError());
        ResetTcp(source_mac, source, source_port, destination, destination_port, sequence,
                 acknowledged, flags, data.size());
        tcp_flows_.erase(it);
        return;
      }
      sent += static_cast<size_t>(n);
    }
    flow.receive_next += static_cast<u32>(data.size());
  }
  if (flags & 0x01) {  // FIN: the guest sends no more
    flow.receive_next += 1;
    flow.guest_closed = true;
    flow.socket.Shutdown(1);
  }
  if (!data.empty() || (flags & 0x01)) SendTcp(source_mac, key, flow, 0x10);
  if (flow.guest_closed && flow.fin_acked) tcp_flows_.erase(it);
}

void VirtualRouter::ReadTcpUpstream(const FlowKey& key, TcpFlow& flow, std::vector<u8>& buffer) {
  for (;;) {
    const i32 got = flow.socket.Recv(buffer.data(), static_cast<i32>(buffer.size()), 0);
    if (got < 0) break;  // would block
    flow.last_used = std::chrono::steady_clock::now();
    if (got == 0) {
      flow.upstream_closed = true;
      break;
    }
    flow.unacked.insert(flow.unacked.end(), buffer.begin(), buffer.begin() + got);
  }
  PumpTcp(key, flow);
}

void VirtualRouter::PumpTcp(const FlowKey& key, TcpFlow& flow) {
  const size_t queued = flow.unacked.size();
  bool sent = false;
  std::vector<u8> piece;
  while (flow.in_flight < queued && flow.in_flight < flow.window) {
    const size_t n = std::min({kTcpSegment, queued - flow.in_flight,
                               static_cast<size_t>(flow.window - flow.in_flight)});
    piece.assign(flow.unacked.begin() + flow.in_flight,
                 flow.unacked.begin() + flow.in_flight + n);
    flow.send_next = flow.send_unacked + flow.in_flight;
    SendTcp(flow.guest_mac, key, flow, 0x18, piece);
    flow.in_flight += static_cast<u32>(n);
    flow.send_next = flow.send_unacked + flow.in_flight;
    sent = true;
  }
  if (flow.upstream_closed && !flow.fin_sent && flow.in_flight == queued) {
    flow.send_next = flow.send_unacked + flow.in_flight;
    SendTcp(flow.guest_mac, key, flow, 0x11);
    flow.fin_sent = true;
    flow.send_next += 1;
    sent = true;
  }
  const bool outstanding = flow.in_flight > 0 || (flow.fin_sent && !flow.fin_acked) ||
                           flow.in_flight < queued;  // a closed window is probed on the timer
  if (sent || (outstanding && flow.retransmit_at == std::chrono::steady_clock::time_point{}))
    flow.retransmit_at = std::chrono::steady_clock::now() + flow.retransmit_timeout;
  if (!outstanding) flow.retransmit_at = {};
}

void VirtualRouter::AcknowledgeTcp(const FlowKey& key, TcpFlow& flow, u32 acknowledged,
                                   u32 window, bool pure_ack) {
  const u32 advance = acknowledged - flow.send_unacked;
  const u32 limit = flow.in_flight + (flow.fin_sent ? 1u : 0u);
  if (advance > limit) return;  // old, or beyond what was sent
  if (advance == 0) {
    if (pure_ack && flow.in_flight > 0 && window == flow.window &&
        ++flow.duplicate_acks == 3) {
      flow.duplicate_acks = 0;
      flow.window = window;
      RetransmitTcp(key, flow);
      return;
    }
  } else {
    const u32 bytes = std::min(advance, flow.in_flight);
    flow.unacked.erase(flow.unacked.begin(), flow.unacked.begin() + bytes);
    flow.send_unacked += bytes;
    flow.in_flight -= bytes;
    if (advance > bytes) {
      flow.fin_acked = true;
      flow.send_unacked += 1;
    }
    flow.duplicate_acks = 0;
    flow.retransmit_timeout = kRetransmitInitial;
    flow.retransmit_at = {};
  }
  flow.window = window;
  PumpTcp(key, flow);
}

void VirtualRouter::RetransmitTcp(const FlowKey& key, TcpFlow& flow) {
  ++stats_.tcp_retransmits;
  // Go back to the first unacknowledged byte; a closed window gets a one byte probe.
  const u32 window = flow.window;
  if (flow.window == 0 && !flow.unacked.empty()) flow.window = 1;
  flow.in_flight = 0;
  if (flow.fin_sent && !flow.fin_acked) flow.fin_sent = false;
  flow.send_next = flow.send_unacked;
  flow.retransmit_at = {};
  PumpTcp(key, flow);
  flow.window = window;
}

void VirtualRouter::HandleIcmp(const MacAddress& source_mac, u32 source, u32 destination,
                               std::span<const u8> message) {
  if (message.size() < 8 || message[0] != 8 || !IsLocal(destination) ||
      InternetChecksum(message) != 0) {
    ++stats_.dropped;
    return;
  }
  std::vector<u8> reply(message.begin(), message.end());
  reply[0] = 0;
  reply[2] = reply[3] = 0;
  Store16(reply.data() + 2, InternetChecksum(reply));
  SendIpv4(source_mac, kProtocolIcmp, destination, source, reply);
}

void VirtualRouter::HandleDhcp(const MacAddress& source_mac, std::span<const u8> message) {
  if (message.size() < 240 || message[0] != 1 || Load32(message.data() + 236) != kDhcpMagic) {
    ++stats_.dropped;
    return;
  }
  const u32 xid = Load32(message.data() + 4);
  const u16 flags = Load16(message.data() + 10);
  const u32 client_ip = Load32(message.data() + 12);
  const MacAddress client_mac = MacAt(message.data() + 28);
  u8 type = 0;
  u32 requested = 0;
  for (size_t i = 240; i < message.size();) {
    const u8 code = message[i];
    if (code == 255) break;
    if (code == 0) {
      ++i;
      continue;
    }
    if (i + 1 >= message.size() || i + 2 + message[i + 1] > message.size()) break;
    const u8 length = message[i + 1];
    const u8* value = message.data() + i + 2;
    if (code == 53 && length == 1) type = value[0];
    if (code == 50 && length == 4) requested = Load32(value);
    i += 2u + length;
  }
  const u32 lease = LeaseFor(client_mac);
  u8 reply_type = 0;
  u32 offered = lease;
  switch (type) {
    case 1: reply_type = 2; break;  // DISCOVER -> OFFER
    case 3: {                       // REQUEST -> ACK or NAK
      const u32 wanted = requested ? requested : client_ip;
      reply_type = wanted == lease ? 5 : 6;
      break;
    }
    case 8:  // INFORM -> ACK without an address
      reply_type = 5;
      offered = 0;
      break;
    default:
      REXKRNL_INFO("NET DHCP message type {} from {} ignored", type, Mac(client_mac));
      return;
  }
  std::vector<u8> reply(240, 0);
  reply[0] = 2;
  reply[1] = 1;
  reply[2] = 6;
  Store32(reply.data() + 4, xid);
  Store16(reply.data() + 10, flags);
  Store32(reply.data() + 12, client_ip);
  if (reply_type != 6) Store32(reply.data() + 16, offered);
  Store32(reply.data() + 20, config_.gateway);
  std::memcpy(reply.data() + 28, client_mac.data(), 6);
  Store32(reply.data() + 236, kDhcpMagic);
  auto option = [&](u8 code, std::span<const u8> value) {
    reply.push_back(code);
    reply.push_back(static_cast<u8>(value.size()));
    reply.insert(reply.end(), value.begin(), value.end());
  };
  auto option32 = [&](u8 code, u32 value) {
    u8 b[4];
    Store32(b, value);
    option(code, b);
  };
  option(53, std::span<const u8>(&reply_type, 1));
  option32(54, config_.gateway);
  if (reply_type != 6) {
    if (type != 8) {
      option32(51, config_.lease_seconds);
      option32(58, config_.lease_seconds / 2);
      option32(59, config_.lease_seconds / 8 * 7);
    }
    option32(1, config_.netmask);
    option32(3, config_.gateway);
    option32(6, config_.gateway);
  }
  reply.push_back(255);
  if (reply.size() < 300) reply.resize(300, 0);
  ++stats_.dhcp_replies;
  REXKRNL_INFO("NET DHCP {} from {} -> {} {}", type, Mac(client_mac),
               reply_type == 2 ? "OFFER" : reply_type == 5 ? "ACK" : "NAK", Ip(offered));
  const bool broadcast = (flags & 0x8000) || reply_type == 6 || (!client_ip && !offered);
  if (reply_type != 6 && offered) neighbours_[offered] = client_mac;
  SendUdp(broadcast ? kBroadcast : client_mac, config_.gateway, kDhcpServerPort,
          broadcast ? 0xFFFFFFFF : (client_ip ? client_ip : offered), kDhcpClientPort, reply);
  (void)source_mac;
}

void VirtualRouter::HandleDns(const MacAddress& source_mac, u32 source, u16 source_port,
                              std::span<const u8> message) {
  ++stats_.dns_queries;
  if (message.size() < 12 || (message[2] & 0x80) || Load16(message.data() + 4) != 1) {
    ++stats_.dropped;
    return;
  }
  std::string name;
  size_t at = 12;
  while (at < message.size() && message[at]) {
    const u8 length = message[at];
    if (length & 0xC0 || at + 1 + length > message.size()) {
      ++stats_.dropped;
      return;
    }
    if (!name.empty()) name.push_back('.');
    name.append(reinterpret_cast<const char*>(message.data() + at + 1), length);
    at += 1u + length;
  }
  if (at + 5 > message.size()) {
    ++stats_.dropped;
    return;
  }
  const u16 qtype = Load16(message.data() + at + 1);
  const u16 qclass = Load16(message.data() + at + 3);
  const size_t question_end = at + 5;
  const bool known = std::ranges::any_of(config_.service_suffixes, [&](const std::string& s) {
    return NameMatchesSuffix(name, s);
  });
  const bool answer = known && qtype == 1 && qclass == 1;
  REXKRNL_INFO("NET DNS {} type {} -> {}", name, qtype,
               answer ? Ip(config_.service) : known ? "no data" : "NXDOMAIN");
  std::vector<u8> reply(message.begin(), message.begin() + question_end);
  reply[2] = static_cast<u8>(0x84 | (message[2] & 0x01));  // response, authoritative, RD copied
  reply[3] = static_cast<u8>(0x80 | (known ? 0 : 3));      // RA, NOERROR or NXDOMAIN
  Store16(reply.data() + 6, answer ? 1 : 0);
  Store16(reply.data() + 8, 0);
  Store16(reply.data() + 10, 0);
  if (answer) {
    Put16(reply, 0xC00C);
    Put16(reply, 1);
    Put16(reply, 1);
    Put32(reply, 300);
    Put16(reply, 4);
    Put32(reply, config_.service);
  }
  SendUdp(source_mac, config_.gateway, kDnsPort, source, source_port, reply);
}

void VirtualRouter::ForwardUpstream(u32 source, u16 source_port, u16 service_port,
                                    std::span<const u8> payload) {
  const i32 port = i32{service_port} + config_.upstream_port_offset;
  if (!upstream_valid_ || port <= 0 || port > 0xFFFF) {
    REXKRNL_WARN("NET drop UDP to service port {} (no upstream)", service_port);
    ++stats_.dropped;
    return;
  }
  const FlowKey key{source, source_port, service_port};
  auto it = flows_.find(key);
  if (it == flows_.end()) {
    auto socket = rex::platform::Socket::Create(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in to;
    std::memcpy(&to, upstream_address_.data(), sizeof(to));
    to.sin_port = htons(static_cast<u16>(port));
    if (!socket.IsValid() ||
        socket.Connect(reinterpret_cast<const sockaddr*>(&to), sizeof(to)) != 0) {
      REXKRNL_ERROR("NET upstream socket for service port {} failed (error {})", service_port,
                    rex::platform::GetSocketError());
      ++stats_.dropped;
      return;
    }
#if REX_PLATFORM_WIN32
    u_long nonblocking = 1;
#else
    int nonblocking = 1;
#endif
    socket.IOCTL(static_cast<u32>(FIONBIO), reinterpret_cast<u8*>(&nonblocking));
    REXKRNL_INFO("NET flow {}:{} -> service:{} via {}:{}", Ip(source), source_port, service_port,
                 config_.upstream_host, port);
    it = flows_.emplace(key, Flow{std::move(socket), {}}).first;
    wake_.notify_all();
  }
  it->second.last_used = std::chrono::steady_clock::now();
  if (it->second.socket.Send(payload.data(), static_cast<i32>(payload.size()), 0) < 0) {
    REXKRNL_WARN("NET send to service port {} failed (error {})", service_port,
                 rex::platform::GetSocketError());
    ++stats_.dropped;
    return;
  }
  ++stats_.udp_to_upstream;
}

void VirtualRouter::SendUdp(const MacAddress& destination_mac, u32 source, u16 source_port,
                            u32 destination, u16 destination_port, std::span<const u8> payload) {
  std::vector<u8> datagram(8);
  Store16(datagram.data(), source_port);
  Store16(datagram.data() + 2, destination_port);
  Store16(datagram.data() + 4, static_cast<u16>(8 + payload.size()));
  datagram.insert(datagram.end(), payload.begin(), payload.end());
  u16 checksum = TransportChecksum(source, destination, kProtocolUdp, datagram);
  Store16(datagram.data() + 6, checksum ? checksum : 0xFFFF);
  SendIpv4(destination_mac, kProtocolUdp, source, destination, datagram);
}

void VirtualRouter::SendIpv4(const MacAddress& destination_mac, u8 protocol, u32 source,
                             u32 destination, std::span<const u8> payload) {
  const u16 id = next_ip_id_++;
  constexpr size_t kPiece = (kMtu - 20) / 8 * 8;
  size_t offset = 0;
  do {
    const size_t length = std::min(kPiece, payload.size() - offset);
    const bool more = offset + length < payload.size();
    std::vector<u8> packet(20);
    packet[0] = 0x45;
    Store16(packet.data() + 2, static_cast<u16>(20 + length));
    Store16(packet.data() + 4, id);
    Store16(packet.data() + 6, static_cast<u16>((more ? 0x2000 : 0) | (offset / 8)));
    packet[8] = 64;
    packet[9] = protocol;
    Store32(packet.data() + 12, source);
    Store32(packet.data() + 16, destination);
    Store16(packet.data() + 10, InternetChecksum(packet));
    packet.insert(packet.end(), payload.begin() + offset, payload.begin() + offset + length);
    Deliver(EthernetFrame(destination_mac, config_.router_mac, kEtherTypeIpv4, packet));
    offset += length;
  } while (offset < payload.size());
}

void VirtualRouter::UpstreamLoop() {
  std::vector<u8> buffer(0x10000);
  std::unique_lock lock(mutex_);
  while (!stopping_) {
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(flows_, [&](const auto& e) { return now - e.second.last_used > kFlowIdle; });
    std::erase_if(tcp_flows_, [&](const auto& e) {
      return now - e.second.last_used > kFlowIdle ||
             (e.second.guest_closed && e.second.fin_acked);
    });
    for (auto& [key, flow] : tcp_flows_) {
      if (!flow.upstream_closed) ReadTcpUpstream(key, flow, buffer);
      if (flow.retransmit_at != std::chrono::steady_clock::time_point{} &&
          now >= flow.retransmit_at) {
        flow.retransmit_timeout = std::min<std::chrono::steady_clock::duration>(
            flow.retransmit_timeout * 2, kRetransmitMax);
        RetransmitTcp(key, flow);
      }
    }
    std::vector<FlowKey> keys;
    std::vector<rex::platform::SocketWait> waits;
    for (const auto& [key, flow] : flows_) {
      keys.push_back(key);
      waits.push_back({flow.socket.GetHandle(), nullptr, rex::platform::SocketReady::kRead});
    }
    std::vector<rex::platform::SocketReady> ready(waits.size());
    const int count = waits.empty() ? 0 : rex::platform::PollSockets(waits, ready);
    if (count <= 0) {
      wake_.wait_for(lock, std::chrono::milliseconds(2));
      continue;
    }
    for (size_t i = 0; i < keys.size(); ++i) {
      if (ready[i] == rex::platform::SocketReady::kNone) continue;
      auto it = flows_.find(keys[i]);
      if (it == flows_.end()) continue;
      for (;;) {
        const i32 got = it->second.socket.Recv(buffer.data(), static_cast<i32>(buffer.size()), 0);
        if (got < 0) break;  // would block, or the service refused the datagram
        it->second.last_used = std::chrono::steady_clock::now();
        MacAddress mac;
        if (!MacForGuest(keys[i].guest_ip, &mac)) {
          ++stats_.dropped;
          continue;
        }
        ++stats_.udp_from_upstream;
        SendUdp(mac, config_.service, keys[i].service_port, keys[i].guest_ip,
                keys[i].guest_port, std::span<const u8>(buffer.data(), static_cast<size_t>(got)));
      }
    }
  }
}

}  // namespace rex::kernel::net
