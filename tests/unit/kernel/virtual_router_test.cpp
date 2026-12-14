/**
 * @file        tests/unit/kernel/virtual_router_test.cpp
 * @brief       The hosted router on the other end of the guest's Ethernet cable
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include <rex/platform.h>
#include <rex/platform/socket.h>

#include "kernel/net/virtual_router.h"

#if REX_PLATFORM_WIN32
#include <WinSock2.h>

#include <WS2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

using namespace rex;
using namespace rex::kernel::net;

namespace {

constexpr MacAddress kGuestMac{0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
constexpr MacAddress kBroadcastMac{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

void Put16(std::vector<u8>& v, u16 x) {
  v.push_back(static_cast<u8>(x >> 8));
  v.push_back(static_cast<u8>(x));
}
void Put32(std::vector<u8>& v, u32 x) {
  for (int i = 0; i < 4; ++i) v.push_back(static_cast<u8>(x >> (24 - 8 * i)));
}
u16 Get16(const std::vector<u8>& v, size_t at) { return static_cast<u16>(v[at] << 8 | v[at + 1]); }
u32 Get32(const std::vector<u8>& v, size_t at) {
  return u32{v[at]} << 24 | u32{v[at + 1]} << 16 | u32{v[at + 2]} << 8 | u32{v[at + 3]};
}

struct Collector {
  std::mutex mutex;
  std::condition_variable ready;
  std::deque<std::vector<u8>> frames;

  void Push(std::vector<u8> frame) {
    std::lock_guard lock(mutex);
    frames.push_back(std::move(frame));
    ready.notify_all();
  }
  std::vector<u8> Pop(std::chrono::milliseconds wait = std::chrono::milliseconds(2000)) {
    std::unique_lock lock(mutex);
    ready.wait_for(lock, wait, [&] { return !frames.empty(); });
    if (frames.empty()) return {};
    auto f = std::move(frames.front());
    frames.pop_front();
    return f;
  }
};

std::vector<u8> Ethernet(const MacAddress& to, u16 type, const std::vector<u8>& payload) {
  std::vector<u8> f(to.begin(), to.end());
  f.insert(f.end(), kGuestMac.begin(), kGuestMac.end());
  Put16(f, type);
  f.insert(f.end(), payload.begin(), payload.end());
  return f;
}

std::vector<u8> Ipv4(u8 protocol, u32 src, u32 dst, const std::vector<u8>& payload, u16 id = 7,
                     u16 fragment = 0) {
  std::vector<u8> p{0x45, 0};
  Put16(p, static_cast<u16>(20 + payload.size()));
  Put16(p, id);
  Put16(p, fragment);
  p.push_back(64);
  p.push_back(protocol);
  Put16(p, 0);
  Put32(p, src);
  Put32(p, dst);
  const u16 sum = InternetChecksum(p);
  p[10] = static_cast<u8>(sum >> 8);
  p[11] = static_cast<u8>(sum);
  p.insert(p.end(), payload.begin(), payload.end());
  return p;
}

std::vector<u8> Udp(u16 src, u16 dst, const std::vector<u8>& payload) {
  std::vector<u8> d;
  Put16(d, src);
  Put16(d, dst);
  Put16(d, static_cast<u16>(8 + payload.size()));
  Put16(d, 0);  // no checksum
  d.insert(d.end(), payload.begin(), payload.end());
  return d;
}

std::vector<u8> DhcpMessage(u8 type, u32 requested) {
  std::vector<u8> m(240, 0);
  m[0] = 1;
  m[1] = 1;
  m[2] = 6;
  m[4] = 0x12;
  m[5] = 0x34;
  m[10] = 0x80;  // broadcast reply
  std::memcpy(m.data() + 28, kGuestMac.data(), 6);
  m[236] = 0x63;
  m[237] = 0x82;
  m[238] = 0x53;
  m[239] = 0x63;
  m.insert(m.end(), {53, 1, type});
  if (requested) {
    m.insert(m.end(), {50, 4});
    Put32(m, requested);
  }
  m.push_back(255);
  return m;
}

// The DHCP option value of a reply frame (Ethernet + IP + UDP headers before the BOOTP body).
std::vector<u8> DhcpOption(const std::vector<u8>& frame, u8 code) {
  for (size_t i = 14 + 20 + 8 + 240; i + 1 < frame.size() && frame[i] != 255;) {
    if (frame[i] == 0) {
      ++i;
      continue;
    }
    if (frame[i] == code)
      return {frame.begin() + i + 2, frame.begin() + i + 2 + frame[i + 1]};
    i += 2u + frame[i + 1];
  }
  return {};
}

std::vector<u8> DnsQuery(const char* name, u16 type) {
  std::vector<u8> q{0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
  for (const char* p = name; *p;) {
    const char* dot = std::strchr(p, '.');
    const size_t n = dot ? static_cast<size_t>(dot - p) : std::strlen(p);
    q.push_back(static_cast<u8>(n));
    q.insert(q.end(), p, p + n);
    p += n + (dot ? 1 : 0);
  }
  q.push_back(0);
  Put16(q, type);
  Put16(q, 1);
  return q;
}

}  // namespace

TEST_CASE("router answers ARP for its own addresses only", "[kernel][net]") {
  Collector out;
  VirtualNetworkConfig config;
  VirtualRouter router(config, [&](std::vector<u8> f) { out.Push(std::move(f)); });
  std::vector<u8> arp;
  Put16(arp, 1);
  Put16(arp, 0x0800);
  arp.push_back(6);
  arp.push_back(4);
  Put16(arp, 1);
  arp.insert(arp.end(), kGuestMac.begin(), kGuestMac.end());
  Put32(arp, MakeIpv4(10, 36, 0, 100));
  arp.insert(arp.end(), 6, 0);
  Put32(arp, config.gateway);
  router.Transmit(Ethernet(kBroadcastMac, 0x0806, arp));
  auto reply = out.Pop();
  REQUIRE(reply.size() >= 42);
  CHECK(std::equal(kGuestMac.begin(), kGuestMac.end(), reply.begin()));
  CHECK(Get16(reply, 12) == 0x0806);
  CHECK(Get16(reply, 20) == 2);
  CHECK(std::equal(config.router_mac.begin(), config.router_mac.end(), reply.begin() + 22));
  CHECK(Get32(reply, 28) == config.gateway);

  // A probe for an unused address goes unanswered.
  std::vector<u8> probe = arp;
  probe[24] = 10, probe[25] = 36, probe[26] = 0, probe[27] = 77;
  router.Transmit(Ethernet(kBroadcastMac, 0x0806, probe));
  CHECK(out.Pop(std::chrono::milliseconds(50)).empty());
}

TEST_CASE("router leases an address over DHCP", "[kernel][net]") {
  Collector out;
  VirtualNetworkConfig config;
  VirtualRouter router(config, [&](std::vector<u8> f) { out.Push(std::move(f)); });
  router.Transmit(Ethernet(kBroadcastMac, 0x0800,
                           Ipv4(17, 0, 0xFFFFFFFF, Udp(68, 67, DhcpMessage(1, 0)))));
  auto offer = out.Pop();
  REQUIRE(offer.size() > 14 + 20 + 8 + 240);
  CHECK(std::equal(kBroadcastMac.begin(), kBroadcastMac.end(), offer.begin()));
  CHECK(Get16(offer, 14 + 20 + 2) == 68);
  CHECK(Get32(offer, 14 + 20 + 8 + 16) == config.first_lease);
  CHECK(DhcpOption(offer, 53) == std::vector<u8>{2});
  auto router_option = DhcpOption(offer, 3);
  REQUIRE(router_option.size() == 4);
  CHECK(Get32(router_option, 0) == config.gateway);

  router.Transmit(Ethernet(kBroadcastMac, 0x0800,
                           Ipv4(17, 0, 0xFFFFFFFF, Udp(68, 67, DhcpMessage(3, config.first_lease)))));
  auto ack = out.Pop();
  CHECK(DhcpOption(ack, 53) == std::vector<u8>{5});

  router.Transmit(Ethernet(kBroadcastMac, 0x0800,
                           Ipv4(17, 0, 0xFFFFFFFF, Udp(68, 67, DhcpMessage(3, MakeIpv4(10, 36, 0, 9))))));
  CHECK(DhcpOption(out.Pop(), 53) == std::vector<u8>{6});
}

TEST_CASE("router resolves Live names to the service address", "[kernel][net]") {
  Collector out;
  VirtualNetworkConfig config;
  VirtualRouter router(config, [&](std::vector<u8> f) { out.Push(std::move(f)); });
  const u32 guest = config.first_lease;
  router.Transmit(Ethernet(config.router_mac, 0x0800,
                           Ipv4(17, guest, config.gateway, Udp(1234, 53, DnsQuery("XEAS.XBOXLIVE.COM", 1)))));
  auto reply = out.Pop();
  REQUIRE(reply.size() > 14 + 28 + 12);
  const size_t dns = 14 + 28;
  CHECK(Get16(reply, dns) == 0xABCD);
  CHECK((reply[dns + 3] & 0x0F) == 0);
  CHECK(Get16(reply, dns + 6) == 1);
  CHECK(Get32(reply, reply.size() - 4) == config.service);

  router.Transmit(Ethernet(config.router_mac, 0x0800,
                           Ipv4(17, guest, config.gateway, Udp(1234, 53, DnsQuery("example.org", 1)))));
  reply = out.Pop();
  REQUIRE(reply.size() > dns + 4);
  CHECK((reply[dns + 3] & 0x0F) == 3);
  CHECK(Get16(reply, dns + 6) == 0);
}

TEST_CASE("NameMatchesSuffix matches whole labels", "[kernel][net]") {
  CHECK(NameMatchesSuffix("XETGS.XBOXLIVE.COM", "xboxlive.com"));
  CHECK(NameMatchesSuffix("xboxlive.com.", "xboxlive.com"));
  CHECK_FALSE(NameMatchesSuffix("notxboxlive.com", "xboxlive.com"));
}

TEST_CASE("router carries UDP to the upstream host and fragments large replies", "[kernel][net]") {
  // A stand-in service on the loopback interface.
  auto service = platform::Socket::Create(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  REQUIRE(service.IsValid());
  sockaddr_in bound{};
  bound.sin_family = AF_INET;
  bound.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(service.Bind(reinterpret_cast<sockaddr*>(&bound), sizeof(bound)) == 0);
  i32 length = sizeof(bound);
  REQUIRE(service.GetLocalName(reinterpret_cast<sockaddr*>(&bound), &length) == 0);
  const u16 real_port = ntohs(bound.sin_port);

  Collector out;
  VirtualNetworkConfig config;
  config.upstream_port_offset = i32{real_port} - 88;
  VirtualRouter router(config, [&](std::vector<u8> f) { out.Push(std::move(f)); });
  const u32 guest = config.first_lease;

  // The request arrives in two fragments, which the router joins before forwarding.
  std::vector<u8> request(2000);
  for (size_t i = 0; i < request.size(); ++i) request[i] = static_cast<u8>(i * 7);
  const auto datagram = Udp(1001, 88, request);
  std::vector<u8> first(datagram.begin(), datagram.begin() + 1480);
  std::vector<u8> second(datagram.begin() + 1480, datagram.end());
  router.Transmit(Ethernet(config.router_mac, 0x0800,
                           Ipv4(17, guest, config.service, first, 99, 0x2000)));
  router.Transmit(Ethernet(config.router_mac, 0x0800,
                           Ipv4(17, guest, config.service, second, 99, 1480 / 8)));

  std::vector<u8> received(4000);
  sockaddr_in from{};
  i32 from_length = sizeof(from);
  i32 got = -1;
  for (int tries = 0; tries < 200 && got < 0; ++tries) {
    std::vector<platform::SocketWait> wait{{service.GetHandle(), nullptr, platform::SocketReady::kRead}};
    std::vector<platform::SocketReady> ready(1);
    if (platform::PollSockets(wait, ready) > 0)
      got = service.RecvFrom(received.data(), static_cast<i32>(received.size()), 0,
                             reinterpret_cast<sockaddr*>(&from), &from_length);
    else
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  REQUIRE(got == static_cast<i32>(request.size()));
  received.resize(static_cast<size_t>(got));
  CHECK(received == request);

  // A 3000-byte answer comes back from service:88 in fragments of at most 1500 bytes.
  std::vector<u8> answer(3000, 0x5A);
  REQUIRE(service.SendTo(answer.data(), static_cast<i32>(answer.size()), 0,
                         reinterpret_cast<sockaddr*>(&from), from_length) == 3000);
  std::vector<u8> joined;
  for (int piece = 0; piece < 3; ++piece) {
    auto frame = out.Pop();
    REQUIRE(frame.size() > 34);
    CHECK(frame.size() - 14 <= 1500);
    CHECK(Get32(frame, 14 + 12) == config.service);
    CHECK(Get32(frame, 14 + 16) == guest);
    CHECK(std::equal(kGuestMac.begin(), kGuestMac.end(), frame.begin()));
    const u16 flags = Get16(frame, 14 + 6);
    CHECK((flags & 0x1FFF) * 8u == joined.size());
    joined.insert(joined.end(), frame.begin() + 34, frame.begin() + 14 + Get16(frame, 16));
    if (!(flags & 0x2000)) break;
  }
  REQUIRE(joined.size() == 8 + answer.size());
  CHECK(Get16(joined, 0) == 88);
  CHECK(Get16(joined, 2) == 1001);
  CHECK(std::equal(answer.begin(), answer.end(), joined.begin() + 8));
}

TEST_CASE("router refuses TCP with a reset", "[kernel][net]") {
  Collector out;
  VirtualNetworkConfig config;
  VirtualRouter router(config, [&](std::vector<u8> f) { out.Push(std::move(f)); });
  std::vector<u8> syn;
  Put16(syn, 40000);
  Put16(syn, 80);
  Put32(syn, 1000);
  Put32(syn, 0);
  syn.push_back(5 << 4);
  syn.push_back(0x02);
  Put16(syn, 8192);
  Put16(syn, 0);
  Put16(syn, 0);
  router.Transmit(Ethernet(config.router_mac, 0x0800, Ipv4(6, config.first_lease, config.service, syn)));
  auto reset = out.Pop();
  REQUIRE(reset.size() >= 54);
  CHECK(reset[14 + 20 + 13] == 0x14);
  CHECK(Get32(reset, 14 + 20 + 8) == 1001);
}

#if !REX_PLATFORM_WIN32
TEST_CASE("router carries TCP to the upstream host", "[kernel][net]") {
  // A stand-in HTTP service on the loopback interface.
  auto listener = platform::Socket::Create(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  REQUIRE(listener.IsValid());
  sockaddr_in bound{};
  bound.sin_family = AF_INET;
  bound.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(listener.Bind(reinterpret_cast<sockaddr*>(&bound), sizeof(bound)) == 0);
  i32 length = sizeof(bound);
  REQUIRE(listener.GetLocalName(reinterpret_cast<sockaddr*>(&bound), &length) == 0);
  REQUIRE(listener.Listen(1) == 0);
  const u16 real_port = ntohs(bound.sin_port);
  std::vector<u8> request_seen;
  std::thread server([&] {
    sockaddr_in peer{};
    socklen_t peer_length = sizeof(peer);
    const auto accepted = ::accept(static_cast<int>(listener.GetHandle()),
                                   reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (accepted < 0) return;
    std::vector<u8> buffer(256);
    const auto got = ::recv(accepted, reinterpret_cast<char*>(buffer.data()), buffer.size(), 0);
    if (got > 0) request_seen.assign(buffer.begin(), buffer.begin() + got);
    const std::string answer = "HTTP/1.0 200 OK\r\n\r\nmanifest";
    ::send(accepted, answer.data(), answer.size(), 0);
    ::shutdown(accepted, SHUT_WR);
    ::recv(accepted, reinterpret_cast<char*>(buffer.data()), buffer.size(), 0);
    ::close(accepted);
  });

  Collector out;
  VirtualNetworkConfig config;
  config.upstream_port_offset = i32{real_port} - 80;
  VirtualRouter router(config, [&](std::vector<u8> f) { out.Push(std::move(f)); });
  const u32 guest = config.first_lease;
  auto segment = [&](u8 flags, u32 seq, u32 ack, const std::string& data = {}) {
    std::vector<u8> s;
    Put16(s, 40000);
    Put16(s, 80);
    Put32(s, seq);
    Put32(s, ack);
    s.push_back(5 << 4);
    s.push_back(flags);
    Put16(s, 8192);
    Put16(s, 0);
    Put16(s, 0);
    s.insert(s.end(), data.begin(), data.end());
    router.Transmit(Ethernet(config.router_mac, 0x0800, Ipv4(6, guest, config.service, s)));
  };
  constexpr size_t kTcp = 14 + 20;

  segment(0x02, 1000, 0);
  auto syn_ack = out.Pop();
  REQUIRE(syn_ack.size() >= kTcp + 24);
  CHECK(syn_ack[kTcp + 13] == 0x12);
  CHECK(Get32(syn_ack, kTcp + 8) == 1001);
  const u32 server_seq = Get32(syn_ack, kTcp + 4) + 1;

  const std::string request = "GET /content/fffe07d1/x HTTP/1.0\r\n\r\n";
  segment(0x18, 1001, server_seq, request);
  auto ack = out.Pop();
  REQUIRE(ack.size() >= kTcp + 20);
  CHECK(Get32(ack, kTcp + 8) == 1001 + request.size());

  // The answer, then the service's FIN.
  std::string answer;
  bool fin = false;
  u32 next = server_seq;
  for (int i = 0; i < 4 && !fin; ++i) {
    auto frame = out.Pop();
    REQUIRE(frame.size() >= kTcp + 20);
    CHECK(Get32(frame, kTcp + 4) == next);
    const size_t header = (frame[kTcp + 12] >> 4) * 4u;
    const size_t total = Get16(frame, 16) - 20u;
    answer.append(frame.begin() + kTcp + header, frame.begin() + kTcp + total);
    next += static_cast<u32>(total - header);
    fin = frame[kTcp + 13] & 0x01;
  }
  CHECK(fin);
  CHECK(answer == "HTTP/1.0 200 OK\r\n\r\nmanifest");
  segment(0x11, 1001 + static_cast<u32>(request.size()), next + 1);
  server.join();
  CHECK(std::string(request_seen.begin(), request_seen.end()) == request);
}
TEST_CASE("router keeps TCP within the guest window and retransmits", "[kernel][net]") {
  // A service answer larger than the guest's receive window: the router may only send what the
  // guest can take, and resends what the guest never acknowledged.
  auto listener = platform::Socket::Create(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  REQUIRE(listener.IsValid());
  sockaddr_in bound{};
  bound.sin_family = AF_INET;
  bound.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(listener.Bind(reinterpret_cast<sockaddr*>(&bound), sizeof(bound)) == 0);
  i32 length = sizeof(bound);
  REQUIRE(listener.GetLocalName(reinterpret_cast<sockaddr*>(&bound), &length) == 0);
  REQUIRE(listener.Listen(1) == 0);
  const u16 real_port = ntohs(bound.sin_port);
  std::string body(40000, '\0');
  for (size_t i = 0; i < body.size(); ++i) body[i] = static_cast<char>('a' + i % 26);
  std::thread server([&] {
    sockaddr_in peer{};
    socklen_t peer_length = sizeof(peer);
    const auto accepted = ::accept(static_cast<int>(listener.GetHandle()),
                                   reinterpret_cast<sockaddr*>(&peer), &peer_length);
    if (accepted < 0) return;
    ::send(accepted, body.data(), body.size(), 0);
    ::shutdown(accepted, SHUT_WR);
    std::vector<u8> buffer(64);
    ::recv(accepted, reinterpret_cast<char*>(buffer.data()), buffer.size(), 0);
    ::close(accepted);
  });

  Collector out;
  VirtualNetworkConfig config;
  config.upstream_port_offset = i32{real_port} - 80;
  VirtualRouter router(config, [&](std::vector<u8> f) { out.Push(std::move(f)); });
  const u32 guest = config.first_lease;
  constexpr u16 kWindow = 8192;
  auto segment = [&](u8 flags, u32 seq, u32 ack) {
    std::vector<u8> s;
    Put16(s, 40001);
    Put16(s, 80);
    Put32(s, seq);
    Put32(s, ack);
    s.push_back(5 << 4);
    s.push_back(flags);
    Put16(s, kWindow);
    Put16(s, 0);
    Put16(s, 0);
    router.Transmit(Ethernet(config.router_mac, 0x0800, Ipv4(6, guest, config.service, s)));
  };
  constexpr size_t kTcp = 14 + 20;
  struct Piece {
    u32 seq;
    std::string data;
    bool fin;
  };
  auto take = [&](std::chrono::milliseconds wait) -> std::optional<Piece> {
    auto frame = out.Pop(wait);
    if (frame.empty()) return std::nullopt;
    REQUIRE(frame.size() >= kTcp + 20);
    const size_t header = (frame[kTcp + 12] >> 4) * 4u;
    const size_t total = Get16(frame, 16) - 20u;
    return Piece{Get32(frame, kTcp + 4),
                 std::string(frame.begin() + kTcp + header, frame.begin() + kTcp + total),
                 (frame[kTcp + 13] & 0x01) != 0};
  };

  segment(0x02, 5000, 0);
  auto syn_ack = out.Pop();
  REQUIRE(syn_ack.size() >= kTcp + 24);
  const u32 base = Get32(syn_ack, kTcp + 4) + 1;
  segment(0x10, 5001, base);

  // The first flight stops at the window.
  u32 flight = 0;
  while (auto piece = take(std::chrono::milliseconds(150))) {
    CHECK(piece->seq == base + flight);
    flight += static_cast<u32>(piece->data.size());
  }
  CHECK(flight == kWindow);

  // Nothing acknowledged: the same bytes come again from the first one.
  auto again = take(std::chrono::milliseconds(2000));
  REQUIRE(again);
  CHECK(again->seq == base);
  CHECK(again->data == body.substr(0, again->data.size()));
  while (take(std::chrono::milliseconds(100))) {
  }

  // Acknowledge in order until the FIN.
  std::string received;
  bool fin = false;
  for (int i = 0; i < 200 && !fin; ++i) {
    segment(0x10, 5001, base + static_cast<u32>(received.size()));
    while (auto piece = take(std::chrono::milliseconds(150))) {
      if (piece->seq != base + received.size()) continue;  // a resend of something held
      received += piece->data;
      if (piece->fin) fin = true;
    }
  }
  CHECK(fin);
  CHECK(received == body);
  segment(0x11, 5001, base + static_cast<u32>(received.size()) + 1);
  server.join();
}
#endif
