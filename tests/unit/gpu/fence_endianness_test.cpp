/**
 * @file        tests/unit/gpu/fence_endianness_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <array>
#include <chrono>
#include <thread>
#include <utility>
#include <vector>

#include <rex/xenos/register.h>
#include <rex/xenos/format.h>
#include <rex/xenos/packet.h>

#include "fake_driver_context.h"
#include "fake_title_context.h"
#include "gpu/xenos/null/null_xenos_graphics_driver.h"
#include "test_memory.h"

namespace {

using rex::xenos::Endian;

struct Fixture {
  Fixture() { rex::test::ReleaseTestMemory(); }
  ~Fixture() { rex::test::ReleaseTestMemory(); }
};

constexpr std::array<Endian, 4> kEndians = {Endian::kNone, Endian::k8in16, Endian::k8in32,
                                            Endian::k16in32};
constexpr rex::u32 kWritePointerRegister = 0x01C5;
constexpr rex::u32 kSourceValue = 0x11223344;
constexpr rex::u32 kPolledRef = 0x5566AA77;

void Put(rex::kernel::GuestAddressSpace& memory, rex::u32 physical, rex::u32 value) {
  *memory.TranslatePhysical<be_u32*>(physical) = value;
}

rex::u32 GetBig(rex::kernel::GuestAddressSpace& memory, rex::u32 physical) {
  return memory.TranslatePhysical<const be_u32*>(physical)->Load(std::memory_order_acquire);
}

rex::u32 GetNative(rex::kernel::GuestAddressSpace& memory, rex::u32 physical) {
  return *memory.TranslatePhysical<const rex::u32*>(physical);
}

}  // namespace

REX_TEST_CASE_METHOD(Fixture, "packets write and poll guest memory in every endian mode", "[gpu]") {
  auto& memory = rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{}, title, title, title));

  const rex::u32 block = memory.SystemHeapAlloc(0x4000, 0x1000, rex::kernel::kSystemHeapPhysical);
  REQUIRE(block != 0);
  const rex::u32 ring = memory.GetPhysicalAddress(block);
  const rex::u32 writeback = ring + 0x1000;
  const rex::u32 scratch = ring + 0x1040;
  const rex::u32 area = ring + 0x2000;
  constexpr rex::u32 kSourceRegister = std::to_underlying(rex::xenos::Register::SCRATCH_REG1);
  constexpr rex::u32 kStride = 0x40;

  driver.WriteRegister(kSourceRegister, kSourceValue);
  driver.WriteRegister(std::to_underlying(rex::xenos::Register::SCRATCH_ADDR), scratch);
  driver.WriteRegister(std::to_underlying(rex::xenos::Register::SCRATCH_UMSK), 1);

  std::vector<rex::u32> packets;
  for (rex::u32 i = 0; i < kEndians.size(); ++i) {
    const auto endian = std::to_underlying(kEndians[i]);
    const rex::u32 base = area + i * kStride;
    const rex::u32 poll = base + 0x00;
    *memory.TranslatePhysical<rex::u32*>(poll) = rex::xenos::GPUSwap(kPolledRef, kEndians[i]);
    packets.insert(packets.end(),
                   {
                       rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE, 2),
                       (base + 0x04) | endian,
                       0xCAFEF00D,
                       rex::xenos::BuildPacketType3(rex::xenos::PM4_EVENT_WRITE_SHD, 3),
                       0,
                       (base + 0x08) | endian,
                       0x12345678,
                       rex::xenos::BuildPacketType3(rex::xenos::PM4_REG_TO_MEM, 2),
                       kSourceRegister,
                       (base + 0x0C) | endian,
                       rex::xenos::BuildPacketType3(rex::xenos::PM4_WAIT_REG_MEM, 5),
                       0x13,
                       poll | endian,
                       kPolledRef,
                       0xFFFFFFFF,
                       0,
                       rex::xenos::BuildPacketType3(rex::xenos::PM4_COND_WRITE, 6),
                       0x113,
                       poll | endian,
                       kPolledRef,
                       0xFFFFFFFF,
                       (base + 0x10) | endian,
                       0x0BADF00D,
                   });
  }
  packets.insert(packets.end(), {
                                    rex::xenos::BuildPacketType3(rex::xenos::PM4_COND_WRITE, 6),
                                    0x7,
                                    0,
                                    0,
                                    0,
                                    std::to_underlying(rex::xenos::Register::SCRATCH_REG0),
                                    0xA1B2C3D4,
                                });
  for (rex::u32 i = 0; i < packets.size(); ++i) {
    Put(memory, ring + i * 4, packets[i]);
  }
  driver.InitializeRingBuffer(ring, 9);
  driver.EnableReadPointerWriteBack(writeback, 6);
  driver.WriteRegister(kWritePointerRegister, static_cast<rex::u32>(packets.size()));

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (GetBig(memory, writeback) != packets.size() &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  REQUIRE(GetBig(memory, writeback) == packets.size());

  CHECK(GetBig(memory, scratch) == 0xA1B2C3D4);
  for (rex::u32 i = 0; i < kEndians.size(); ++i) {
    CAPTURE(i);
    const Endian endian = kEndians[i];
    const rex::u32 base = area + i * kStride;
    CHECK(GetNative(memory, base + 0x04) == rex::xenos::GPUSwap(0xCAFEF00Du, endian));
    CHECK(GetNative(memory, base + 0x08) == rex::xenos::GPUSwap(0x12345678u, endian));
    CHECK(GetNative(memory, base + 0x0C) == rex::xenos::GPUSwap(kSourceValue, endian));
    CHECK(GetNative(memory, base + 0x10) == rex::xenos::GPUSwap(0x0BADF00Du, endian));
  }
  driver.DetachTitle();
  driver.Shutdown();
}

#include "gpu/xenos/geometry_cull.h"
#include "gpu/xenos/command_processor.h"
#include "gpu/xenos/pipeline/shader/shader.h"
#include <rex/memory/stream.h>
#include <rex/xenos/format.h>

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: system swap writes a CPU-readable GPU sequence",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x2000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto ring=memory.GetPhysicalAddress(allocation);
  const auto progress=ring+0x1000;
  constexpr rex::u32 identifier=0x12345679u;
  Put(memory,progress,0);
  Put(memory,ring,rex::xenos::BuildPacketType3(rex::xenos::PM4_EVENT_WRITE_SHD,3));
  Put(memory,ring+4,3);
  Put(memory,ring+8,progress | static_cast<rex::u32>(rex::xenos::Endian::k8in32));
  Put(memory,ring+12,identifier);
  driver.InitializeRingBuffer(ring,9);
  driver.WriteRegister(kWritePointerRegister,4);
  const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
  while(GetBig(memory,progress)==0 && std::chrono::steady_clock::now()<end)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  CHECK(GetBig(memory,progress)==identifier);
  driver.DetachTitle();
  driver.Shutdown();
}

// Both rings execute actual guest PM4 on the SDK worker. No guest firmware.
REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: reinitialization does not consume prior ring's WPTR",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x6000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto first=memory.GetPhysicalAddress(allocation);
  const auto second=first+0x1000;
  const auto old_wb=first+0x2000;
  const auto new_wb=old_wb+4;
  const auto scratch=old_wb+0x40;
  auto packet=[&](rex::u32 address,rex::u32 value) {
    Put(memory,address,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
    Put(memory,address+4,scratch|2u);
    Put(memory,address+8,value);
  };
  auto wait_for=[&](rex::u32 address,rex::u32 value) {
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(GetBig(memory,address)!=value && std::chrono::steady_clock::now()<end)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return GetBig(memory,address)==value;
  };
  packet(first,0x11223344u);
  packet(second,0x55667788u);
  Put(memory,old_wb,0xffffffffu);Put(memory,new_wb,0xffffffffu);
  Put(memory,scratch,0);
  driver.InitializeRingBuffer(first,9);
  driver.EnableReadPointerWriteBack(old_wb,6);
  driver.WriteRegister(kWritePointerRegister,3);
  REQUIRE(wait_for(old_wb,3));
  const auto old_scratch=GetBig(memory,scratch);
  REQUIRE(old_scratch!=0);
  driver.InitializeRingBuffer(second,9);
  driver.EnableReadPointerWriteBack(new_wb,6);
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  CHECK(GetBig(memory,old_wb)==3);
  CHECK(GetBig(memory,new_wb)==0);
  CHECK(GetBig(memory,scratch)==old_scratch);
  driver.WriteRegister(kWritePointerRegister,3);
  REQUIRE(wait_for(new_wb,3));
  CHECK(GetBig(memory,scratch)!=old_scratch);
  // A reused allocation is still a new ring generation.
  const auto second_scratch=GetBig(memory,scratch);
  packet(second,0xAABBCCDDu);
  driver.InitializeRingBuffer(second,9);
  driver.EnableReadPointerWriteBack(new_wb,6);
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  CHECK(GetBig(memory,new_wb)==0);
  CHECK(GetBig(memory,scratch)==second_scratch);
  driver.WriteRegister(kWritePointerRegister,3);
  REQUIRE(wait_for(new_wb,3));
  CHECK(GetBig(memory,scratch)!=second_scratch);
  driver.DetachTitle();
  driver.Shutdown();
}

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: stopping an indirect wait cancels without completing its commands",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x6000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto ring=memory.GetPhysicalAddress(allocation);
  const auto indirect=ring+0x1000, wb=ring+0x2000;
  const auto entered=wb+4, condition=wb+8, forbidden=wb+12;
  Put(memory,wb,0);Put(memory,entered,0);Put(memory,condition,0);Put(memory,forbidden,0);
  // Publish a marker, then wait forever on an unsatisfied memory condition.
  Put(memory,indirect,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
  Put(memory,indirect+4,entered|2u);Put(memory,indirect+8,0x01010101u);
  Put(memory,indirect+12,rex::xenos::BuildPacketType3(rex::xenos::PM4_WAIT_REG_MEM,5));
  Put(memory,indirect+16,0x13u); // memory, equality
  Put(memory,indirect+20,condition|2u);Put(memory,indirect+24,1);
  Put(memory,indirect+28,0xffffffffu);Put(memory,indirect+32,0);
  Put(memory,indirect+36,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
  Put(memory,indirect+40,forbidden|2u);Put(memory,indirect+44,0x11111111u);
  Put(memory,ring,rex::xenos::BuildPacketType3(rex::xenos::PM4_INDIRECT_BUFFER,2));
  Put(memory,ring+4,indirect);Put(memory,ring+8,12);
  Put(memory,ring+12,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
  Put(memory,ring+16,forbidden|2u);Put(memory,ring+20,0x22222222u);
  driver.InitializeRingBuffer(ring,9);
  driver.EnableReadPointerWriteBack(wb,6);
  driver.WriteRegister(kWritePointerRegister,6);
  const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
  while(GetBig(memory,entered)==0 && std::chrono::steady_clock::now()<end)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  const auto reached=GetBig(memory,entered);
  driver.DetachTitle(); // must join the worker even though the wait is unsatisfied
  CHECK(reached!=0);
  CHECK(GetBig(memory,forbidden)==0);
  CHECK(GetBig(memory,wb)==0);
  driver.Shutdown();
}


REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: malformed indirect stream cannot complete its parent",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x6000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto ring=memory.GetPhysicalAddress(allocation);
  const auto indirect=ring+0x1000, wb=ring+0x2000;
  const auto marker=wb+4, forbidden=wb+8, recovered=wb+12;
  auto write_packet=[&](rex::u32 address,rex::u32 destination,rex::u32 value) {
    Put(memory,address,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
    Put(memory,address+4,destination|2u);Put(memory,address+8,value);
  };
  auto wait_for=[&](rex::u32 address,rex::u32 value) {
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(GetBig(memory,address)!=value && std::chrono::steady_clock::now()<end)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return GetBig(memory,address)==value;
  };
  // Both a truncated type 3 and a truncated type 1 must propagate to the
  // parent without consuming the next command or publishing a read index.
  for(unsigned mutation=0;mutation<2;++mutation) {
    Put(memory,marker,0);Put(memory,forbidden,0);Put(memory,recovered,0);
    write_packet(indirect,marker,0x01010101u);
    Put(memory,indirect+12,mutation==0?
        rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2):0x40000000u);
    // The payload physically exists but is outside the submitted child span.
    Put(memory,indirect+16,forbidden|2u);Put(memory,indirect+20,0x33333333u);
    Put(memory,ring,rex::xenos::BuildPacketType3(rex::xenos::PM4_INDIRECT_BUFFER,2));
    Put(memory,ring+4,indirect);Put(memory,ring+8,4);
    write_packet(ring+12,forbidden,0x22222222u);
    driver.InitializeRingBuffer(ring,9);
    driver.EnableReadPointerWriteBack(wb,6);
    driver.WriteRegister(kWritePointerRegister,6);
    REQUIRE(wait_for(marker,0x01010101u));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(GetBig(memory,forbidden)==0);
    CHECK(GetBig(memory,wb)==0);
    // Reprogramming, not a guessed pointer advance, permits recovery.
    driver.InitializeRingBuffer(ring,9);
    write_packet(ring,recovered,0xAABBCCDDu);
    driver.EnableReadPointerWriteBack(wb,6);
    driver.WriteRegister(kWritePointerRegister,3);
    REQUIRE(wait_for(wb,3));
    CHECK(GetBig(memory,recovered)==0xAABBCCDDu);
  }
  driver.DetachTitle();
  driver.Shutdown();
}


REX_TEST_CASE("metro_gpu_ring: full linear command span is distinguishable from empty",
              "[gpu][metro_gpu_ring]") {
  std::array<rex::u8,8> bytes{0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0};
  rex::memory::RingBuffer reader(bytes.data(),bytes.size());
  CHECK(reader.IsEmpty());
  reader.SetFullReadRange();
  CHECK_FALSE(reader.IsEmpty());
  CHECK(reader.GetReadCount()==8);
  CHECK(reader.GetWriteCount()==0);
  CHECK(reader.ReadAndSwap<rex::u32>()==0x12345678u);
  CHECK(reader.GetReadCount()==4);
  CHECK(reader.ReadAndSwap<rex::u32>()==0x9abcdef0u);
  CHECK(reader.IsEmpty());
  CHECK(reader.GetReadCount()==0);
  reader.SetFullReadRange();
  reader.AdvanceRead(8);
  CHECK(reader.IsEmpty());
  reader.SetFullReadRange();
  auto range=reader.BeginRead(8);
  reader.EndRead(range);
  CHECK(reader.IsEmpty());
}


REX_TEST_CASE("metro_gpu_ring: geometry cull input layout matches vertex output",
              "[gpu][metro_gpu_ring]") {
  for(unsigned planes=0;planes<=6;++planes)
    for(bool cull:{false,true})
      for(bool kill:{false,true}) {
        const unsigned expected=(cull?planes:0)+(kill?1:0);
        CHECK(rex::gpu::GeometryInputCullDistanceCount(cull,planes,kill)==expected);
      }
}
REX_TEST_CASE("metro_gpu_ring: cull any wholly negative plane rather than all planes",
              "[gpu][metro_gpu_ring]") {
  // Exhaust every negative/nonnegative combination across up to three
  // planes and four vertices, including the skip for recalculated point UCP.
  for(unsigned vertices:{1u,3u,4u})
    for(unsigned planes=1;planes<=3;++planes)
      for(unsigned first=0;first<planes;++first) {
        bool correct=true;
        const unsigned vertex_mask=(1u<<vertices)-1u;
        for(unsigned mask=0;mask<(1u<<(vertices*planes));++mask) {
          bool want=false;
          for(unsigned p=first;p<planes;++p)
            want|=((mask>>(p*vertices))&vertex_mask)==vertex_mask;
          bool got=rex::gpu::GeometryAnyCullPlane(first,planes,vertices,
              [&](unsigned p,unsigned v){return bool(mask&(1u<<(p*vertices+v)));},
              [](bool a,bool b){return a&&b;},[](bool a,bool b){return a||b;});
          if(got!=want){correct=false;break;}
        }
        INFO("vertices "<<vertices<<" planes "<<planes<<" skip "<<first);
        CHECK(correct);
      }
}


REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: immediate shader upload crosses the ring boundary",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x6000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto ring=memory.GetPhysicalAddress(allocation), wb=ring+0x2000;
  auto wait_for=[&](rex::u32 value) {
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(GetBig(memory,wb)!=value && std::chrono::steady_clock::now()<end)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return GetBig(memory,wb)==value;
  };
  // 4 KiB ring. First move the reader near its end using a single NOP.
  driver.InitializeRingBuffer(ring,9);
  driver.EnableReadPointerWriteBack(wb,6);
  Put(memory,ring,rex::xenos::BuildPacketType3(rex::xenos::PM4_NOP,1019));
  driver.WriteRegister(kWritePointerRegister,1020);
  REQUIRE(wait_for(1020));
  Put(memory,ring+1020*4,rex::xenos::BuildPacketType3(rex::xenos::PM4_IM_LOAD_IMMEDIATE,5));
  Put(memory,ring+1021*4,static_cast<rex::u32>(rex::xenos::ShaderType::kVertex));
  Put(memory,ring+1022*4,3);
  Put(memory,ring+1023*4,0x11223344u);
  Put(memory,ring,0x55667788u);
  Put(memory,ring+4,0x99aabbccu);
  // Distinct bytes immediately after the ring must not be used as ucode.
  Put(memory,ring+0x1000,0xdeadbeefu);
  Put(memory,ring+0x1004,0xcafebabeu);
  driver.WriteRegister(kWritePointerRegister,2);
  REQUIRE(wait_for(2));
  auto* processor=driver.GetCommandProcessor();
  std::vector<rex::u32> words;
  processor->CallInThreadAndWait([&]{
    if(auto* shader=processor->GetActiveVertexShader()) words=shader->GetUcodeData();
  });
  CHECK((words==std::vector<rex::u32>{0x11223344u,0x55667788u,0x99aabbccu}));
  driver.DetachTitle();
  driver.Shutdown();
}

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: short fixed packet cannot consume its successor",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x6000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto ring=memory.GetPhysicalAddress(allocation), wb=ring+0x2000;
  const auto marker=wb+4, forbidden=wb+8;
  auto wait_for=[&](rex::u32 address,rex::u32 value) {
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(GetBig(memory,address)!=value && std::chrono::steady_clock::now()<end)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return GetBig(memory,address)==value;
  };
  for(auto opcode:{rex::xenos::PM4_REG_RMW,rex::xenos::PM4_WAIT_REG_MEM,
                   rex::xenos::PM4_COND_WRITE,rex::xenos::PM4_IM_LOAD_IMMEDIATE}) {
    Put(memory,marker,0);Put(memory,forbidden,0);
    Put(memory,ring,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
    Put(memory,ring+4,marker|2u);Put(memory,ring+8,0x12345678u);
    Put(memory,ring+12,rex::xenos::BuildPacketType3(opcode,1));
    Put(memory,ring+16,0x7u);
    Put(memory,ring+20,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
    Put(memory,ring+24,forbidden|2u);Put(memory,ring+28,0xdeadbeefu);
    driver.InitializeRingBuffer(ring,9);
    driver.EnableReadPointerWriteBack(wb,6);
    driver.WriteRegister(kWritePointerRegister,8);
    REQUIRE(wait_for(marker,0x12345678u));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(GetBig(memory,forbidden)==0);
    CHECK(GetBig(memory,wb)==0);
  }
  driver.DetachTitle();
  driver.Shutdown();
}

#include "gpu/xenos/shared_memory.h"

namespace {
class MetroTestSharedMemory final : public rex::gpu::SharedMemory {
 public:
  explicit MetroTestSharedMemory(rex::test::FakeTitleContext& title)
      :SharedMemory(title,title) { InitializeCommon(); }
  rex::u32 PageBytes() const { return rex::u32{1}<<GetPageSizeLog2(); }
  std::vector<std::pair<rex::u32,rex::u32>> uploads;
  bool fail_upload=false;
 protected:
  bool UploadRanges(const std::vector<std::pair<rex::u32,rex::u32>>& ranges) override {
    uploads=ranges;
    if (fail_upload) return false;
    for (const auto& [first,count]:ranges)
      MarkRangeValid(first*PageBytes(),count*PageBytes(),false);
    return true;
  }
};
}

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: unchanged vertex fetch must revalidate CPU-written pages",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  MetroTestSharedMemory shared(title);
  const rex::u32 page=shared.PageBytes();
  const rex::u32 start=63*page+page-8;
  CHECK_FALSE(shared.IsRangeValid(start,16));
  REQUIRE(shared.RequestRange(start,16));
  CHECK(shared.IsRangeValid(start,16));
  CHECK(shared.IsRangeValid(start,8));
  CHECK(shared.IsRangeValid(start+8,8));
  {
    auto lock=shared.AcquireLock();
    shared.OnPhysicalWrite({start+8,1},true);
  }
  CHECK(shared.IsRangeValid(start,8));
  CHECK_FALSE(shared.IsRangeValid(start+8,8));
  CHECK_FALSE(shared.IsRangeValid(start,16));
  shared.fail_upload=true;
  CHECK_FALSE(shared.RequestRange(start,16));
  CHECK_FALSE(shared.IsRangeValid(start,16));
  shared.fail_upload=false;
  REQUIRE(shared.RequestRange(start,16));
  CHECK(shared.IsRangeValid(start,16));
  shared.RangeWrittenByGPU(start,16);
  CHECK(shared.IsRangeValid(start,16));
  shared.InvalidateAllPages();
  CHECK_FALSE(shared.IsRangeValid(start,16));
  CHECK(shared.IsRangeValid(0,0));
  CHECK_FALSE(shared.IsRangeValid(shared.kBufferSize-1,2));
  CHECK_FALSE(shared.IsRangeValid(0xffffffffu,16));
}

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: disjoint byte requests merge into unique sorted page uploads",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  MetroTestSharedMemory shared(title);
  const rex::u32 page=shared.PageBytes();
  const std::pair<rex::u32,rex::u32> ranges[]={
    {3*page+8,4},{page+4,4},{page+32,4},{2*page-2,4},
    {3*page+32,8},{5*page+1,1}};
  REQUIRE(shared.RequestRanges(ranges,std::size(ranges)));
  CHECK((shared.uploads==std::vector<std::pair<rex::u32,rex::u32>>{{1,3},{5,1}}));
  CHECK(shared.IsRangeValid(page,3*page));
  CHECK_FALSE(shared.IsRangeValid(4*page,1));
  CHECK(shared.IsRangeValid(5*page,1));
  shared.uploads.clear();
  REQUIRE(shared.RequestRanges(ranges,std::size(ranges)));
  CHECK(shared.uploads.empty());
  REQUIRE(shared.RequestRange(shared.kBufferSize-1,1));
  CHECK(shared.IsRangeValid(shared.kBufferSize-1,1));
}

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: batched vertex page requests preserve GPU-written neighbors",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  MetroTestSharedMemory shared(title);
  const rex::u32 page=shared.PageBytes();
  REQUIRE(shared.RequestRange(10*page,4*page));
  shared.RangeWrittenByGPU(11*page,page);
  {
    auto lock=shared.AcquireLock();
    shared.OnPhysicalWrite({10*page,1},true);
    shared.OnPhysicalWrite({12*page+16,4},true);
  }
  const std::pair<rex::u32,rex::u32> vertex_ranges[]={
    {10*page,4*page},{10*page+8,16},{12*page+8,32},{11*page,64}};
  shared.fail_upload=true;
  CHECK_FALSE(shared.RequestRanges(vertex_ranges,std::size(vertex_ranges)));
  CHECK_FALSE(shared.IsRangeValid(10*page,1));
  CHECK(shared.IsRangeValid(11*page,page));
  CHECK_FALSE(shared.IsRangeValid(12*page,1));
  CHECK(shared.IsRangeValid(13*page,page));
  shared.fail_upload=false;
  REQUIRE(shared.RequestRanges(vertex_ranges,std::size(vertex_ranges)));
  CHECK((shared.uploads==std::vector<std::pair<rex::u32,rex::u32>>{{10,1},{12,1}}));
  CHECK(shared.IsRangeValid(10*page,4*page));
  // CPU-only validity reset must retain the separately GPU-authored page.
  shared.SetSystemPageFlagsValidWithGPUDataWritten();
  CHECK_FALSE(shared.IsRangeValid(10*page,1));
  CHECK(shared.IsRangeValid(11*page,page));
  CHECK_FALSE(shared.IsRangeValid(12*page,1));
}

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: recursive indirect streams fault without losing later valid reuse",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x6000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto ring=memory.GetPhysicalAddress(allocation),child=ring+0x1000;
  const auto wb=ring+0x2000, marker=wb+4, forbidden=wb+8;
  auto indirect=[&](rex::u32 at,rex::u32 target,rex::u32 count) {
    Put(memory,at,rex::xenos::BuildPacketType3(rex::xenos::PM4_INDIRECT_BUFFER,2));
    Put(memory,at+4,target);Put(memory,at+8,count);
  };
  auto write=[&](rex::u32 at,rex::u32 dst,rex::u32 value) {
    Put(memory,at,rex::xenos::BuildPacketType3(rex::xenos::PM4_MEM_WRITE,2));
    Put(memory,at+4,dst|2u);Put(memory,at+8,value);
  };
  auto wait_for=[&](rex::u32 address,rex::u32 value) {
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(GetBig(memory,address)!=value && std::chrono::steady_clock::now()<end)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return GetBig(memory,address)==value;
  };
  Put(memory,marker,0);Put(memory,forbidden,0);
  write(child,marker,0x11111111);
  indirect(child+12,child,6);
  indirect(ring,child,6);
  write(ring+12,forbidden,0x22222222);
  driver.InitializeRingBuffer(ring,9);
  driver.EnableReadPointerWriteBack(wb,6);
  driver.WriteRegister(kWritePointerRegister,6);
  REQUIRE(wait_for(marker,0x11111111));
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  CHECK(GetBig(memory,wb)==0);
  CHECK(GetBig(memory,forbidden)==0);
  // A completed child can be called twice in a new valid primary stream.
  write(child,marker,0x33333333);
  driver.InitializeRingBuffer(ring,9);
  indirect(ring,child,3);
  indirect(ring+12,child,3);
  write(ring+24,forbidden,0x44444444);
  driver.EnableReadPointerWriteBack(wb,6);
  driver.WriteRegister(kWritePointerRegister,9);
  REQUIRE(wait_for(wb,9));
  CHECK(GetBig(memory,marker)==0x33333333);
  CHECK(GetBig(memory,forbidden)==0x44444444);
  driver.DetachTitle();
  driver.Shutdown();
}

REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: invalid writeback configuration never writes guest memory",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  rex::test::FakeDriverContext context;
  rex::gpu::null::NullXenosGraphicsDriver driver;
  REQUIRE(driver.Initialize(context));
  REQUIRE(driver.AttachTitle(rex::TitleInfo{},title,title,title));
  const auto allocation=memory.SystemHeapAlloc(0x6000,0x1000,rex::kernel::kSystemHeapPhysical);
  REQUIRE(allocation);
  const auto ring=memory.GetPhysicalAddress(allocation),wb=ring+0x2000;
  Put(memory,wb,0x12345678);Put(memory,wb+4,0x87654321);
  driver.InitializeRingBuffer(ring,9);
  driver.EnableReadPointerWriteBack(wb,32);
  CHECK(GetBig(memory,wb)==0x12345678);
  driver.EnableReadPointerWriteBack(wb+1,6);
  CHECK(GetBig(memory,wb)==0x12345678);
  CHECK(GetBig(memory,wb+4)==0x87654321);
  driver.EnableReadPointerWriteBack(wb,6);
  CHECK(GetBig(memory,wb)==0);
  CHECK(GetBig(memory,wb+4)==0x87654321);
  driver.DetachTitle();
  driver.Shutdown();
}

#include "gpu/xenos/host/graphics_upload_buffer_pool.h"
#include "gpu/xenos/host/page_list.h"
#include <limits>

namespace {
struct MetroUploadPool : rex::gpu::GraphicsUploadBufferPool {
  explicit MetroUploadPool(size_t size):GraphicsUploadBufferPool(size) {}
  using GraphicsUploadBufferPool::Request;
  using GraphicsUploadBufferPool::RequestPartial;
  bool fail=false;
  unsigned created=0;
  std::vector<std::pair<size_t,size_t>> flushes;
  size_t Used() const {return current_page_used_;}
  size_t Flushed() const {return current_page_flushed_;}
  bool EmptyWritable() const {return writable_first_==nullptr && writable_last_==nullptr;}
  bool ValidWritableTail() const {
    const Page* tail=nullptr;
    for (auto* page=writable_first_;page;page=page->next) tail=page;
    return tail==writable_last_;
  }
  std::unique_ptr<Page> CreatePageImplementation() override {
    if(fail) return {};
    ++created;
    return std::make_unique<Page>();
  }
  void FlushPageWrites(Page*,size_t offset,size_t size) override {
    flushes.emplace_back(offset,size);
  }
};
}
REX_TEST_CASE("metro_gpu_ring: upload allocation failure retires the old cursor and supports retry",
              "[gpu][metro_gpu_ring]") {
  MetroUploadPool pool(64);
  size_t offset=999;
  auto* first=pool.Request(1,48,16,offset);
  REQUIRE(first); CHECK(offset==0); CHECK(pool.Used()==48);
  pool.fail=true;
  offset=999;
  CHECK(pool.Request(2,32,16,offset)==nullptr);
  CHECK(offset==999);
  CHECK(pool.Used()==0);
  CHECK(pool.Flushed()==0);
  CHECK(pool.EmptyWritable());
  REQUIRE(pool.flushes.size()==1);
  CHECK(pool.flushes[0].first==0);
  CHECK(pool.flushes[0].second==48);
  CHECK(pool.Request(2,32,16,offset)==nullptr);
  pool.Reclaim(1);
  CHECK(pool.ValidWritableTail());
  REQUIRE(pool.Request(2,32,16,offset)==first);
  CHECK(offset==0);
  CHECK(pool.Used()==32);
  CHECK(pool.created==1);
  pool.fail=false;
  REQUIRE(pool.Request(3,48,16,offset)!=nullptr);
  CHECK(offset==0);
  CHECK(pool.created==2);
}
REX_TEST_CASE("metro_gpu_ring: upload extent arithmetic never wraps or returns zero progress",
              "[gpu][metro_gpu_ring]") {
  MetroUploadPool pool(63);
  size_t offset=999,granted=777;
  CHECK(pool.Request(1,std::numeric_limits<size_t>::max(),16,offset)==nullptr);
  CHECK(pool.Request(1,63,16,offset)==nullptr);
  CHECK(pool.Request(1,8,3,offset)==nullptr);
  CHECK(pool.RequestPartial(1,0,16,offset,granted)==nullptr);
  CHECK(pool.RequestPartial(1,8,64,offset,granted)==nullptr);
  CHECK(offset==999);
  CHECK(granted==777);
  CHECK(pool.created==0);
  REQUIRE(pool.RequestPartial(1,std::numeric_limits<size_t>::max(),16,offset,granted));
  CHECK(offset==0);
  CHECK(granted==48);
  REQUIRE(pool.RequestPartial(1,32,8,offset,granted));
  CHECK(offset==48);
  CHECK(granted==8);
  REQUIRE(pool.RequestPartial(2,32,16,offset,granted));
  CHECK(offset==0);
  CHECK(granted==32);
}
REX_TEST_CASE("metro_gpu_ring: resetting a page timeline retains the writable list tail",
              "[gpu][metro_gpu_ring]") {
  struct Page {rex::u64 last_submission_index;Page* next;};
  Page a{8,nullptr},b{9,nullptr},c{10,nullptr};
  Page* wf=&a;Page* wl=&b;Page* sf=nullptr;Page* sl=nullptr;a.next=&b;
  rex::gpu::ResetPageTimeline(sf,sl,wf,wl);
  CHECK(wf==&a);CHECK(wl==&b);CHECK(a.next==&b);
  CHECK(a.last_submission_index==0);CHECK(b.last_submission_index==0);
  sf=sl=&c;
  rex::gpu::ReclaimPages(sf,sl,wf,wl,10);
  CHECK(wf==&a);CHECK(wl==&c);CHECK(b.next==&c);
  CHECK(sf==nullptr);CHECK(sl==nullptr);
  // No writable pages, then both lists populated.
  wf=wl=nullptr;sf=sl=&a;a.next=nullptr;
  rex::gpu::ResetPageTimeline(sf,sl,wf,wl);
  CHECK(wf==&a);CHECK(wl==&a);
  sf=sl=&b;b.next=nullptr;b.last_submission_index=20;
  rex::gpu::ResetPageTimeline(sf,sl,wf,wl);
  CHECK(wf==&a);CHECK(wl==&b);CHECK(a.next==&b);
  CHECK(b.last_submission_index==0);
}

#include "gpu/xenos/pipeline/texture/cache.h"
namespace {
class MetroTextureCache final : public rex::gpu::TextureCache {
 public:
  MetroTextureCache(const rex::xenos::RegisterFile& regs,
                    const rex::gpu::XenosSettings& settings,MetroTestSharedMemory& memory)
      :TextureCache(regs,settings,memory,1,1) {}
  bool fail_load=false;
  unsigned loads=0,creates=0;
  bool HasBinding(rex::u32 i) const {return GetValidTextureBinding(i)!=nullptr;}
 protected:
  struct TestTexture final : Texture {
    TestTexture(TextureCache& c,const TextureKey& key):Texture(c,key) {}
  };
  rex::u32 GetHostFormatSwizzle(TextureKey) const override {return 0x688;}
  rex::u32 GetMaxHostTextureWidthHeight(rex::xenos::DataDimension) const override {return 8192;}
  rex::u32 GetMaxHostTextureDepthOrArraySize(rex::xenos::DataDimension) const override {return 2048;}
  std::unique_ptr<Texture> CreateTexture(TextureKey key) override {
    ++creates;
    return std::make_unique<TestTexture>(*this,key);
  }
  bool LoadHostTextureDataFromResidentMemory(Texture&,bool,bool) override {
    ++loads;
    return !fail_load;
  }
};
}
REX_TEST_CASE_METHOD(Fixture,"metro_gpu_ring: texture upload failures reset bindings and retry on next draw",
                     "[gpu][metro_gpu_ring]") {
  auto& memory=rex::test::GetTestMemory();
  rex::test::FakeTitleContext title(memory);
  MetroTestSharedMemory shared(title);
  rex::xenos::RegisterFile regs{};
  struct TestSettings final : rex::gpu::XenosSettings {};
  TestSettings settings;
  rex::xenos::TextureFetch fetch{};
  fetch.type=rex::xenos::FetchConstantType::kTexture;
  fetch.format=rex::xenos::TextureFormat::k_8_8_8_8;
  fetch.dimension=rex::xenos::DataDimension::k2DOrStacked;
  fetch.base_address=16;
  fetch.pitch=2;
  fetch.size_2d.width=63;
  fetch.size_2d.height=31;
  fetch.swizzle=0x688;
  const auto start=std::to_underlying(rex::xenos::Register::SHADER_CONSTANT_FETCH_00_0);
  std::memcpy(&regs.values[start],&fetch,sizeof(fetch));
  MetroTextureCache cache(regs,settings,shared);
  shared.fail_upload=true;
  CHECK_FALSE(cache.RequestTextures(1));
  CHECK_FALSE(cache.HasBinding(0));
  CHECK(cache.loads==0);
  CHECK(cache.creates==1);
  shared.fail_upload=false;
  cache.fail_load=true;
  CHECK_FALSE(cache.RequestTextures(1));
  CHECK_FALSE(cache.HasBinding(0));
  CHECK(cache.loads==1);
  cache.fail_load=false;
  REQUIRE(cache.RequestTextures(1));
  CHECK(cache.HasBinding(0));
  CHECK(cache.loads==2);
  CHECK(cache.creates==1);
  REQUIRE(cache.RequestTextures(1));
  CHECK(cache.loads==2);
  {
    auto lock=shared.AcquireLock();
    shared.OnPhysicalWrite({16*4096,1},true);
  }
  cache.fail_load=true;
  CHECK_FALSE(cache.RequestTextures(1));
  CHECK_FALSE(cache.HasBinding(0));
  cache.fail_load=false;
  REQUIRE(cache.RequestTextures(1));
  CHECK(cache.HasBinding(0));
  CHECK(cache.loads==4);
  CHECK(cache.creates==1);
}
