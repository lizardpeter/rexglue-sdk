/**
 * @file        tests/unit/kernel/apu_test.cpp
 * @brief       kernel::APU client credits, guest frames, pause and the client limit
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <thread>
#include <vector>

#include <rex/apu/audio_driver.h>
#include <rex/apu/audio_system.h>
#include <rex/driver.h>
#include <rex/driver_context.h>
#include <rex/driver_registration.h>
#include <rex/driver_module.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/types/status.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/thread_state.h>

#include "../kernel/kernel_fixture.h"
#include "pull_device.h"
#include "kernel/apu.h"
#include "kernel/xma/decoder.h"
#include "kernel/title_state.h"

using rex::kernel::X_STATUS;

namespace {

constexpr rex::u32 kFrameBytes = rex::apu::kAudioFrameSamples * sizeof(rex::f32);

struct CaptureData {
  std::mutex mutex;
  std::vector<std::vector<rex::f32>> blocks;

  std::vector<std::vector<rex::f32>> Take() {
    std::lock_guard lock(mutex);
    return std::exchange(blocks, {});
  }
};

CaptureData g_capture;

class CaptureDriver final : public rex::apu::IAudioDriver {
 public:
  std::string_view GetName() const override { return "capture"; }
  rex::Result<void> Initialize(rex::IDriverContext&) override { return {}; }
  void Shutdown() override {}
  rex::Result<rex::u32> OpenDevice(rex::u32 channels, rex::apu::AudioFill fill) override {
    device_.Open(std::move(fill), channels, [](std::span<const rex::f32> samples) {
      std::lock_guard lock(g_capture.mutex);
      g_capture.blocks.emplace_back(samples.begin(), samples.end());
    });
    return channels;
  }
  void CloseDevice() override { device_.Close(); }
  bool IsDeviceLost() const override { return false; }

 private:
  rex::test::PullDevice device_;
};

std::unique_ptr<rex::IDriver> CreateCapture() {
  return std::make_unique<CaptureDriver>();
}

class CaptureProvider final : public rex::IModule, public rex::IDriverModule {
 public:
  std::string_view GetName() const override { return "capture"; }
  rex::Result<void> Connect(rex::IInterfaceFactory&) override { return {}; }
  void Disconnect() override {}
  rex::Result<void> Init() override { return {}; }
  void Shutdown() override {}
  rex::IInterface* QueryInterface(std::string_view name, rex::u32 version) override {
    return rex::FindModuleInterface<rex::IDriverModule>(*this, name, version);
  }
  std::span<const rex::DriverRegistration> GetDrivers() const override { return kDrivers; }

 private:
  static constexpr std::array<rex::DriverRegistration, 1> kDrivers = {
      rex::DriverRegistration{rex::DriverType::kAudio, "capture", {}, &CreateCapture}};
};

bool WaitFor(const std::function<bool()>& condition, int milliseconds = 3000) {
  const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
  while (std::chrono::steady_clock::now() < end) {
    if (condition()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
  return condition();
}

rex::u32 AllocateFrame(rex::kernel::TitleRuntime& runtime) {
  return StateOf(runtime).GetAddressSpace()->SystemHeapAlloc(kFrameBytes);
}

}  // namespace

REX_TEST_CASE("APU gives a client its queue depth in credits", "[kernel]") {
  rex::test::KernelFixture fixture;
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  auto client = apu.RegisterClient(0, 0);
  REQUIRE(client);
  CHECK(apu.CountCredits(*client) == audio->GetSettings().max_queued_frames.Get());
  CHECK(audio->GetStats().open_streams == 1);
  apu.UnregisterClient(*client);
  CHECK(audio->GetStats().open_streams == 0);
  CHECK(apu.CountCredits(*client) == 0);
  apu.Shutdown();
}

REX_TEST_CASE("APU gets 1 credit back per played frame", "[kernel]") {
  rex::test::KernelFixture fixture;
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  auto client = apu.RegisterClient(0, 0);
  REQUIRE(client);
  const rex::u32 full = audio->GetSettings().max_queued_frames.Get();
  REQUIRE(apu.TakeCredit(*client));
  REQUIRE(apu.TakeCredit(*client));
  CHECK(apu.CountCredits(*client) == full - 2);
  const rex::u32 frame = AllocateFrame(fixture.GetRuntime());
  apu.SubmitFrame(*client, frame);
  apu.SubmitFrame(*client, frame);
  CHECK(WaitFor([&] { return apu.CountCredits(*client) == full; }));
  apu.Shutdown();
}

REX_TEST_CASE("guest frame reaches the mix in host order", "[kernel]") {
  CaptureProvider provider;
  g_capture.Take();
  rex::test::KernelFixture fixture({}, {&provider}, "capture");
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  auto client = apu.RegisterClient(0, 0);
  REQUIRE(client);
  const rex::u32 frame = AllocateFrame(fixture.GetRuntime());
  auto* bytes = StateOf(fixture.GetRuntime()).GetAddressSpace()->TranslateVirtual<rex::u8*>(frame);
  std::memset(bytes, 0, kFrameBytes);
  bytes[0] = 0x3F;
  apu.SubmitFrame(*client, frame);
  bool found = false;
  CHECK(WaitFor([&] {
    for (const auto& block : g_capture.Take()) {
      if (block.size() >= 6 && block[0] > 0.49f && block[0] < 0.51f) {
        found = true;
      }
    }
    return found;
  }));
  apu.Shutdown();
}

REX_TEST_CASE("a frame for an unknown client is ignored", "[kernel]") {
  rex::test::KernelFixture fixture;
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  apu.SubmitFrame(7, AllocateFrame(fixture.GetRuntime()));
  CHECK(audio->GetStats().queued_frames == 0);
  apu.Shutdown();
}

REX_TEST_CASE("APU refuses a 9th client with X_STATUS_NO_MEMORY", "[kernel]") {
  rex::test::KernelFixture fixture;
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  for (rex::u32 i = 0; i < rex::kernel::APU::kMaxClients; ++i) {
    REQUIRE(apu.RegisterClient(0, 0));
  }
  auto ninth = apu.RegisterClient(0, 0);
  REQUIRE_FALSE(ninth);
  CHECK(rex::kernel::ToXStatus(ninth.error()) == rex::kernel::X_STATUS_NO_MEMORY);
  CHECK(audio->GetStats().open_streams == rex::kernel::APU::kMaxClients);
  apu.Shutdown();
}

REX_TEST_CASE("APU pause is idempotent and resume restores it", "[kernel]") {
  rex::test::KernelFixture fixture;
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  REQUIRE(apu.Setup());
  apu.SetPaused(true);
  apu.SetPaused(true);
  CHECK(apu.IsPaused());
  CHECK(apu.GetXMADecoder().IsPaused());
  apu.SetPaused(false);
  CHECK_FALSE(apu.IsPaused());
  CHECK_FALSE(apu.GetXMADecoder().IsPaused());
  apu.Shutdown();
}

REX_TEST_CASE("APU shutdown releases a paused worker", "[kernel]") {
  rex::test::KernelFixture fixture;
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  REQUIRE(apu.Setup());
  apu.SetPaused(true);
  const auto start = std::chrono::steady_clock::now();
  apu.Shutdown();
  CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(10));
  CHECK_FALSE(apu.IsPaused());
}

namespace {

std::atomic<rex::u32> g_callback_event{0};
std::atomic<bool> g_in_callback{false};

void WaitingClientCallback(PPCContext& ctx, rex::u8* base) {
  g_in_callback.store(true);
  rex::test::Caller caller(ctx, base, *rex::kernel::ThreadState::Get()->GetRuntime());
  caller.Kernel("NtWaitForSingleObjectEx", {g_callback_event.load(), 1, 0, 0});
}

}  // namespace

REX_TEST_CASE("APU shutdown stops a worker blocked in its title callback", "[kernel][shutdown]") {
  rex::test::KernelFixture fixture;
  g_in_callback.store(false);
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const rex::u32 handle_ptr = c.Alloc(4);
    CHECKED_ELSE(c.Kernel("NtCreateEvent", {handle_ptr, 0, 0, 0}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    g_callback_event.store(c.Load32(handle_ptr));
  });
  const rex::u32 callback = StateOf(fixture.GetRuntime())
                                .GetFunctionDispatcher()
                                ->AllocateThunk(&WaitingClientCallback, 0);
  rex::apu::IAudioSystem* audio = &fixture.GetAudio();
  rex::kernel::APU apu(fixture.GetRuntime(), audio);
  REQUIRE(apu.Setup());
  REQUIRE(apu.RegisterClient(callback, 0));
  const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (!g_in_callback.load() && std::chrono::steady_clock::now() < until) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  REQUIRE(g_in_callback.load());
  const auto start = std::chrono::steady_clock::now();
  apu.Shutdown();
  CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(10));
}


#include <rex/kernel/object/kernel_thread.h>

// Execute actual guest callbacks using both ABI modes; no original bytes.
namespace {
std::atomic<rex::u32> metro_audio_received{0};
std::atomic<rex::u32> metro_audio_field{0};
std::atomic<bool> metro_audio_direct{false};
std::atomic<rex::u32> metro_audio_output_address{0},metro_audio_output_seen{0};
void MetroAudioContextCallback(PPCContext& ctx, rex::u8* base) {
  const auto address=ctx.r3.u32;
  const auto offset=metro_audio_direct.load()?304u:0u;
  const auto* field=reinterpret_cast<const rex::be_u32*>(base+address+offset);
  metro_audio_field.store(static_cast<rex::u32>(*field));
  const auto output=metro_audio_output_address.load();
  if (output) metro_audio_output_seen.store(static_cast<rex::u32>(*reinterpret_cast<const rex::be_u32*>(base+output)));
  metro_audio_received.store(address);
}
}
REX_TEST_CASE("metro_audio_context: original direct context is not wrapped",
              "[kernel][metro_audio_context]") {
  rex::test::KernelFixture fixture;
  auto& runtime=fixture.GetRuntime();
  auto* memory=StateOf(runtime).GetAddressSpace();
  const auto object=memory->SystemHeapAlloc(512);
  REQUIRE(object);
  *memory->TranslateVirtual<rex::be_u32*>(object+304)=0x12345678u;
  const auto cb=StateOf(runtime).GetFunctionDispatcher()->AllocateThunk(&MetroAudioContextCallback,0);
  REQUIRE(cb);
  rex::kernel::APU apu(runtime,&fixture.GetAudio());
  REQUIRE(apu.Setup());
  metro_audio_direct=true;
  metro_audio_received=0;
  metro_audio_field=0;
  const auto output=object+400;
  *memory->TranslateVirtual<rex::be_u32*>(output)=0;
  metro_audio_output_address=output;
  metro_audio_output_seen=0;
  const auto direct=apu.RegisterClient(cb,object,true,output);
  REQUIRE(direct);
  REQUIRE(WaitFor([]{return metro_audio_received.load()!=0;}));
  CHECK(metro_audio_received.load()==object);
  CHECK(metro_audio_field.load()==0x12345678u);
  CHECK(metro_audio_output_seen.load()==(0x41550000u|*direct));
  // Stop and join before changing callback inspection mode.
  apu.Shutdown();
  CHECK(static_cast<rex::u32>(*memory->TranslateVirtual<rex::be_u32*>(object+304))==0x12345678u);
  rex::kernel::APU legacy(runtime,&fixture.GetAudio());
  REQUIRE(legacy.Setup());
  metro_audio_direct=false;
  metro_audio_output_address=0;
  metro_audio_received=0;
  metro_audio_field=0;
  const auto wrapped=legacy.RegisterClient(cb,object);
  REQUIRE(wrapped);
  REQUIRE(WaitFor([]{return metro_audio_received.load()!=0;}));
  CHECK(metro_audio_received.load()!=object);
  CHECK(metro_audio_field.load()==object);
  legacy.Shutdown();
  memory->SystemHeapFree(object);
}


REX_TEST_CASE("metro_audio_context: verify loaded original module layout",
              "[kernel][metro_audio_context]") {
  using rex::kernel::GetRetailRenderContext;
  using rex::kernel::RetailRenderContext;
  CHECK(GetRetailRenderContext(0x819A5878u,0x815f0000u,0x610000u,0x81696af0u)==RetailRenderContext::kXam17559);
  CHECK(GetRetailRenderContext(0x9804BEA0u,0x98000000u,638976u,0)==RetailRenderContext::kBootanim17559);
  CHECK(GetRetailRenderContext(0x819A5878u,0x98000000u,638976u,0)==RetailRenderContext::kNone);
  CHECK(GetRetailRenderContext(0x9804BEA0u,0x815f0000u,0x610000u,0x81696af0u)==RetailRenderContext::kNone);
  CHECK(GetRetailRenderContext(0x9804BEA0u,0x98000000u,638972u,0)==RetailRenderContext::kNone);
  CHECK(GetRetailRenderContext(0x9804BEA0u,0x98000000u,638976u,0x98020E60u)==RetailRenderContext::kNone);
}

namespace {
std::atomic<bool> metro_audio_blocked{false},metro_audio_release{false},metro_audio_finished{false};
std::atomic<rex::u32> metro_audio_retained_word{0};
void MetroAudioRetiringCallback(PPCContext& ctx,rex::u8* base) {
  const auto argument=ctx.r3.u32;
  metro_audio_blocked.store(true,std::memory_order_release);
  // Bounded even if a test assertion fails.
  const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
  while (!metro_audio_release.load(std::memory_order_acquire) &&
         std::chrono::steady_clock::now()<deadline)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  metro_audio_retained_word.store(static_cast<rex::u32>(
      *reinterpret_cast<const rex::be_u32*>(base+argument)));
  metro_audio_finished.store(true,std::memory_order_release);
}
}
REX_TEST_CASE("metro_audio_context: retiring slot survives an in-flight legacy callback",
              "[kernel][metro_audio_context]") {
  rex::test::KernelFixture fixture;
  auto& runtime=fixture.GetRuntime();
  rex::kernel::APU apu(runtime,&fixture.GetAudio());
  metro_audio_blocked=false;metro_audio_release=false;
  metro_audio_finished=false;metro_audio_retained_word=0;
  const auto cb=StateOf(runtime).GetFunctionDispatcher()->AllocateThunk(&MetroAudioRetiringCallback,0);
  REQUIRE(cb);
  REQUIRE(apu.Setup());
  const auto first=apu.RegisterClient(cb,0x12345678u);
  REQUIRE(first);
  const auto started=WaitFor([]{return metro_audio_blocked.load(std::memory_order_acquire);});
  if (!started)metro_audio_release=true;
  REQUIRE(started);
  apu.UnregisterClient(*first);
  const auto next=apu.RegisterClient(0,0x87654321u);
  // Always release before an assertion might unwind this fixture.
  metro_audio_release.store(true,std::memory_order_release);
  REQUIRE(next);
  CHECK(*next!=*first);
  REQUIRE(WaitFor([]{return metro_audio_finished.load(std::memory_order_acquire);}));
  CHECK(metro_audio_retained_word.load()==0x12345678u);
  // Reserve all other slots until the callback releases its own index.
  std::vector<rex::u32> reserved{*next};
  for (unsigned i=0;i<rex::kernel::APU::kMaxClients-2;++i) {
    auto r=apu.RegisterClient(0,0);
    REQUIRE(r);
    reserved.push_back(*r);
  }
  std::optional<rex::u32> reclaimed;
  REQUIRE(WaitFor([&]{
    auto r=apu.RegisterClient(0,0);
    if (!r)return false;
    reclaimed=*r;return true;
  }));
  CHECK(reclaimed.has_value());
  CHECK(fixture.GetAudio().GetStats().open_streams==rex::kernel::APU::kMaxClients);
  apu.Shutdown();
}


namespace {
std::atomic<unsigned> metro_audio_cpu{255},metro_audio_pcr_cpu{255};
std::atomic<rex::u32> metro_audio_cpu_buffer{0};
void MetroAudioProcessorCallback(PPCContext& ctx,rex::u8* base) {
  auto* thread=rex::kernel::KernelThread::GetCallingThread();
  const unsigned cpu=thread->GetActiveCPU();
  metro_audio_pcr_cpu.store(base[ctx.r13.u32+268]);
  const auto object=static_cast<rex::u32>(*reinterpret_cast<const rex::be_u32*>(base+ctx.r3.u32));
  if(cpu<6)metro_audio_cpu_buffer.store(static_cast<rex::u32>(
      *reinterpret_cast<const rex::be_u32*>(base+object+12+8*cpu)));
  metro_audio_cpu.store(cpu);
}
}
REX_TEST_CASE("metro_audio_context: callback uses initialized processor-local render buffers",
              "[kernel][metro_audio_context]") {
  rex::test::KernelFixture fixture;
  auto& runtime=fixture.GetRuntime();
  auto* memory=StateOf(runtime).GetAddressSpace();
  const auto object=memory->SystemHeapAlloc(64);
  REQUIRE(object);
  for(unsigned j=0;j<6;++j)
    *memory->TranslateVirtual<rex::be_u32*>(object+12+8*j)=j==4?0x12345678u:0;
  const auto cb=StateOf(runtime).GetFunctionDispatcher()->AllocateThunk(&MetroAudioProcessorCallback,0);
  REQUIRE(cb);
  rex::kernel::APU apu(runtime,&fixture.GetAudio());
  REQUIRE(apu.Setup());
  metro_audio_cpu=255;metro_audio_pcr_cpu=255;metro_audio_cpu_buffer=0;
  const auto selected=rex::kernel::SelectRetailRenderCPU(3,1u<<4);
  REQUIRE(selected==4);
  const auto slot=apu.RegisterClient(cb,object,false,0,selected);
  REQUIRE(slot);
  REQUIRE(WaitFor([]{return metro_audio_cpu.load()!=255;}));
  CHECK(metro_audio_cpu.load()==4);
  CHECK(metro_audio_pcr_cpu.load()==4);
  CHECK(metro_audio_cpu_buffer.load()==0x12345678u);
  apu.Shutdown();
  memory->SystemHeapFree(object);
}

REX_TEST_CASE("metro_audio_context: select original initialized CPU, not registration CPU",
              "[kernel][metro_audio_context]") {
  using rex::kernel::SelectRetailRenderCPU;
  for (rex::u8 owner=0;owner<6;++owner)
    for (rex::u8 registration=0;registration<6;++registration)
      CHECK(SelectRetailRenderCPU(registration,1u<<owner)==owner);
  CHECK(SelectRetailRenderCPU(3,0)==0xff);
  CHECK(SelectRetailRenderCPU(3,(1u<<2)|(1u<<4))==0xff);
  CHECK(SelectRetailRenderCPU(4,(1u<<2)|(1u<<4))==4);
  CHECK(SelectRetailRenderCPU(0xff,1u<<4)==4);
  CHECK(SelectRetailRenderCPU(0xff,0xc0)==0xff);
}

REX_TEST_CASE("metro_audio_context: exact module-local engine globals",
              "[kernel][metro_audio_context]") {
  using rex::kernel::GetRetailRenderEngineSlot;
  CHECK(GetRetailRenderEngineSlot(0x819AE4E8u,0x815F0000u,0x610000u,0x81696AF0u)==0x81B5B5E4u);
  CHECK(GetRetailRenderEngineSlot(0x92415C28u,0x92000000u,0x1028000u,0x92196610u)==0x92A5BEF0u);
  CHECK(GetRetailRenderEngineSlot(0x92415C28u,0x815F0000u,0x610000u,0x81696AF0u)==0);
  CHECK(GetRetailRenderEngineSlot(0x819AE4E8u,0x92000000u,0x1028000u,0x92196610u)==0);
  CHECK(GetRetailRenderEngineSlot(0x92415C28u,0x92000000u,0x1028000u,0x92196614u)==0);
  CHECK(GetRetailRenderEngineSlot(0x92415C28u,0x92000000u,0x1027000u,0x92196610u)==0);
  CHECK(GetRetailRenderEngineSlot(0x92415C2Cu,0x92000000u,0x1028000u,0x92196610u)==0);
  CHECK(GetRetailRenderEngineSlot(0x9804F308u,0x98000000u,638976u,0)==0);
}
REX_TEST_CASE("metro_audio_context: read real mapped processor buffer pairs",
              "[kernel][metro_audio_context]") {
  using rex::kernel::GetRetailInitializedCPUMask;
  rex::test::KernelFixture fixture;
  auto& runtime=fixture.GetRuntime();
  auto& guest=runtime.GetGuestMemory();
  auto* memory=StateOf(runtime).GetAddressSpace();
  const auto engine=memory->SystemHeapAlloc(64);
  const auto a=memory->SystemHeapAlloc(32);
  const auto b=memory->SystemHeapAlloc(32);
  REQUIRE(engine);
  REQUIRE(a);
  REQUIRE(b);
  for (unsigned offset=0;offset<64;offset+=4)
    REQUIRE(guest.Store(engine+offset,rex::be_u32{0}));
  CHECK(GetRetailInitializedCPUMask(guest,engine)==0);
  REQUIRE(guest.Store(engine+44,rex::be_u32{a}));
  CHECK(GetRetailInitializedCPUMask(guest,engine)==0);
  REQUIRE(guest.Store(engine+48,rex::be_u32{a}));
  CHECK(GetRetailInitializedCPUMask(guest,engine)==0);
  REQUIRE(guest.Store(engine+48,rex::be_u32{0xffffffffu}));
  CHECK(GetRetailInitializedCPUMask(guest,engine)==0);
  REQUIRE(guest.Store(engine+48,rex::be_u32{b}));
  CHECK(GetRetailInitializedCPUMask(guest,engine)==0x10);
  CHECK(rex::kernel::SelectRetailRenderCPU(3,GetRetailInitializedCPUMask(guest,engine))==4);
  CHECK(GetRetailInitializedCPUMask(guest,0)==0);
  CHECK(GetRetailInitializedCPUMask(guest,0xffffffffu)==0);
  memory->SystemHeapFree(b);
  memory->SystemHeapFree(a);
  memory->SystemHeapFree(engine);
}

REX_TEST_CASE("metro_audio_context: invalid client and frame spans are rejected without altering live slots",
              "[kernel][metro_audio_context]") {
  rex::test::KernelFixture fixture;
  auto& runtime=fixture.GetRuntime();
  rex::kernel::APU apu(runtime,&fixture.GetAudio());
  auto index=apu.RegisterClient(0,0);
  REQUIRE(index);
  CHECK(apu.IsClientActive(*index));
  CHECK_FALSE(apu.IsClientActive(rex::kernel::APU::kMaxClients));
  CHECK_FALSE(apu.SubmitFrame(*index,0));
  CHECK_FALSE(apu.SubmitFrame(*index,0xfffffffcu));
  CHECK_FALSE(apu.SubmitFrame(rex::kernel::APU::kMaxClients,0));
  CHECK_FALSE(apu.UnregisterClient(rex::kernel::APU::kMaxClients));
  CHECK(apu.IsClientActive(*index));
  CHECK(fixture.GetAudio().GetStats().open_streams==1);
  auto frame=AllocateFrame(runtime);
  REQUIRE(frame);
  std::memset(StateOf(runtime).GetAddressSpace()->TranslateVirtual<rex::u8*>(frame),0,kFrameBytes);
  CHECK(apu.SubmitFrame(*index,frame));
  CHECK(apu.UnregisterClient(*index));
  CHECK_FALSE(apu.IsClientActive(*index));
  CHECK_FALSE(apu.UnregisterClient(*index));
  CHECK_FALSE(apu.SubmitFrame(*index,frame));
  CHECK(fixture.GetAudio().GetStats().open_streams==0);
  StateOf(runtime).GetAddressSpace()->SystemHeapFree(frame);
}

REX_TEST_CASE("metro_audio_context: invalid guest render handles return errors not host asserts",
              "[kernel][metro_audio_context]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto output=c.Alloc(4);
    c.Store32(output,0x11223344);
    for (auto handle:{0u,1u,0x41550008u,0xffffffffu}) {
      CHECK(c.Kernel("XAudioGetVoiceCategoryVolumeChangeMask",{handle,output})!=0);
      CHECK(c.Load32(output)==0x11223344u);
      CHECK(c.Kernel("XAudioSubmitRenderDriverFrame",{handle,0})!=0);
      CHECK(c.Kernel("XAudioUnregisterRenderDriverClient",{handle})!=0);
    }
  });
}
