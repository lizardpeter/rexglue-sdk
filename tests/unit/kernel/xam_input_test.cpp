/**
 * @file        tests/unit/kernel/xam_input_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <array>
#include <cstring>

#include "../hid/input_harness.h"
#include "../ui/ui_harness.h"
#include "xam/input_convert.h"

namespace {

template <typename T>
std::array<u8, sizeof(T)> BytesOf(const T& value) {
  std::array<u8, sizeof(T)> bytes{};
  std::memcpy(bytes.data(), &value, sizeof(T));
  return bytes;
}

}  // namespace

REX_TEST_CASE("xinput state converts to big endian", "[kernel][xam][input]") {
  rex::hid::IInputSystem::PadReading reading;
  reading.packet = 0x01020304;
  reading.state.buttons = rex::hid::kPadA | rex::hid::kPadStart;
  reading.state.left_trigger = 200;
  reading.state.thumb_lx = 1000;
  reading.state.thumb_ly = -2;

  const auto state = rex::xam::ToXInputState(reading);
  CHECK(BytesOf(state.packet_number) == std::array<u8, 4>{0x01, 0x02, 0x03, 0x04});
  CHECK(BytesOf(state.gamepad.thumb_lx) == std::array<u8, 2>{0x03, 0xE8});
  CHECK(BytesOf(state.gamepad.thumb_ly) == std::array<u8, 2>{0xFF, 0xFE});
  CHECK(BytesOf(state.gamepad.buttons) == std::array<u8, 2>{0x10, 0x10});
  CHECK(state.gamepad.left_trigger == 200);
  CHECK(state.gamepad.thumb_lx == 1000);
}

REX_TEST_CASE("xinput capabilities keep the gamepad and drop it for a keyboard",
              "[kernel][xam][input]") {
  rex::hid::PadCapabilities pad;
  pad.subtype = 0x01;
  pad.flags = 0x0002;
  pad.supported.buttons = 0xF3FF;
  pad.motors.left_motor = 0xFFFF;
  const auto gamepad = rex::xam::ToXInputCapabilities(pad);
  CHECK(gamepad.type == rex::xam::kXInputDevTypeGamepad);
  CHECK(gamepad.sub_type == 0x01);
  CHECK(gamepad.flags == 0x0002);
  CHECK(gamepad.gamepad.buttons == 0xF3FF);
  CHECK(gamepad.vibration.left_motor_speed == 0xFFFF);

  rex::hid::PadCapabilities keyboard;
  keyboard.subtype = 0x00;
  keyboard.supported.buttons = 0xFFFF;
  const auto typed = rex::xam::ToXInputCapabilities(keyboard);
  CHECK(typed.type == rex::xam::kXInputDevTypeKeyboard);
  CHECK(typed.sub_type == 0x00);
  CHECK(typed.gamepad.buttons == 0);
}

REX_TEST_CASE("xinput keystroke and vibration convert", "[kernel][xam][input]") {
  rex::hid::PadKeystroke keystroke;
  keystroke.virtual_key = 0x5800;
  keystroke.flags = 0x0001;
  keystroke.user = 2;
  const auto converted = rex::xam::ToXInputKeystroke(keystroke);
  CHECK(converted.virtual_key == 0x5800);
  CHECK(converted.flags == 0x0001);
  CHECK(converted.user_index == 2);
  CHECK(BytesOf(converted.virtual_key) == std::array<u8, 2>{0x58, 0x00});

  rex::xam::X_INPUT_VIBRATION vibration;
  vibration.left_motor_speed = 0x1234;
  vibration.right_motor_speed = 0x00FF;
  const auto motors = rex::xam::ToPadVibration(vibration);
  CHECK(motors.left_motor == 0x1234);
  CHECK(motors.right_motor == 0x00FF);
}

REX_TEST_CASE("a missing pad reads as not connected and other failures as failed",
              "[kernel][xam][input]") {
  CHECK(rex::xam::ToInputResult(rex::Error(rex::ErrorCategory::kNotFound, "no pad")) ==
        rex::kernel::X_ERROR_DEVICE_NOT_CONNECTED);
  CHECK(rex::xam::ToInputResult(rex::Error(rex::ErrorCategory::kPlatform, "refused")) ==
        rex::kernel::X_ERROR_FUNCTION_FAILED);
}

REX_TEST_CASE("an any user keystroke reports the user that produced it", "[kernel][xam][input]") {
  using namespace rex::test_input;
  Run("fake_a", [](rex::hid::IInputSystem& input) {
    g_fake[0].devices = {MakePad(1, 0), MakePad(2, 1), MakePad(3, 2)};
    g_fake[0].states[1] = Buttons(0);
    g_fake[0].states[2] = Buttons(0);
    g_fake[0].states[3] = Buttons(rex::hid::kPadStart);
    u32 user = 0;
    rex::xam::X_INPUT_KEYSTROKE out{};
    const u32 flags = rex::xam::kXInputFlagGamepad | rex::xam::kXInputFlagAnyUser;
    CHECK(rex::xam::TakeInputKeystroke(input, user, flags, out) == rex::kernel::X_ERROR_SUCCESS);
    CHECK(user == 2);
    CHECK(out.user_index == 2);
    CHECK(out.virtual_key != 0);
  });
}

REX_TEST_CASE("a keystroke query without the gamepad bit leaves a pad key queued",
              "[kernel][xam][input]") {
  using namespace rex::test_input;
  Run("fake_a", [](rex::hid::IInputSystem& input) {
    g_fake[0].devices = {MakePad(1, 0)};
    g_fake[0].states[1] = Buttons(rex::hid::kPadStart);
    u32 user = 0;
    rex::xam::X_INPUT_KEYSTROKE out{};
    out.virtual_key = 0x1234;
    CHECK(rex::xam::TakeInputKeystroke(input, user, rex::xam::kXInputFlagKeyboard, out) ==
          rex::kernel::X_ERROR_EMPTY);
    CHECK(out.virtual_key == 0);
    CHECK(rex::xam::TakeInputKeystroke(input, user, rex::xam::kXInputFlagGamepad, out) ==
          rex::kernel::X_ERROR_SUCCESS);
    CHECK(out.virtual_key != 0);
  });
}

REX_TEST_CASE("a keystroke query without the gamepad bit still returns a keyboard key",
              "[kernel][xam][input]") {
  rex::test_ui::UIApp app;
  app.input_drivers = "none";
  REQUIRE(app.Start());
  rex::hid::IInputSystem& input = app.GetInput();
  REQUIRE(input.GetSettings().mnk_passthrough.Set(true));
  rex::test_ui::DeliverKey(rex::InputEvent::Type::kKeyDown, rex::VirtualKey::kW);
  app.Pump();
  u32 user = 3;
  rex::xam::X_INPUT_KEYSTROKE out{};
  const u32 any_user = rex::xam::kXInputFlagAnyUser;
  CHECK(rex::xam::TakeInputKeystroke(input, user, rex::xam::kXInputFlagGamepad | any_user, out) ==
        rex::kernel::X_ERROR_EMPTY);
  CHECK(rex::xam::TakeInputKeystroke(input, user, rex::xam::kXInputFlagKeyboard | any_user, out) ==
        rex::kernel::X_ERROR_SUCCESS);
  CHECK(out.virtual_key != 0);
  CHECK(user == 0);
  app.Shutdown();
}


// Use the actual guest-thread export wrapper and the SDK's input provider.
// Tool-mode fixtures load without attaching systems, so explicitly connect the
// fixture's app provider using the same per-title state field AttachSystems sets.
#include "kernel_fixture.h"
#include "kernel/title_state.h"
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/types/status.h>

REX_TEST_CASE("metro_input_bridge: unmapped callbacks and unannounced contexts are rejected",
              "[kernel][input][metro_input_bridge]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& state=StateOf(c.GetRuntime());
    const u32 data=c.Alloc(16), packet=c.Alloc(4), extra=c.Alloc(4);
    c.Store32(data,0xdeadbeef);
    c.Kernel("DrvSetUserBindingCallback",{0xdeadbeec});
    CHECK(state.hosted_pad_binding_callback.load()==0);
    CHECK(c.GetRuntime().AnnounceHostedPads()==0);
    CHECK(c.Kernel("XInputdReadState",{0x10000001,packet,data,extra})==0xc000009d);
    CHECK(c.Load32(data)==0xdeadbeef);
    const u32 callback=state.GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext& ctx,u8*) {ctx.r3.u64=0;},0);
    REQUIRE(callback!=0);
    c.Kernel("DrvSetUserBindingCallback",{callback});
    CHECK(state.hosted_pad_binding_callback.load()==callback);
    c.Kernel("DrvSetUserBindingCallback",{0});
    CHECK(state.hosted_pad_binding_callback.load()==0);
  });
}

REX_TEST_CASE("metro_input_bridge: statistics failure cannot masquerade as populated output",
              "[kernel][input][metro_input_bridge]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const u32 data=c.Alloc(32), extra=c.Alloc(16);
    for (u32 offset=0;offset<32;offset+=4) c.Store32(data+offset,0xdeadbeef);
    for (u32 offset=0;offset<16;offset+=4) c.Store32(extra+offset,0xcafebabe);
    const u32 status=c.Kernel("XInputdGetDeviceStats",{0x10000001,1,data,extra});
    CHECK(status==0xc000009d);
    CHECK((status&0x80000000u)!=0);
    CHECK(c.Kernel("XInputdGetDeviceStats",{0,1,0,0})==0xc000009d);
    for (u32 offset=0;offset<32;offset+=4) CHECK(c.Load32(data+offset)==0xdeadbeef);
    for (u32 offset=0;offset<16;offset+=4) CHECK(c.Load32(extra+offset)==0xcafebabe);
  });
}

REX_TEST_CASE("metro_input_bridge: connected provider, original callback ABI and guest reads",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::test_input;
  g_fake = {};
  FakeProvider provider;
  g_fake[0].devices = {MakePad(1, 0), MakePad(2, 1)};
  g_fake[0].states[1] = Buttons(rex::hid::kPadDPadRight);
  g_fake[0].states[2] = Buttons(rex::hid::kPadA);
  rex::test::KernelFixture fixture({}, {&provider}, {}, {}, "fake_a");
  auto& input = fixture.GetInput();
  input.SetInputCaptured(true);
  auto& title = StateOf(fixture.GetRuntime());
  title.hosted_pad_input = &input;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& runtime=c.GetRuntime();
    auto& state=StateOf(runtime);
    const u32 callback=state.GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext& ctx,u8* base) {
        if (ctx.r3.u32 != ctx.r4.u32 || ctx.r5.u32 || ctx.r6.u32 ||
            ctx.r3.u32<0x10000001 || ctx.r3.u32>0x10000002 || !ctx.r7.u32) {
          ctx.r3.u64=0xc000000d; return;
        }
        base[ctx.r7.u32]=static_cast<u8>(ctx.r3.u32-0x10000001);
        ctx.r3.u64=0;
      },0);
    REQUIRE(callback);
    c.Kernel("DrvSetUserBindingCallback",{callback});
    REQUIRE(runtime.AnnounceHostedPads()==2);
    CHECK(runtime.AnnounceHostedPads()==2);
    CHECK(state.hosted_pad_port[0].load()==0);
    CHECK(state.hosted_pad_port[1].load()==1);
    const u32 data=c.Alloc(12), packet=c.Alloc(4), extra=c.Alloc(4), caps=c.Alloc(20);
    REQUIRE(c.Kernel("XInputdGetCapabilities",{0x10000001,caps,extra})==0);
    CHECK(c.Load8(caps)==1);
    CHECK(c.Load8(caps+1)==1);
    CHECK(c.Load32(extra)==0);
    REQUIRE(c.Kernel("XInputdReadState",{0x10000001,packet,data,extra})==0);
    CHECK(c.Load32(data)==0x00080000);
    const u32 previous=c.Load32(packet);
    REQUIRE(c.Kernel("XInputdReadState",{0x10000001,packet,data,extra})==0);
    CHECK(c.Load32(packet)==previous);
    REQUIRE(c.Kernel("XInputdReadState",{0x10000002,0,data,0})==0);
    CHECK(c.Load32(data)==0x10000000);
    c.Store32(data,0xdeadbeef);
    CHECK(c.Kernel("XInputdReadState",{0x10000001,data,data,extra})==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(data)==0xdeadbeef);
    CHECK(c.Kernel("XInputdGetCapabilities",{0x10000001,caps,caps+4})==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("XInputdReadState",{0x10000001,packet,0xfffffffc,extra})==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("XInputdGetDeviceStats",{0x10000001,1,data,extra})==rex::kernel::X_STATUS_NOT_SUPPORTED);
    CHECK(c.Load32(data)==0xdeadbeef);
    const u32 key=c.Alloc(8);
    c.Store64(key,0xdeadbeefcafebabeull);
    CHECK(c.Kernel("XInputdReadTextKeystroke",{0,key})==rex::kernel::X_ERROR_EMPTY);
    CHECK(c.Kernel("XInputdReadTextKeystroke",{1,key})==rex::kernel::X_ERROR_EMPTY);
    CHECK(c.Kernel("XInputdReadTextKeystroke",{3,key})==rex::kernel::X_ERROR_DEVICE_NOT_CONNECTED);
    CHECK(c.Kernel("XInputdReadTextKeystroke",{9,key})==rex::kernel::X_ERROR_INVALID_PARAMETER);
    CHECK(c.Kernel("XInputdReadTextKeystroke",{0,0xfffffffc})==rex::kernel::X_ERROR_INVALID_PARAMETER);
    CHECK(c.Load32(key)==0xdeadbeef);
    CHECK(c.Load32(key+4)==0xcafebabe);
    CHECK(c.Kernel("XInputdReadState",{0x10000003,packet,data,extra})==0xc000009d);
    g_fake[0].states[1] = Buttons(rex::hid::kPadDPadLeft);
    REQUIRE(c.Kernel("XInputdReadState",{0x10000001,packet,data,extra})==0);
    CHECK(c.Load32(data)==0x00040000);
    CHECK(c.Load32(packet)!=previous);
    g_fake[0].states[1] = Buttons(0);
    REQUIRE(c.Kernel("XInputdReadState",{0x10000001,packet,data,extra})==0);
    CHECK(c.Load32(data)==0);
    state.ResetHostedPadBindings();
    CHECK(runtime.AnnounceHostedPads()==0);
    CHECK(c.Kernel("XInputdReadState",{0x10000001,packet,data,extra})==0xc000009d);
  });
}

REX_TEST_CASE("metro_input_bridge: host text events preserve queue on bad guest output",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::test_input;
  g_fake = {};
  FakeProvider provider;
  g_fake[0].devices={MakePad(1,0)};
  g_fake[0].states[1]=Buttons(0);
  rex::test::KernelFixture fixture({}, {&provider}, {}, {}, "fake_a");
  auto& input=fixture.GetInput();
  REQUIRE(input.GetSettings().mnk_passthrough.Set(true));
  input.SetInputCaptured(true);
  StateOf(fixture.GetRuntime()).hosted_pad_input=&input;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& state=StateOf(c.GetRuntime());
    const u32 callback=state.GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext& ctx,u8* base) {base[ctx.r7.u32]=0; ctx.r3.u64=0;},0);
    REQUIRE(callback);
    c.Kernel("DrvSetUserBindingCallback",{callback});
    REQUIRE(c.GetRuntime().AnnounceHostedPads()==1);
    const u32 stamp=c.Alloc(16);
    auto load_stamp=[&] {return (u64{c.Load32(stamp+4)}<<32)|c.Load32(stamp+8);};
    c.Store32(stamp,0x12345678);c.Store64(stamp+4,0xDEADBEEFCAFEBABEull);
    c.Store32(stamp+12,0x87654321);
    REQUIRE(c.Kernel("HidGetLastInputTime",{stamp+4})==0);
    const auto before=load_stamp();
    REQUIRE(c.Kernel("XInputdGetLastTextInputTime",{0,stamp+4})==0);
    const auto text_before=load_stamp();
    CHECK(c.Kernel("HidGetLastInputTime",{0xfffffffc})==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("XInputdGetLastTextInputTime",{0,0xfffffffc})==rex::kernel::X_ERROR_INVALID_PARAMETER);
    CHECK(c.Kernel("XInputdGetLastTextInputTime",{4,stamp+4})==rex::kernel::X_ERROR_INVALID_PARAMETER);
    CHECK(c.Kernel("XInputdGetLastTextInputTime",{3,stamp+4})==rex::kernel::X_ERROR_DEVICE_NOT_CONNECTED);
    CHECK(load_stamp()==text_before);
    rex::InputEvent event{.type=rex::InputEvent::Type::kKeyDown,.key=rex::VirtualKey::kW};
    state.hosted_pad_input->OnInputEvent(event);
    REQUIRE(c.Kernel("HidGetLastInputTime",{stamp+4})==0);
    const auto after=load_stamp();
    CHECK(after>=before);
    CHECK(after>0);
    REQUIRE(c.Kernel("XInputdGetLastTextInputTime",{0,stamp+4})==0);
    CHECK(load_stamp()>=text_before);
    CHECK(load_stamp()==after);
    CHECK(c.Load32(stamp)==0x12345678);
    CHECK(c.Load32(stamp+12)==0x87654321);
    state.hosted_pad_input->SetInputCaptured(false);
    rex::InputEvent blocked{.type=rex::InputEvent::Type::kButtonDown,.button=rex::MouseButton::kLeft};
    state.hosted_pad_input->OnInputEvent(blocked);
    REQUIRE(c.Kernel("HidGetLastInputTime",{stamp+4})==0);
    CHECK(load_stamp()==after);
    state.hosted_pad_input->SetInputCaptured(true);
    const u32 out=c.Alloc(8);
    CHECK(c.Kernel("XInputdReadTextKeystroke",{0,0xfffffffc})==rex::kernel::X_ERROR_INVALID_PARAMETER);
    REQUIRE(c.Kernel("XInputdReadTextKeystroke",{0,out})==0);
    CHECK((c.Load32(out)>>16)!=0);
    CHECK(c.Load8(out+6)==0);
    CHECK((c.Load32(out+4)>>16 & 1)!=0);
    CHECK(c.Kernel("XInputdReadTextKeystroke",{0,out})==rex::kernel::X_ERROR_EMPTY);
    state.ResetHostedPadBindings();
  });
}


#include <rex/xam/input.h>
#include <atomic>

REX_TEST_CASE("metro_input_bridge: guest callback binding, packet transitions and isolated ports",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::test_input;
  g_fake = {};
  g_fake[0].devices = {MakePad(1, 0), MakePad(2, 1)};
  g_fake[0].states[1] = Buttons(rex::hid::kPadDPadRight);
  g_fake[0].states[2] = Buttons(rex::hid::kPadB);
  g_fake[0].states[1].left_trigger = 231;
  g_fake[0].states[1].thumb_lx = -2345;
  FakeProvider provider;
  rex::test::KernelFixture fixture({}, {&provider}, {}, {}, "fake_a");
  fixture.RunOnGuestThread([&](rex::test::Caller& c) {
    auto& state = StateOf(c.GetRuntime());
    state.hosted_pad_input = &fixture.GetInput();
    auto& memory = c.GetRuntime().GetGuestMemory();
    static std::atomic<unsigned> callbacks{0};
    callbacks.store(0);
    const u32 callback = state.GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext& ctx, u8* base) {
        // Test callback only. Mirror the retail callback ABI, not its implementation.
        const u32 context = ctx.r4.u32;
        if (ctx.r3.u32 != context || context < 0x10000001 ||
            context > 0x10000004 || ctx.r5.u32 != 0 || ctx.r6.u32 != 0 ||
            !ctx.r7.u32) {
          ctx.r3.u64 = 0xc000000d;
          return;
        }
        base[ctx.r7.u32] = static_cast<u8>(context - 0x10000001);
        ++callbacks;
        ctx.r3.u64 = 0;
      }, 0);
    REQUIRE(callback != 0);
    c.Kernel("DrvSetUserBindingCallback", {callback});
    REQUIRE(c.GetRuntime().AnnounceHostedPads() == 2);
    CHECK(callbacks.load() == 2);
    CHECK(state.hosted_pad_port[0].load() == 0);
    CHECK(state.hosted_pad_port[1].load() == 1);
    CHECK(c.GetRuntime().AnnounceHostedPads() == 2);
    CHECK(callbacks.load() == 2);
    const u32 data = c.Alloc(24), packet = c.Alloc(4), extra = c.Alloc(4);
    auto read = [&](u32 context) {
      return c.Kernel("XInputdReadState", {context, packet, data, extra});
    };
    REQUIRE(read(0x10000001) == 0);
    const auto first = memory.Load<rex::xam::X_INPUT_GAMEPAD>(data);
    REQUIRE(first);
    CHECK(first->buttons == rex::hid::kPadDPadRight);
    CHECK(first->left_trigger == 231);
    CHECK(first->thumb_lx == -2345);
    CHECK(c.Load32(extra) == 0);
    const auto packet0 = c.Load32(packet);
    REQUIRE(read(0x10000001) == 0);
    CHECK(c.Load32(packet) == packet0);
    g_fake[0].states[1] = Buttons(rex::hid::kPadDPadLeft);
    REQUIRE(read(0x10000001) == 0);
    CHECK(c.Load32(packet) == packet0 + 1);
    CHECK(c.Load8(data) == 0);
    CHECK(c.Load8(data+1) == rex::hid::kPadDPadLeft);
    REQUIRE(read(0x10000002) == 0);
    CHECK(c.Load8(data) == 0x20);
    CHECK(c.Load8(data+1) == 0);
    REQUIRE(c.Kernel("XInputdGetCapabilities", {0x10000002, data, extra}) == 0);
    const auto caps = memory.Load<rex::xam::X_INPUT_CAPABILITIES>(data);
    REQUIRE(caps);
    CHECK(caps->type == 1);
    CHECK(caps->sub_type == 1);
    CHECK(caps->gamepad.buttons == 0xfbff);
    c.Store32(data, 0xdeadbeef);
    c.Store32(packet, 0x11223344);
    c.Store32(extra, 0x55667788);
    CHECK(c.Kernel("XInputdReadState", {0x10000001, packet, data, data+4}) == 0xc0000005);
    CHECK(c.Load32(data) == 0xdeadbeef);
    CHECK(c.Load32(packet) == 0x11223344);
    CHECK(c.Load32(extra) == 0x55667788);
    CHECK(read(0x10000003) == 0xc000009d);
    CHECK(c.Load32(data) == 0xdeadbeef);
    g_fake[0].devices.pop_back();
    g_fake[0].states.erase(2);
    ++g_fake[0].revision;
    CHECK(read(0x10000002) == 0xc000009d);
    CHECK(c.Load32(data) == 0xdeadbeef);
    REQUIRE(read(0x10000001) == 0);
    CHECK(c.Load8(data+1) == rex::hid::kPadDPadLeft);
    state.ResetHostedPadBindings();
  });
  g_fake = {};
}


#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/types/thread.h>
#include <chrono>
#include <thread>
namespace {
std::atomic<u32> metro_guide_calls{0},metro_guide_context{0},metro_guide_bad{0};
void MetroGuideCallback(PPCContext& ctx,u8*) {
  auto* thread=rex::kernel::KernelThread::GetCallingThread();
  auto* body=thread?thread->GetGuestObject<rex::kernel::X_KTHREAD>():nullptr;
  if (!body || body->process_type!=rex::kernel::kXProcTypeSystem ||
      ctx.r4.u32!=0 || ctx.r5.u32!=0) ++metro_guide_bad;
  metro_guide_context.store(ctx.r3.u32);
  metro_guide_calls.fetch_add(1,std::memory_order_release);
}
}

REX_TEST_CASE("metro_input_bridge: Guide edges reach registered system callback exactly once",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::test_input;
  g_fake={};
  FakeProvider provider;
  g_fake[0].devices={MakePad(1,0),MakePad(2,1)};
  g_fake[0].states[1]=Buttons(0);
  g_fake[0].states[2]=Buttons(0);
  rex::test::KernelFixture fixture({}, {&provider}, {}, {}, "fake_a");
  REQUIRE(fixture.GetInput().GetSettings().guide_button.Set(true));
  fixture.GetInput().SetInputCaptured(true);
  StateOf(fixture.GetRuntime()).hosted_pad_input=&fixture.GetInput();
  metro_guide_calls=0;metro_guide_context=0;metro_guide_bad=0;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& runtime=c.GetRuntime();
    auto& state=StateOf(runtime);
    auto* dispatcher=state.GetFunctionDispatcher();
    const u32 binding=dispatcher->AllocateThunk(
      +[](PPCContext& ctx,u8* base) {
        base[ctx.r7.u32]=static_cast<u8>(ctx.r3.u32-0x10000001);
        ctx.r3.u64=0;
      },0);
    const u32 callback=dispatcher->AllocateThunk(&MetroGuideCallback,0);
    REQUIRE(binding);REQUIRE(callback);
    c.Kernel("DrvSetUserBindingCallback",{binding});
    REQUIRE(runtime.AnnounceHostedPads()==2);
    const u32 data=c.Alloc(16),packet=c.Alloc(4),extra=c.Alloc(4);
    auto read=[&](u32 user) {
      REQUIRE(c.Kernel("XInputdReadState",{0x10000001u+user,packet,data,extra})==0);
    };
    auto await=[&](u32 count) {
      const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(3);
      while (state.hosted_sysreq_delivered.load()<count && std::chrono::steady_clock::now()<until)
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
      return state.hosted_sysreq_delivered.load()==count;
    };
    read(0);read(1);
    c.Kernel("DrvSetSysReqCallback",{0xdeadbeec});
    CHECK(static_cast<u32>(state.hosted_sysreq_registration.load())==0);
    c.Kernel("DrvSetSysReqCallback",{callback});
    REQUIRE(static_cast<u32>(state.hosted_sysreq_registration.load())==callback);
    g_fake[0].states[1]=Buttons(0x0400);
    read(0);
    CHECK(c.Load32(data)==0x04000000);
    REQUIRE(await(1));
    CHECK(metro_guide_context.load()==0x10000001);
    for(unsigned i=0;i<16;++i)read(0);
    CHECK(metro_guide_calls.load()==1);
    g_fake[0].states[1]=Buttons(0x0408); // unrelated change while held
    read(0);
    CHECK(metro_guide_calls.load()==1);
    g_fake[0].states[2]=Buttons(0x0400);
    read(1);
    REQUIRE(await(2));
    CHECK(metro_guide_context.load()==0x10000002);
    g_fake[0].states[1]=Buttons(0);read(0);
    g_fake[0].states[1]=Buttons(0x0400);read(0);
    REQUIRE(await(3));
    CHECK(metro_guide_context.load()==0x10000001);
    c.Kernel("DrvSetSysReqCallback",{0});
    CHECK(static_cast<u32>(state.hosted_sysreq_registration.load())==0);
    g_fake[0].states[1]=Buttons(0);read(0);
    g_fake[0].states[1]=Buttons(0x0400);read(0);
    CHECK(metro_guide_calls.load()==3);
    c.Kernel("DrvSetSysReqCallback",{callback});
    read(0); // never replay the old held press after re-registration
    CHECK(metro_guide_calls.load()==3);
    g_fake[0].states[1]=Buttons(0);read(0);
    g_fake[0].states[1]=Buttons(0x0400);read(0);
    REQUIRE(await(4));
    CHECK(metro_guide_bad.load()==0);
    CHECK(metro_guide_calls.load()==4);
    state.ResetHostedPadBindings();
    CHECK(static_cast<u32>(state.hosted_sysreq_registration.load())==0);
  });
  g_fake={};
}


// Content storage registration has no synthetic producer. A callback must
// remain uncalled until a real supported provider can publish its ABI.
REX_TEST_CASE("metro_input_bridge: storage callback registration belongs to title lifetime",
              "[kernel][input][metro_input_bridge]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& state=StateOf(c.GetRuntime());
    static std::atomic<u32> invocations{0};
    invocations=0;
    const u32 callback=state.GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext&,u8*) { ++invocations; },0);
    REQUIRE(callback);
    CHECK(state.hosted_content_storage_callback.load()==0);
    CHECK(c.Kernel("DrvSetContentStorageCallback",{callback})==0);
    CHECK(state.hosted_content_storage_callback.load()==callback);
    CHECK(c.Kernel("DrvSetContentStorageCallback",{0xdeadbeec})==
          rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(state.hosted_content_storage_callback.load()==callback);
    CHECK(invocations.load()==0);
    CHECK(c.Kernel("DrvSetContentStorageCallback",{0})==0);
    CHECK(state.hosted_content_storage_callback.load()==0);
    CHECK(c.Kernel("DrvSetContentStorageCallback",{callback})==0);
    state.ResetHostedPadBindings();
    CHECK(state.hosted_content_storage_callback.load()==0);
    CHECK(invocations.load()==0);
  });
}

REX_TEST_CASE("metro_input_bridge: real controller transitions update HID but not text activity",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::test_input;
  g_fake={};
  FakeProvider provider;
  g_fake[0].devices={MakePad(1,0)};
  g_fake[0].states[1]=Buttons(0);
  rex::test::KernelFixture fixture({}, {&provider}, {}, {}, "fake_a");
  auto& input=fixture.GetInput();
  input.SetInputCaptured(true);
  StateOf(fixture.GetRuntime()).hosted_pad_input=&input;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    auto& state=StateOf(c.GetRuntime());
    const u32 binding=state.GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext& ctx,u8* base){base[ctx.r7.u32]=0;ctx.r3.u64=0;},0);
    REQUIRE(binding);
    c.Kernel("DrvSetUserBindingCallback",{binding});
    REQUIRE(c.GetRuntime().AnnounceHostedPads()==1);
    const u32 data=c.Alloc(16),packet=c.Alloc(4),stamp=c.Alloc(8);
    auto read=[&] { REQUIRE(c.Kernel("XInputdReadState",{0x10000001,packet,data,0})==0); };
    auto hid=[&] {
      REQUIRE(c.Kernel("HidGetLastInputTime",{stamp})==0);
      return (u64{c.Load32(stamp)}<<32)|c.Load32(stamp+4);
    };
    auto text=[&] {
      REQUIRE(c.Kernel("XInputdGetLastTextInputTime",{0,stamp})==0);
      return (u64{c.Load32(stamp)}<<32)|c.Load32(stamp+4);
    };
    read();
    const auto baseline=hid(),text_before=text();
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    g_fake[0].states[1]=Buttons(rex::hid::kPadDPadRight);
    read();
    const auto pressed=hid();
    CHECK(pressed>baseline);
    CHECK(text()==text_before);
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    for(unsigned i=0;i<8;++i)read();
    CHECK(hid()==pressed);
    g_fake[0].states[1]=Buttons(0);
    read();
    CHECK(hid()>pressed);
    CHECK(text()==text_before);
    state.ResetHostedPadBindings();
  });
  g_fake={};
}

#include "hid/input_internal.h"
REX_TEST_CASE("metro_input_bridge: keystroke release and new presses take precedence over repeats",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::hid;
  detail::KeystrokeSynth synth;
  PadState pad{};
  pad.buttons=kPadA;
  auto key=synth.Next(pad,100);
  REQUIRE(key);CHECK(key->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadA));
  CHECK(key->flags==rex::hid::detail::kKeystrokeKeyDown);
  CHECK_FALSE(synth.Next(pad,499));
  key=synth.Next(pad,500);
  REQUIRE(key);CHECK(key->flags==(rex::hid::detail::kKeystrokeKeyDown|rex::hid::detail::kKeystrokeRepeat));
  pad.buttons=0; // A released after the next repeat became due.
  key=synth.Next(pad,1000);
  REQUIRE(key);CHECK(key->flags==rex::hid::detail::kKeystrokeKeyUp);
  CHECK_FALSE(synth.Next(pad,1100));
  pad.buttons=kPadA;
  REQUIRE(synth.Next(pad,1200));
  pad.buttons=kPadA|kPadB;
  key=synth.Next(pad,1800);
  REQUIRE(key);CHECK(key->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadB));
  CHECK(key->flags==rex::hid::detail::kKeystrokeKeyDown);
  pad.buttons=kPadB; // unrelated release does not cancel B's repeat.
  key=synth.Next(pad,2200);
  REQUIRE(key);CHECK(key->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadA));
  CHECK(key->flags==rex::hid::detail::kKeystrokeKeyUp);
  key=synth.Next(pad,2201);
  REQUIRE(key);CHECK(key->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadB));
  CHECK(key->flags==(rex::hid::detail::kKeystrokeKeyDown|rex::hid::detail::kKeystrokeRepeat));
}
REX_TEST_CASE("metro_input_bridge: keystroke repeat timing survives guest clock rollover",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::hid;
  detail::KeystrokeSynth synth;
  PadState pad{};pad.buttons=kPadA;
  constexpr u32 start=0xffffff00u;
  REQUIRE(synth.Next(pad,start));
  CHECK_FALSE(synth.Next(pad,start+399u));
  auto key=synth.Next(pad,start+400u);
  REQUIRE(key);CHECK(key->flags==(rex::hid::detail::kKeystrokeKeyDown|rex::hid::detail::kKeystrokeRepeat));
  CHECK_FALSE(synth.Next(pad,start+499u));
  key=synth.Next(pad,start+500u);
  REQUIRE(key);CHECK(key->flags==(rex::hid::detail::kKeystrokeKeyDown|rex::hid::detail::kKeystrokeRepeat));
  pad.buttons=0;
  key=synth.Next(pad,start+900u);
  REQUIRE(key);CHECK(key->flags==rex::hid::detail::kKeystrokeKeyUp);
  CHECK_FALSE(synth.Next(pad,start+1000u));
}
REX_TEST_CASE("metro_input_bridge: a press observed between keystroke reads is not lost",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::hid;
  detail::KeystrokeSynth synth;
  PadState pad{};
  pad.buttons=kPadStart;
  synth.Observe(pad,100);  // a state read sees Start held
  pad.buttons=0;           // released before any keystroke read
  auto key=synth.Next(pad,120);
  REQUIRE(key);CHECK(key->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadStart));
  CHECK(key->flags==rex::hid::detail::kKeystrokeKeyDown);
  key=synth.Next(pad,121);
  REQUIRE(key);CHECK(key->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadStart));
  CHECK(key->flags==rex::hid::detail::kKeystrokeKeyUp);
  CHECK_FALSE(synth.Next(pad,1000));  // no repeat for a released key
}
REX_TEST_CASE("metro_input_bridge: the keystroke queue keeps the newest transitions",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::hid;
  detail::KeystrokeSynth synth;
  PadState pad{};
  // 20 taps of A queue 40 transitions; only the newest 16 remain, oldest first.
  for (u32 i=0;i<20;++i) {
    pad.buttons=kPadA;synth.Observe(pad,i*10);
    pad.buttons=0;synth.Observe(pad,i*10+5);
  }
  size_t count=0;u16 first_flags=0;
  while (auto key=synth.Next(pad,1000)) {
    if (!count) first_flags=key->flags;
    ++count;
  }
  CHECK(count==rex::hid::detail::KeystrokeSynth::kMaxQueued);
  CHECK(first_flags==rex::hid::detail::kKeystrokeKeyDown);
}
REX_TEST_CASE("metro_input_bridge: a state read feeds the keystroke queue",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::test_input;
  using namespace rex::hid;
  Run("fake_a",[](IInputSystem& input) {
    g_fake[0].devices={MakePad(2,1)};
    g_fake[0].states[2]=Buttons(kPadStart);
    REQUIRE(input.GetState(1));      // the guest samples Start held
    g_fake[0].states[2]=Buttons(0);  // and the button is released
    auto stroke=input.GetKeystroke(1,KeystrokeSource::kPad);
    REQUIRE(stroke);
    CHECK(stroke->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadStart));
    CHECK(stroke->flags==rex::hid::detail::kKeystrokeKeyDown);
    stroke=input.GetKeystroke(1,KeystrokeSource::kPad);
    REQUIRE(stroke);CHECK(stroke->flags==rex::hid::detail::kKeystrokeKeyUp);
  });
  g_fake={};
}
REX_TEST_CASE("metro_input_bridge: reconnecting a controller starts a fresh keystroke state",
              "[kernel][input][metro_input_bridge]") {
  using namespace rex::test_input;
  using namespace rex::hid;
  Run("fake_a",[](IInputSystem& input) {
    g_fake[0].devices={MakePad(2,1)};
    g_fake[0].states[2]=Buttons(kPadA);
    auto stroke=input.GetKeystroke(1,KeystrokeSource::kPad);
    REQUIRE(stroke);CHECK(stroke->flags==rex::hid::detail::kKeystrokeKeyDown);
    const auto before=input.GetState(1);
    REQUIRE(before);
    g_fake[0].devices.clear();
    g_fake[0].states.clear();
    ++g_fake[0].revision;
    CHECK_FALSE(input.GetState(1));
    CHECK_FALSE(input.GetLastTextActivity100ns(1));
    CHECK_FALSE(input.GetKeystroke(1,KeystrokeSource::kPad));
    g_fake[0].devices={MakePad(2,1)};
    g_fake[0].states[2]=Buttons(kPadA);
    ++g_fake[0].revision;
    stroke=input.GetKeystroke(1,KeystrokeSource::kPad);
    REQUIRE(stroke);CHECK(stroke->flags==rex::hid::detail::kKeystrokeKeyDown);
    CHECK(stroke->virtual_key==static_cast<u16>(rex::VirtualKey::kXInputPadA));
    const auto after=input.GetState(1);
    REQUIRE(after);CHECK(after->packet>=before->packet);
  });
}


#include "kernel_fixture.h"
#include "kernel/title_state.h"
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/types/thread.h>
#include <rex/kernel/heap.h>
#include <rex/kernel/title_runtime.h>

REX_TEST_CASE("metro_system_attach: DLL entry receives real system process and isolated TLS",
              "[kernel][metro_system_attach]") {
  rex::test::KernelFixture fixture;
  // A tool-mode title has no TLS header. Configure a real title TLS slot
  // layout before creating the test caller, just like the SDK TLS suite.
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& state=StateOf(c.GetRuntime());
    auto* process=state.GetAddressSpace()->TranslateVirtual<rex::kernel::X_KPROCESS*>(state.GetTitleProcess());
    process->tls_slot_size=128;
    process->tls_slot_bitmap[0]=0xffffffffu;
  });
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& runtime=c.GetRuntime();
    auto& state=StateOf(runtime);
    auto* caller=rex::kernel::KernelThread::GetCallingThread();
    const u32 caller_process=caller->GetGuestObject<rex::kernel::X_KTHREAD>()->process;
    REQUIRE(caller_process==state.GetTitleProcess());
    REQUIRE(c.Kernel("KeGetCurrentProcessType")==rex::kernel::kXProcTypeUser);
    const u32 slot=c.Kernel("KeTlsAlloc");
    REQUIRE(slot!=0xffffffff);
    REQUIRE(c.Kernel("KeTlsSetValue",{slot,0x12345678})!=0);
    const u32 output=c.Alloc(16);
    const u32 callback=state.GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext& ctx,u8* base) {
        auto* current=rex::kernel::KernelThread::GetCallingThread();
        auto& runtime=current->GetRuntime();
        rex::test::Caller worker(ctx,base,runtime);
        const u32 out=ctx.r3.u32;
        if (ctx.r4.u32!=1 || ctx.r5.u32!=0) {ctx.r3.u64=0; return;}
        worker.Store32(out,worker.Kernel("KeGetCurrentProcessType"));
        worker.Store32(out+4,current->GetGuestObject<rex::kernel::X_KTHREAD>()->process);
        const u32 tls=worker.Kernel("KeTlsAlloc");
        worker.Store32(out+8,tls);
        if (tls!=0xffffffff) {
          worker.Store32(out+12,worker.Kernel("KeTlsGetValue",{tls}));
          worker.Kernel("KeTlsFree",{tls});
        }
        ctx.r3.u64=0x1234;
      },0);
    REQUIRE(callback);
    auto result=runtime.AttachHostedSystemModule(callback,output);
    REQUIRE(result);
    CHECK(result->entry_result==0x1234);
    CHECK(result->bound_pads==0);
    CHECK(c.Load32(output)==rex::kernel::kXProcTypeSystem);
    CHECK(c.Load32(output+4)==state.GetSystemProcess());
    CHECK(c.Load32(output+4)!=caller_process);
    CHECK(c.Load32(output+8)==slot);
    CHECK(c.Load32(output+12)==0);
    CHECK(c.Kernel("KeGetCurrentProcessType")==rex::kernel::kXProcTypeUser);
    CHECK(c.Kernel("KeTlsGetValue",{slot})==0x12345678);
    CHECK_FALSE(runtime.AttachHostedSystemModule(0xdeadbeec,output));
    CHECK_FALSE(runtime.AttachHostedSystemModule(callback,0));
    c.Kernel("KeTlsFree",{slot});
  });
}

REX_TEST_CASE("metro_system_attach: actual zero return remains a failed DLL attach",
              "[kernel][metro_system_attach]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& runtime=c.GetRuntime();
    auto* dispatcher=StateOf(runtime).GetFunctionDispatcher();
    const u32 callback=dispatcher->AllocateThunk(
      +[](PPCContext& ctx,u8*) {ctx.r3.u64=0;},0);
    REQUIRE(callback);
    auto result=runtime.AttachHostedSystemModule(callback,1);
    REQUIRE(result);
    CHECK(result->entry_result==0);
    CHECK(result->bound_pads==0);
  });
}

#include <rex/kernel/object/object_table.h>
#include <rex/kernel/thread_registry.h>
#include <chrono>
#include <thread>

REX_TEST_CASE("metro_system_attach: pointer-returning system thread owns a reference not a hidden handle",
              "[kernel][metro_system_attach]") {
  using namespace rex::kernel;
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& table=c.GetRuntime().GetObjectTable();
    const u32 out=c.Alloc(4), id=c.Alloc(4), seen=c.Alloc(8), handle_out=c.Alloc(4);
    const u32 context=rex::test::Caller::RegisterBody([seen](rex::test::Caller& worker) {
      worker.Store32(seen,worker.Kernel("KeGetCurrentProcessType"));
      worker.Store32(seen+4,0x1234abcd);
    });
    REQUIRE(c.Kernel("ExCreateThread",{out,0,id,0,rex::test::Caller::start_thunk,
                                     context,0x040000a3})==0);
    const u32 pointer=c.Load32(out), thread_id=c.Load32(id);
    REQUIRE(pointer!=0);
    REQUIRE(thread_id!=0);
    REQUIRE(table.GetByAddress(pointer));
    CHECK(c.Kernel("NtClose",{pointer})==X_STATUS_INVALID_HANDLE);
    REQUIRE(c.Kernel("ObOpenObjectByPointer",{pointer,handle_out})==0);
    const u32 handle=c.Load32(handle_out);
    REQUIRE(c.Kernel("KeResumeThread",{pointer})==0);
    REQUIRE(c.Kernel("NtWaitForSingleObjectEx",{handle,1,0,c.AllocQuad(-50000000)})==0);
    CHECK(c.Load32(seen)==kXProcTypeSystem);
    CHECK(c.Load32(seen+4)==0x1234abcd);
    REQUIRE(c.Kernel("NtClose",{handle})==0);
    REQUIRE(table.GetByAddress(pointer));
    c.Kernel("ObDereferenceObject",{pointer});
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while (table.GetByAddress(pointer) && std::chrono::steady_clock::now()<deadline)
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    CHECK_FALSE(table.GetByAddress(pointer));
  });
}

REX_TEST_CASE("metro_system_attach: invalid thread output is rejected before starting guest code",
              "[kernel][metro_system_attach]") {
  using namespace rex::kernel;
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const u32 out=c.Alloc(8);
    c.Store32(out,0xdeadbeef);
    const auto context=rex::test::Caller::RegisterBody([](rex::test::Caller&) {});
    CHECK(c.Kernel("ExCreateThread",{0x7f100000,0,out,0,rex::test::Caller::start_thunk,
                                    context,0x80})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ExCreateThread",{out,0,0x7f100000,0,rex::test::Caller::start_thunk,
                                    context,0x80})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ExCreateThread",{out,0,out+2,0,rex::test::Caller::start_thunk,
                                    context,0x80})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(out)==0xdeadbeef);
  });
}

#include <rex/kernel/types/io.h>

REX_TEST_CASE("metro_system_attach: current-thread pseudo handle survives closure of the creation handle",
              "[kernel][metro_system_attach]") {
  using namespace rex::kernel;
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const u32 out=c.Alloc(4), observed=c.Alloc(16), event_out=c.Alloc(4), wait_handle=c.Alloc(4);
    const u32 context=rex::test::Caller::RegisterBody([observed](rex::test::Caller& worker) {
      const u32 dup=worker.Alloc(4), object=worker.Alloc(4);
      auto* self=KernelThread::GetCallingThread();
      worker.Store32(observed,self->GetGuestObject());
      worker.Store32(observed+4,worker.Kernel("NtDuplicateObject",{0xfffffffe,dup,0}));
      if (worker.Load32(observed+4)==0) {
        worker.Store32(observed+8,worker.Kernel("ObReferenceObjectByHandle",{worker.Load32(dup),0,object}));
        worker.Store32(observed+12,worker.Load32(object));
        if (worker.Load32(object)) worker.Kernel("ObDereferenceObject",{worker.Load32(object)});
        worker.Kernel("NtClose",{worker.Load32(dup)});
      }
      CHECK(worker.Kernel("NtClose",{0xfffffffe})==X_STATUS_INVALID_HANDLE);
    });
    REQUIRE(c.Kernel("ExCreateThread",{out,0,0,0,rex::test::Caller::start_thunk,context,0x83})==0);
    const u32 pointer=c.Load32(out);
    REQUIRE(pointer);
    // Reuse a handle slot while the new system thread is still suspended.
    REQUIRE(c.Kernel("NtCreateEvent",{event_out,0,0,0})==0);
    REQUIRE(c.Kernel("ObOpenObjectByPointer",{pointer,wait_handle})==0);
    REQUIRE(c.Kernel("KeResumeThread",{pointer})==0);
    REQUIRE(c.Kernel("NtWaitForSingleObjectEx",{c.Load32(wait_handle),1,0,c.AllocQuad(-50000000)})==0);
    CHECK(c.Load32(observed)==pointer);
    CHECK(c.Load32(observed+4)==0);
    CHECK(c.Load32(observed+8)==0);
    CHECK(c.Load32(observed+12)==pointer);
    CHECK(c.Kernel("NtClose",{c.Load32(event_out)+1})==X_STATUS_INVALID_HANDLE);
    CHECK(c.Kernel("NtClose",{c.Load32(event_out)})==0);
    CHECK(c.Kernel("NtClose",{c.Load32(wait_handle)})==0);
    c.Kernel("ObDereferenceObject",{pointer});
  });
}

REX_TEST_CASE("metro_system_attach: overlapped APC targets original pointer-owned thread",
              "[kernel][metro_system_attach]") {
  using namespace rex::kernel;
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const u32 out=c.Alloc(4), seen=c.Alloc(16), wait_handle=c.Alloc(4), event_out=c.Alloc(4);
    const u32 overlapped=c.Alloc(sizeof(XOVERLAPPED)+4);
    c.Store32(overlapped+sizeof(XOVERLAPPED),seen);
    const u32 routine=StateOf(c.GetRuntime()).GetFunctionDispatcher()->AllocateThunk(
      +[](PPCContext& ctx,u8* base) {
        auto* self=KernelThread::GetCallingThread();
        rex::test::Caller worker(ctx,base,self->GetRuntime());
        const u32 block=ctx.r5.u32;
        const u32 output=worker.Load32(block+sizeof(XOVERLAPPED));
        worker.Store32(output,ctx.r3.u32);
        worker.Store32(output+4,ctx.r4.u32);
        worker.Store32(output+8,self->GetGuestObject());
        worker.Store32(output+12,1);
      },0);
    REQUIRE(routine);
    c.Store32(overlapped+offsetof(XOVERLAPPED,completion_routine),routine);
    const u32 context=rex::test::Caller::RegisterBody([overlapped,seen](rex::test::Caller& worker) {
      StateOf(worker.GetRuntime()).GetOverlappedDispatcher().CompleteDeferred(
        overlapped,[] { return CompletionOptions{.result=0,.length=73}; });
      const u32 delay=worker.AllocQuad(-1000000);
      for (int i=0;i<30 && !worker.Load32(seen+12);++i)
        worker.Kernel("KeDelayExecutionThread",{1,1,delay});
    });
    REQUIRE(c.Kernel("ExCreateThread",{out,0,0,0,rex::test::Caller::start_thunk,context,0x83})==0);
    const u32 pointer=c.Load32(out);
    REQUIRE(pointer);
    REQUIRE(c.Kernel("NtCreateEvent",{event_out,0,0,0})==0);
    REQUIRE(c.Kernel("ObOpenObjectByPointer",{pointer,wait_handle})==0);
    REQUIRE(c.Kernel("KeResumeThread",{pointer})==0);
    REQUIRE(c.Kernel("NtWaitForSingleObjectEx",{c.Load32(wait_handle),1,0,c.AllocQuad(-50000000)})==0);
    CHECK(c.Load32(seen)==0);
    CHECK(c.Load32(seen+4)==73);
    CHECK(c.Load32(seen+8)==pointer);
    CHECK(c.Load32(seen+12)==1);
    CHECK(c.Load32(overlapped+offsetof(XOVERLAPPED,length))==73);
    c.Kernel("NtClose",{c.Load32(event_out)});
    c.Kernel("NtClose",{c.Load32(wait_handle)});
    c.Kernel("ObDereferenceObject",{pointer});
  });
}


REX_TEST_CASE("metro_system_attach: absent original XAM flag leaf cannot map guest kernel data",
              "[kernel][metro_system_attach]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& runtime=c.GetRuntime();
    CHECK_FALSE(runtime.PrepareHostedXamHeapFlag());
    CHECK_FALSE(runtime.GetGuestMemory().GetReadOnlySpan(0x8E03860A,2));
  });
}


#include "kernel_fixture.h"
#include <rex/kernel/types/status.h>
REX_TEST_CASE("metro_startup_status: absent ETX producer cannot create a fake successful registration",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const u32 descriptor=c.Alloc(32), schema=c.Alloc(64), registration=c.Alloc(64);
    for (u32 i=0;i<64;i+=4)c.Store32(registration+i,0x12340000u+i);
    const u32 status=c.Kernel("EtxProducerRegister",{descriptor,schema,9,0,64,registration});
    CHECK(status==rex::kernel::X_STATUS_NOT_SUPPORTED);
    CHECK((status&0x80000000u)!=0);
    for (u32 i=0;i<64;i+=4)CHECK(c.Load32(registration+i)==0x12340000u+i);
    CHECK(c.Kernel("EtxProducerRegister",{0,0,0,0,0,0})==rex::kernel::X_STATUS_NOT_SUPPORTED);
  });
}

REX_TEST_CASE("metro_startup_status: unavailable raw dump and empty recorded hardware-error state",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    const u32 output=c.Alloc(64);
    for (u32 i=0;i<64;i+=4)c.Store32(output+i,0x5A5A0000u+i);
    CHECK(c.Kernel("DumpGetRawDumpInfo",{output,1})==0);
    CHECK(c.Kernel("DumpGetRawDumpInfo",{0,0})==0);
    for (u32 i=0;i<64;i+=4)CHECK(c.Load32(output+i)==0x5A5A0000u+i);
    // The original call consumes no parameters; the result must not
    // inherit whatever was left in r3 by the previous call.
    CHECK(c.Kernel("HalGetNotedArgonErrors",{0xFFFFFFFFu})==0);
    CHECK(c.Kernel("HalGetNotedArgonErrors",{7})==0);
  });
}

REX_TEST_CASE("metro_startup_status: unsupported custom object exports preserve outputs",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 descriptor=c.Alloc(28), object=c.Alloc(48), out=c.Alloc(4);
    c.Store32(out,0xbebebebe);
    CHECK(c.Kernel("ObCreateObject",{descriptor,0,48,out})==X_STATUS_NOT_SUPPORTED);
    CHECK(c.Load32(out)==0xbebebebe);
    CHECK(c.Kernel("ObInsertObject",{object,0,0,out})==X_STATUS_INVALID_HANDLE);
    CHECK(c.Load32(out)==0xbebebebe);
    CHECK(c.Kernel("ObOpenObjectByPointer",{object,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ObLookupThreadByThreadId",{0,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ObReferenceObjectByHandle",{0,0,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
  });
}


REX_TEST_CASE("metro_startup_status: original counted object names and missing devices",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(4), event_out=c.Alloc(4);
    const u32 attrs=c.AllocAttributes("MetroObjectName");
    const u32 name=c.Load32(attrs+4);
    REQUIRE(c.Kernel("NtCreateEvent",{event_out,attrs,0,0})==0);
    const u32 handle=c.Load32(event_out);
    const u32 expected=c.Alloc(4);
    REQUIRE(c.Kernel("ObReferenceObjectByHandle",{handle,0,expected})==0);
    REQUIRE(c.Kernel("ObReferenceObjectByName",{name,64,0,0,out})==0);
    CHECK(c.Load32(out)==c.Load32(expected));
    const u32 data=c.Alloc(16), returned=c.Alloc(4);
    c.Store32(data,0x11223344); c.Store32(returned,0x55667788);
    CHECK(c.Kernel("IoSynchronousDeviceIoControlRequest",{0x2d001c,c.Load32(out),0,0,data,16,returned,0})==X_STATUS_NOT_SUPPORTED);
    CHECK(c.Load32(data)==0x11223344);
    CHECK(c.Load32(returned)==0x55667788);
    CHECK(c.Kernel("ObDereferenceObject",{c.Load32(out)})==0);
    CHECK(c.Kernel("ObDereferenceObject",{c.Load32(expected)})==0);
    CHECK(c.Kernel("NtClose",{handle})==0);
    const u32 missing=c.Load32(c.AllocAttributes("\\Device\\HdDvdRom")+4);
    c.Store32(out,0xbebebebe);
    CHECK(c.Kernel("ObReferenceObjectByName",{missing,64,0,0,out})==X_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(c.Load32(out)==0xbebebebe);
    CHECK(c.Kernel("ObReferenceObjectByName",{0xfffffffc,64,0,0,out})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ObReferenceObjectByName",{missing,64,0,0,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(out)==0xbebebebe);
    const u32 malformed=c.Alloc(8);
    c.Store32(malformed,0x00080004);
    c.Store32(malformed+4,c.AllocString("abcdefgh"));
    CHECK(c.Kernel("ObReferenceObjectByName",{malformed,64,0,0,out})==X_STATUS_OBJECT_NAME_INVALID);
    c.Store32(malformed,0x00040004);
    c.Store32(malformed+4,0xfffffffc);
    CHECK(c.Kernel("ObReferenceObjectByName",{malformed,64,0,0,out})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(out)==0xbebebebe);
    CHECK(c.Kernel("IoSynchronousDeviceIoControlRequest",{0x2d001c,0,0,0,data,16,returned,0})==X_STATUS_INVALID_HANDLE);
    CHECK(c.Kernel("IoSynchronousDeviceIoControlRequest",{0x2d001c,0xbebebebe,0,0,data,16,returned,0})==X_STATUS_INVALID_HANDLE);
    CHECK(c.Load32(data)==0x11223344);
    CHECK(c.Load32(returned)==0x55667788);
  });
}

#include <atomic>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/title_runtime.h>
#include "kernel/test_access.h"
namespace {
std::atomic<u32> metro_allocs{0}, metro_deletes{0}, metro_frees{0}, metro_size{0}, metro_tag{0}, metro_value{0};
void MetroObjectAllocate(PPCContext& ctx,u8* base) {
  rex::test::Caller c(ctx,base,rex::kernel::KernelThread::GetCallingThread()->GetRuntime());
  ++metro_allocs; metro_size=ctx.r3.u32; metro_tag=ctx.r4.u32;
  ctx.r3.u64=c.Kernel("ExAllocatePoolTypeWithTag",{ctx.r3.u32,ctx.r4.u32,ctx.r5.u32});
}
void MetroObjectDelete(PPCContext& ctx,u8* base) {
  rex::test::Caller c(ctx,base,rex::kernel::KernelThread::GetCallingThread()->GetRuntime());
  ++metro_deletes; metro_value=c.Load32(ctx.r3.u32);
}
void MetroObjectFree(PPCContext& ctx,u8* base) {
  rex::test::Caller c(ctx,base,rex::kernel::KernelThread::GetCallingThread()->GetRuntime());
  ++metro_frees; c.Kernel("ExFreePool",{ctx.r3.u32});
}
}
REX_TEST_CASE("metro_startup_status: custom guest object callbacks and ownership",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    metro_allocs=0; metro_deletes=0; metro_frees=0;
    auto& dispatch=GetFunctionDispatcher(c.GetRuntime());
    const u32 alloc=dispatch.AllocateThunk(&MetroObjectAllocate,0);
    const u32 release=dispatch.AllocateThunk(&MetroObjectFree,0);
    const u32 cleanup=dispatch.AllocateThunk(&MetroObjectDelete,0);
    REQUIRE(alloc); REQUIRE(release); REQUIRE(cleanup);
    const u32 type=c.Alloc(28), other=c.Alloc(28), out=c.Alloc(4), h=c.Alloc(4), dup=c.Alloc(4);
    c.Store32(type,alloc); c.Store32(type+4,release); c.Store32(type+12,cleanup);
    c.Store32(type+20,12); c.Store32(type+24,0x66746f4e);
    CHECK(c.Kernel("ObCreateObject",{type,0,48,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(metro_allocs.load()==0);
    REQUIRE(c.Kernel("ObCreateObject",{type,0,48,out})==0);
    const u32 body=c.Load32(out);
    REQUIRE(body); CHECK(metro_allocs.load()==1);
    CHECK(metro_size.load()==64); CHECK(metro_tag.load()==0x66746f4e);
    CHECK(c.Load32(body-16)==1); CHECK(c.Load32(body-12)==0); CHECK(c.Load32(body-8)==type);
    for(u32 i=0;i<48;i+=4)CHECK(c.Load32(body+i)==0);
    c.Store32(body,0x10203040); c.Store32(h,0xbebebebe);
    CHECK(c.Kernel("ObInsertObject",{body,0,0,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ObInsertObject",{body,0,1,h})==X_STATUS_NOT_SUPPORTED);
    CHECK(c.Load32(h)==0xbebebebe);
    REQUIRE(c.Kernel("ObInsertObject",{body,0,0,h})==0);
    const u32 handle=c.Load32(h);
    CHECK(c.Load32(body-16)==1); CHECK(c.Load32(body-12)==1);
    CHECK(c.Kernel("ObInsertObject",{body,0,0,dup})==X_STATUS_INVALID_HANDLE);
    CHECK(c.Kernel("ObReferenceObjectByHandle",{handle,other,out})==X_STATUS_OBJECT_TYPE_MISMATCH);
    REQUIRE(c.Kernel("ObReferenceObjectByHandle",{handle,type,out})==0);
    CHECK(c.Load32(out)==body); CHECK(c.Load32(body-16)==2);
    REQUIRE(c.Kernel("NtDuplicateObject",{handle,dup,0})==0);
    CHECK(c.Load32(body-16)==3); CHECK(c.Load32(body-12)==2);
    CHECK(c.Kernel("NtClose",{handle})==0);
    CHECK(c.Kernel("NtClose",{c.Load32(dup)})==0);
    CHECK(c.Load32(body-16)==1); CHECK(c.Load32(body-12)==0);
    CHECK(metro_deletes.load()==0); CHECK(metro_frees.load()==0);
    CHECK(c.Kernel("ObDereferenceObject",{body})==0);
    CHECK(metro_deletes.load()==1); CHECK(metro_frees.load()==1);
    CHECK(metro_value.load()==0x10203040);
    CHECK(!c.GetRuntime().GetObjectTable().GetByAddress(body));
    REQUIRE(c.Kernel("ObCreateObject",{type,0,4,out})==0);
    const u32 uninserted=c.Load32(out);
    c.Store32(uninserted,0xaabbccdd);
    CHECK(c.Kernel("ObDereferenceObject",{uninserted})==0);
    CHECK(metro_allocs.load()==2); CHECK(metro_deletes.load()==2); CHECK(metro_frees.load()==2);
    CHECK(metro_value.load()==0xaabbccdd);
  });
}

namespace {
std::atomic<u32> metro_closes{0}, metro_close_first{0}, metro_close_last{0}, metro_close_body{0};
void MetroObjectClose(PPCContext& ctx,u8* base) {
  rex::test::Caller c(ctx,base,rex::kernel::KernelThread::GetCallingThread()->GetRuntime());
  const u32 body=ctx.r3.u32, count=ctx.r4.u32;
  ++metro_closes;
  if (count==2) metro_close_first=c.Load32(body-12);
  if (count==1) {
    metro_close_last=c.Load32(body-12);
    metro_close_body=body;
    // The original 816F1200 callback takes a pointer reference on close.
    c.Kernel("ObReferenceObject",{body});
  }
}
}
REX_TEST_CASE("metro_startup_status: close callback may reference object during final handle closure",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    metro_allocs=0; metro_deletes=0; metro_frees=0; metro_closes=0;
    metro_close_first=99; metro_close_last=99; metro_close_body=0;
    auto& dispatch=GetFunctionDispatcher(c.GetRuntime());
    const u32 alloc=dispatch.AllocateThunk(&MetroObjectAllocate,0);
    const u32 release=dispatch.AllocateThunk(&MetroObjectFree,0);
    const u32 cleanup=dispatch.AllocateThunk(&MetroObjectDelete,0);
    const u32 close=dispatch.AllocateThunk(&MetroObjectClose,0);
    REQUIRE(alloc); REQUIRE(release); REQUIRE(cleanup); REQUIRE(close);
    const u32 type=c.Alloc(28), out=c.Alloc(4), h=c.Alloc(4), dup=c.Alloc(4);
    c.Store32(type,alloc); c.Store32(type+4,release); c.Store32(type+8,close);
    c.Store32(type+12,cleanup); c.Store32(type+24,0x66746f4e);
    REQUIRE(c.Kernel("ObCreateObject",{type,0,48,out})==0);
    const u32 body=c.Load32(out); c.Store32(body,0x12345678);
    REQUIRE(c.Kernel("ObInsertObject",{body,0,0,h})==0);
    REQUIRE(c.Kernel("NtDuplicateObject",{c.Load32(h),dup,0})==0);
    CHECK(c.Kernel("NtClose",{c.Load32(h)})==0);
    CHECK(metro_closes.load()==1); CHECK(metro_close_first.load()==1);
    CHECK(c.Load32(body-16)==1);
    CHECK(c.Kernel("NtClose",{c.Load32(dup)})==0);
    CHECK(metro_closes.load()==2); CHECK(metro_close_last.load()==0);
    CHECK(metro_close_body.load()==body); CHECK(c.Load32(body-16)==1);
    CHECK(metro_deletes.load()==0); CHECK(metro_frees.load()==0);
    CHECK(c.Kernel("ObDereferenceObject",{body})==0);
    CHECK(metro_deletes.load()==1); CHECK(metro_frees.load()==1);
    CHECK(metro_value.load()==0x12345678);
    CHECK(!c.GetRuntime().GetObjectTable().GetByAddress(body));
  });
}

REX_TEST_CASE("metro_startup_status: custom waits use embedded and shared event identities",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    auto& dispatch=GetFunctionDispatcher(c.GetRuntime());
    const u32 alloc=dispatch.AllocateThunk(&MetroObjectAllocate,0);
    const u32 release=dispatch.AllocateThunk(&MetroObjectFree,0);
    REQUIRE(alloc); REQUIRE(release);
    const u32 type=c.Alloc(28), out=c.Alloc(4), h=c.Alloc(4);
    c.Store32(type,alloc); c.Store32(type+4,release); c.Store32(type+20,12);
    c.Store32(type+24,0x66746f4e);
    REQUIRE(c.Kernel("ObCreateObject",{type,0,48,out})==0);
    const u32 body=c.Load32(out), embedded=body+12;
    // Match retail constructor 816A8A54..816A8A78, including zero size byte.
    c.Store32(embedded,0x01000000); c.Store32(embedded+4,0);
    c.Store32(embedded+8,embedded+8); c.Store32(embedded+12,embedded+8);
    REQUIRE(c.Kernel("ObInsertObject",{body,0,0,h})==0);
    const u32 handle=c.Load32(h), zero=c.AllocQuad(0);
    CHECK(c.Kernel("ObGetWaitableObject",{body})==embedded);
    CHECK(c.Kernel("ObGetWaitableObject",{0})==0);
    CHECK(c.Kernel("ObGetWaitableObject",{body+1})==0);
    CHECK(c.Kernel("ObGetWaitableObject",{0xfffffffc})==0);
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{handle,1,0,zero})==X_STATUS_TIMEOUT);
    c.Kernel("KeSetEvent",{embedded,0,0});
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{handle,1,0,zero})==0);
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{handle,1,0,zero})==X_STATUS_TIMEOUT);
    const u32 array=c.Alloc(4); c.Store32(array,handle);
    CHECK(c.Kernel("NtWaitForMultipleObjectsEx",{1,array,1,1,0,zero})==X_STATUS_TIMEOUT);
    c.Kernel("KeSetEvent",{embedded,0,0});
    CHECK(c.Kernel("NtWaitForMultipleObjectsEx",{1,array,1,1,0,zero})==0);
    CHECK(c.Kernel("NtClose",{handle})==0);
    CHECK(!c.GetRuntime().GetObjectTable().GetByAddress(embedded));
    // Three retail types reference one shared initialized event. Use the
    // fixture's actual guest memory and dispatch rather than a fake signal.
    const u32 shared=c.Kernel("MmAllocatePhysicalMemory",{0,4096,4});
    REQUIRE(shared); REQUIRE((shared&0x80000000u)!=0);
    c.Kernel("KeInitializeEvent",{shared,1,1});
    c.Store32(type+20,shared);
    const u32 h2=c.Alloc(4);
    REQUIRE(c.Kernel("ObCreateObject",{type,0,4,out})==0);
    CHECK(c.Kernel("ObGetWaitableObject",{c.Load32(out)})==shared);
    REQUIRE(c.Kernel("ObInsertObject",{c.Load32(out),0,0,h})==0);
    REQUIRE(c.Kernel("ObCreateObject",{type,0,4,out})==0);
    CHECK(c.Kernel("ObGetWaitableObject",{c.Load32(out)})==shared);
    REQUIRE(c.Kernel("ObInsertObject",{c.Load32(out),0,0,h2})==0);
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{c.Load32(h),1,0,zero})==0);
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{c.Load32(h2),1,0,zero})==X_STATUS_TIMEOUT);
    c.Kernel("KeSetEvent",{shared,0,0});
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{c.Load32(h2),1,0,zero})==0);
    CHECK(c.Kernel("NtClose",{c.Load32(h)})==0);
    CHECK(c.Kernel("NtClose",{c.Load32(h2)})==0);
    CHECK(c.GetRuntime().GetObjectTable().GetByAddress(shared));
    c.GetRuntime().GetObjectTable().ForgetAddress(shared);
    c.Kernel("MmFreePhysicalMemory",{0,shared});
    // An out-of-range relative offset is never treated as signaled.
    c.Store32(type+20,12);
    REQUIRE(c.Kernel("ObCreateObject",{type,0,4,out})==0);
    REQUIRE(c.Kernel("ObInsertObject",{c.Load32(out),0,0,h})==0);
    CHECK(c.Kernel("ObGetWaitableObject",{c.Load32(out)})==0);
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{c.Load32(h),1,0,zero})==X_STATUS_OBJECT_TYPE_MISMATCH);
    CHECK(c.Kernel("NtClose",{c.Load32(h)})==0);
  });
}

REX_TEST_CASE("metro_startup_status: typed missing optical device follows original absent-device branch",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4), out=c.Alloc(4);
    REQUIRE(c.Kernel("NtCreateEvent",{h,0,0,0})==0);
    REQUIRE(c.Kernel("ObReferenceObjectByHandle",{c.Load32(h),0,out})==0);
    const u32 body=c.Load32(out);
    const u32 event_type=c.Load32(body-8);
    const u32 device_type=event_type - offsetof(KernelGuestGlobals, ExEventObjectType) +
        offsetof(KernelGuestGlobals, IoDeviceObjectType);
    CHECK(c.Kernel("ObDereferenceObject",{body})==0);
    CHECK(c.Kernel("NtClose",{c.Load32(h)})==0);
    const u32 name=c.Load32(c.AllocAttributes("\\Device\\HdDvdRom")+4);
    c.Store32(out,0xbebebebe);
    CHECK(c.Kernel("ObReferenceObjectByName",{name,0,device_type,0,out})==X_STATUS_NO_SUCH_DEVICE);
    CHECK(c.Load32(out)==0);
    c.Store32(out,0x12345678);
    CHECK(c.Kernel("ObReferenceObjectByName",{name,0,0,0,out})==X_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(c.Load32(out)==0x12345678);
  });
}

REX_TEST_CASE("metro_startup_status: native display identity and hosted wired link",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    // XNET_ETHERNET_LINK_ACTIVE | 100MBPS | FULL_DUPLEX on the wired adapter (bit 0) only.
    for (const u32 adapters : {0u,1u,5u,0xFFFFFFFFu,0x81B5B5E4u}) {
      CHECK(c.Kernel("HalGetCurrentAVPack",{adapters})==8);
      CHECK(c.Kernel("NicGetLinkState",{adapters})==((adapters&1)?0x0Bu:0u));
    }
    // Options need an attached user.
    const u32 out=c.Alloc(16), size=c.Alloc(4);
    c.Store32(out,0xAABBCCDD);c.Store32(out+4,0x11223344);
    c.Store32(size,4);
    CHECK(c.Kernel("NicGetOpt",{0,10035,out,size})==0xC000000Eu);
    CHECK(c.Load32(out)==0xAABBCCDD);
    CHECK(c.Load32(out+4)==0x11223344);
    CHECK(c.Load32(size)==4);
    CHECK(c.Kernel("NicSetOpt",{0,10035,out,4})==0xC000000Eu);
    CHECK(c.Kernel("NicGetOpt",{0,10035,0xFFFFFFFFu,0xFFFFFFFFu})==0xC000000Eu);
    CHECK(c.Load32(out)==0xAABBCCDD);
  });
}
REX_TEST_CASE("metro_startup_status: empty hosted failed-device queue initializes exactly one DWORD",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 buffer=c.Alloc(16);
    c.Store32(buffer,0xCAFEBABE);c.Store32(buffer+4,0xFFFFFFFF);
    c.Store32(buffer+8,0xDEADBEEF);c.Store32(buffer+12,0x11223344);
    REQUIRE(c.Kernel("XInputdGetFailedConnectionOrBind",{buffer+4})==0);
    CHECK(c.Load32(buffer+4)==0);
    CHECK(c.Load32(buffer)==0xCAFEBABE);
    CHECK(c.Load32(buffer+8)==0xDEADBEEF);
    CHECK(c.Load32(buffer+12)==0x11223344);
    CHECK(c.Kernel("XInputdGetFailedConnectionOrBind",{0})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("XInputdGetFailedConnectionOrBind",{0xFFFFFFFFu})==X_STATUS_ACCESS_VIOLATION);
    c.Store32(buffer+4,0x12345678);
    REQUIRE(c.Kernel("XInputdGetFailedConnectionOrBind",{buffer+4})==0);
    CHECK(c.Load32(buffer+4)==0);
  });
}

REX_TEST_CASE("metro_startup_status: unload disarms guest object callbacks after original modules are gone",
              "[kernel][metro_startup_status]") {
  using namespace rex::kernel;
  rex::test::KernelFixture fixture;
  metro_allocs=0; metro_deletes=0; metro_frees=0;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& dispatch=GetFunctionDispatcher(c.GetRuntime());
    const u32 alloc=dispatch.AllocateThunk(&MetroObjectAllocate,0);
    const u32 release=dispatch.AllocateThunk(&MetroObjectFree,0);
    const u32 cleanup=dispatch.AllocateThunk(&MetroObjectDelete,0);
    REQUIRE(alloc); REQUIRE(release); REQUIRE(cleanup);
    const u32 type=c.Alloc(28), out=c.Alloc(4), h=c.Alloc(4);
    c.Store32(type,alloc); c.Store32(type+4,release); c.Store32(type+12,cleanup);
    c.Store32(type+24,0x66746f4e);
    REQUIRE(c.Kernel("ObCreateObject",{type,0,32,out})==0);
    REQUIRE(c.Kernel("ObInsertObject",{c.Load32(out),0,0,h})==0);
    REQUIRE(c.Load32(h));
    CHECK(metro_allocs.load()==1);
    CHECK(metro_deletes.load()==0);
    CHECK(metro_frees.load()==0);
    // Leave an original custom object live deliberately. Bulk title unload
    // must not re-enter guest code after guest threads/modules are gone.
  });
  REQUIRE_FALSE(KernelThread::IsInThread());
  fixture.GetRuntime().Unload();
  CHECK_FALSE(fixture.GetRuntime().IsLoaded());
  CHECK(metro_deletes.load()==0);
  CHECK(metro_frees.load()==0);
}


REX_TEST_CASE("metro_startup_status: absent extended key provider fails closed without output writes",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 output=c.Alloc(64),length=c.Alloc(4);
    c.Store32(length,40);
    for (u32 i=0;i<64;i+=4)c.Store32(output+i,0x5A5A1000u+i);
    for (const u32 id:{0u,0x100u,0xffffffffu}) {
      const u32 status=c.Kernel("XeKeysExGetKey",{id,output,length,0});
      CHECK(status==X_STATUS_NOT_SUPPORTED);
      CHECK((status&0x80000000u)!=0);
      CHECK(c.Load32(length)==40);
      for (u32 i=0;i<64;i+=4)CHECK(c.Load32(output+i)==0x5A5A1000u+i);
    }
    CHECK(c.Kernel("XeKeysExGetKey",{0x100,0,0,0})==X_STATUS_NOT_SUPPORTED);
  });
}


REX_TEST_CASE("metro_startup_status: waitable object address borrows actual dispatcher without adding references",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),out=c.Alloc(4);
    REQUIRE(c.Kernel("NtCreateEvent",{h,0,0,0})==0);
    const u32 handle=c.Load32(h);
    REQUIRE(c.Kernel("ObReferenceObjectByHandle",{handle,0,out})==0);
    const u32 event=c.Load32(out);
    REQUIRE(event);
    CHECK(c.Kernel("ObGetWaitableObject",{event})==event);
    CHECK(c.Kernel("ObGetWaitableObject",{event})==event);
    CHECK(c.Kernel("ObGetWaitableObject",{handle})==0);
    CHECK(c.Kernel("NtClose",{handle})==0);
    CHECK(c.Kernel("ObGetWaitableObject",{event})==event);
    CHECK(c.Kernel("ObDereferenceObject",{event})==0);
    CHECK(!c.GetRuntime().GetObjectTable().GetByAddress(event));
    CHECK(c.Kernel("ObGetWaitableObject",{event})==0);
  });
}

REX_TEST_CASE("metro_startup_status: named handle opens validate type and guest extent",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 attrs=c.AllocAttributes("\\BaseNamedObjects\\MetroHandle");
    const u32 h=c.Alloc(4),out=c.Alloc(8),body_ptr=c.Alloc(4);
    REQUIRE(c.Kernel("NtCreateEvent",{h,attrs,0,0})==0);
    const u32 handle=c.Load32(h);
    REQUIRE(c.Kernel("ObReferenceObjectByHandle",{handle,0,body_ptr})==0);
    const u32 body=c.Load32(body_ptr),type=c.Load32(body-8);
    REQUIRE(type);
    c.Store32(out,0x12345678);c.Store32(out+4,0xCAFEBABE);
    CHECK(c.Kernel("ObOpenObjectByName",{attrs,type,0,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ObOpenObjectByName",{0xfffffffc,type,0,out})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("ObOpenObjectByName",{attrs,type+4,0,out})==X_STATUS_OBJECT_TYPE_MISMATCH);
    CHECK(c.Load32(out)==0x12345678);
    REQUIRE(c.Kernel("ObOpenObjectByName",{attrs,type,0,out})==0);
    const u32 second=c.Load32(out);
    REQUIRE(second!=handle);
    REQUIRE(c.Kernel("ObReferenceObjectByHandle",{second,type,body_ptr})==0);
    CHECK(c.Load32(body_ptr)==body);
    CHECK(c.Kernel("ObDereferenceObject",{body})==0);
    CHECK(c.Kernel("NtClose",{second})==0);
    CHECK(c.Kernel("NtClose",{handle})==0);
    CHECK(c.Kernel("ObDereferenceObject",{body})==0);
    CHECK(!c.GetRuntime().GetObjectTable().GetByAddress(body));
    CHECK(c.Load32(out+4)==0xCAFEBABE);
  });
}

REX_TEST_CASE("metro_startup_status: failed duplicate output cannot retire source or leak handle",
              "[kernel][metro_startup_status]") {
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(8),h=c.Alloc(4),body_ptr=c.Alloc(4);
    REQUIRE(c.Kernel("NtCreateEvent",{h,0,0,0})==0);
    const u32 handle=c.Load32(h);
    REQUIRE(c.Kernel("ObReferenceObjectByHandle",{handle,0,body_ptr})==0);
    const u32 body=c.Load32(body_ptr);
    CHECK(c.Kernel("ObDereferenceObject",{body})==0);
    CHECK(c.Kernel("NtDuplicateObject",{handle,0xfffffffc,1})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.GetRuntime().GetObjectTable().Get(handle));
    CHECK(c.Kernel("NtDuplicateObject",{handle,0,0})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.GetRuntime().GetObjectTable().Get(handle));
    c.Store32(out+4,0xCAFEBABE);
    REQUIRE(c.Kernel("NtDuplicateObject",{handle,out,1})==0);
    const u32 duplicate=c.Load32(out);
    CHECK(duplicate!=handle);
    CHECK(!c.GetRuntime().GetObjectTable().Get(handle));
    CHECK(c.GetRuntime().GetObjectTable().Get(duplicate));
    CHECK(c.Load32(out+4)==0xCAFEBABE);
    REQUIRE(c.Kernel("NtDuplicateObject",{duplicate,0,1})==0);
    CHECK(!c.GetRuntime().GetObjectTable().Get(duplicate));
    CHECK(!c.GetRuntime().GetObjectTable().GetByAddress(body));
  });
}
