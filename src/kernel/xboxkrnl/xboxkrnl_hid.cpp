/**
 ******************************************************************************
 * Xenia : Xbox 360 Emulator Research Project                                 *
 ******************************************************************************
 * Copyright 2022 Ben Vanik. All rights reserved.                             *
 * Released under the BSD license - see LICENSE in the root for more details. *
 ******************************************************************************
 *
 * @modified    Tom Clay, 2026 - Adapted for ReXGlue runtime
 */

#include <rex/logging/log_category.h>
#include <rex/ppc/hook.h>
#include <rex/memory/mapped_ptr.h>
#include <rex/types.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/thread_registry.h>
#include <rex/kernel/object/object_table.h>
#include <rex/kernel/types/thread.h>
#include <initializer_list>
#include <optional>
#include "kernel/title_state.h"
#include "kernel/kernel.h"
#include "kernel/categories.h"
#include "xam/input_convert.h"
#include <rex/kernel/types/status.h>

namespace rex::kernel::xboxkrnl {

/**
 * Reports the keyboard as not connected. Titles check for 0xC000009D (translated to 0x48F
 * ERROR_DEVICE_NOT_CONNECTED) and 0x103 (translated to 0x10D2 ERROR_EMPTY).
 *
 * @param unk1 Always 0.
 * @param unk2 Pointer to unk3 + 2.
 * @param unk3 Pointer to a 20 byte buffer.
 * @return 0xC000009D.
 */
u32 HidReadKeys_entry([[maybe_unused]] u32 unk1, [[maybe_unused]] u32 unk2,
                      [[maybe_unused]] u32 unk3) {
  return 0xC000009D;
}

u32 HidGetCapabilities_entry([[maybe_unused]] u32 unk1, [[maybe_unused]] u32 caps_ptr) {
  return X_STATUS_UNSUCCESSFUL;
}

// Original XAM 816F29F4 loads all eight bytes written by this API.
u32 HidGetLastInputTime_entry(u32 output) {
  auto& state=kernel::GetCurrentState();
  auto& memory=state.GetGuestMemory();
  if(!output || !memory.GetWritableSpan(output,sizeof(be_u64)))
    return X_STATUS_ACCESS_VIOLATION;
  if(!state.hosted_pad_input)return X_STATUS_NOT_SUPPORTED;
  const auto time=state.hosted_pad_input->GetLastHidActivity100ns();
  if(!time)return X_STATUS_NOT_SUPPORTED;
  return memory.Store(output,be_u64{*time})?X_STATUS_SUCCESS:X_STATUS_ACCESS_VIOLATION;
}

u32 HidReadMouseChanges_entry([[maybe_unused]] u32 unk1, [[maybe_unused]] u32 unk2) {
  return X_STATUS_UNSUCCESSFUL;
}

namespace {
constexpr u32 kHostedContextBase = 0x10000001;
constexpr u32 kNotConnected = 0xC000009D; // original XAM's disconnected-device status

std::optional<u32> HostedPadSlot(TitleState& state, u32 context) {
  if (context < kHostedContextBase) return std::nullopt;
  const u32 user = context - kHostedContextBase;
  if (!state.hosted_pad_input || user >= state.hosted_pad_state.size() ||
      !state.hosted_pad_state[user].load(std::memory_order_acquire)) return std::nullopt;
  return user;
}

struct OutputRange { u32 address; u32 size; bool required; };
bool CheckOutputs(GuestMemory& memory, std::initializer_list<OutputRange> ranges) {
  for (auto a = ranges.begin(); a != ranges.end(); ++a) {
    if (!a->address) {
      if (a->required) return false;
      continue;
    }
    if (!memory.GetWritableSpan(a->address, a->size)) return false;
    for (auto b = ranges.begin(); b != a; ++b)
      if (b->address && u64{a->address} < u64{b->address} + b->size &&
          u64{b->address} < u64{a->address} + a->size) return false;
  }
  return true;
}
} // namespace

void DrvSetUserBindingCallback_entry(u32 callback) {
  auto& state = kernel::GetCurrentState();
  if (callback && !state.GetFunctionDispatcher()->GetFunction(callback)) {
    REXKRNL_WARN("METRO_INPUT rejected unmapped binding callback {:08X}", callback);
    return;
  }
  state.hosted_pad_binding_callback.store(callback, std::memory_order_release);
  REXKRNL_INFO("METRO_INPUT binding_callback={:08X}", callback);
}

u32 XInputdGetCapabilities_entry(u32 context, u32 caps, u32 extra) {
  auto& state = kernel::GetCurrentState();
  auto user = HostedPadSlot(state, context);
  if (!user) return kNotConnected;
  auto& memory = state.GetGuestMemory();
  if (!CheckOutputs(memory, {{caps, sizeof(rex::xam::X_INPUT_CAPABILITIES), true},
                             {extra, 4, false}})) return X_STATUS_ACCESS_VIOLATION;
  auto result = state.hosted_pad_input->GetCapabilities(*user);
  if (!result) return kNotConnected;
  const auto value = rex::xam::ToXInputCapabilities(*result);
  if (!memory.Store(caps, value)) return X_STATUS_ACCESS_VIOLATION;
  // The hosted provider has no auxiliary physical-controller condition to
  // report. 17559 inspects this separate DWORD even on successful queries.
  if (extra && !memory.Store(extra, be_u32{0})) return X_STATUS_ACCESS_VIOLATION;
  return X_STATUS_SUCCESS;
}

namespace { void DispatchHostedGuide(u32 user,u32 context,u32 packet,u16 buttons); }

u32 XInputdReadState_entry(u32 context, u32 packet, u32 gamepad, u32 extra) {
  auto& state = kernel::GetCurrentState();
  auto user = HostedPadSlot(state, context);
  if (!user) return kNotConnected;
  auto& memory = state.GetGuestMemory();
  if (!CheckOutputs(memory, {{packet, 4, false},
                             {gamepad, sizeof(rex::xam::X_INPUT_GAMEPAD), true},
                             {extra, 4, false}})) return X_STATUS_ACCESS_VIOLATION;
  auto reading = state.hosted_pad_input->GetState(*user);
  if (!reading) return kNotConnected;
  const auto value = rex::xam::ToXInputState(*reading);
  if (!memory.Store(gamepad, value.gamepad) ||
      (packet && !memory.Store(packet, value.packet_number)) ||
      (extra && !memory.Store(extra, be_u32{0}))) return X_STATUS_ACCESS_VIOLATION;
  const u16 buttons = static_cast<u16>(value.gamepad.buttons);
  if (state.hosted_pad_buttons[*user].exchange(buttons, std::memory_order_relaxed) != buttons)
    REXKRNL_INFO("METRO_GUEST_PAD context={:08X} user={} packet={} buttons=0x{:04X}",
                 context, *user, static_cast<u32>(value.packet_number), buttons);
  DispatchHostedGuide(*user,context,static_cast<u32>(value.packet_number),buttons);
  return X_STATUS_SUCCESS;
}

u32 XInputdGetDeviceStats_entry(u32 context, [[maybe_unused]] u32 query,
                                [[maybe_unused]] u32 output,
                                [[maybe_unused]] u32 extra) {
  auto& state = kernel::GetCurrentState();
  auto user = HostedPadSlot(state, context);
  if (!user) return kNotConnected;
  // The hosted pad API exposes state, capabilities and identity, not the
  // retail driver statistics structure. 17559 tests the sign of r3 and
  // treats the old positive opaque context as success. Never publish
  // success with an uninitialized or guessed output structure.
  return X_STATUS_NOT_SUPPORTED;
}

u32 XInputdReadTextKeystroke_entry(u32 port, u32 output) {
  auto& state = kernel::GetCurrentState();
  // The retail wrapper passes a user index and an eight-byte keystroke,
  // not the opaque device context used by ReadState and GetCapabilities.
  // Its status is Win32 ERROR_EMPTY (4306), not an NTSTATUS.
  if (port >= state.hosted_pad_state.size() && port != rex::hid::IInputSystem::kAnyUser)
    return X_ERROR_INVALID_PARAMETER;
  auto& memory = state.GetGuestMemory();
  if (!CheckOutputs(memory, {{output, sizeof(rex::xam::X_INPUT_KEYSTROKE), true}}))
    return X_ERROR_INVALID_PARAMETER;
  if (!state.hosted_pad_input) return X_ERROR_DEVICE_NOT_CONNECTED;
  bool matched = false;
  for (u32 host = 0; host < state.hosted_pad_state.size(); ++host) {
    if (state.hosted_pad_state[host].load(std::memory_order_acquire) != 2) continue;
    const u8 guest = state.hosted_pad_port[host].load(std::memory_order_acquire);
    if (guest >= state.hosted_pad_state.size() ||
        (port != rex::hid::IInputSystem::kAnyUser && guest != port)) continue;
    matched = true;
    auto key = state.hosted_pad_input->GetKeystroke(host, rex::hid::KeystrokeSource::kKeyboard);
    if (!key) {
      if (key.error().category != rex::ErrorCategory::kNotFound) return X_ERROR_FUNCTION_FAILED;
      continue;
    }
    key->user = guest;
    const auto value = rex::xam::ToXInputKeystroke(*key);
    if (!memory.Store(output, value)) return X_ERROR_INVALID_PARAMETER;
    return X_ERROR_SUCCESS;
  }
  return matched ? X_ERROR_EMPTY : X_ERROR_DEVICE_NOT_CONNECTED;
}

// XAM 816F29C0 uses a Win32 result and a QWORD interrupt-time output.
u32 XInputdGetLastTextInputTime_entry(u32 port, u32 output) {
  auto& state=kernel::GetCurrentState();
  auto& memory=state.GetGuestMemory();
  if(port>=state.hosted_pad_state.size() ||
     !CheckOutputs(memory,{{output,sizeof(be_u64),true}}))
    return X_ERROR_INVALID_PARAMETER;
  if(!state.hosted_pad_input)return X_ERROR_DEVICE_NOT_CONNECTED;
  for(u32 host=0;host<state.hosted_pad_state.size();++host) {
    if(state.hosted_pad_state[host].load(std::memory_order_acquire)!=2 ||
       state.hosted_pad_port[host].load(std::memory_order_acquire)!=port)continue;
    const auto time=state.hosted_pad_input->GetLastTextActivity100ns(host);
    if(!time)return X_ERROR_DEVICE_NOT_CONNECTED;
    return memory.Store(output,be_u64{*time})?X_ERROR_SUCCESS:X_ERROR_INVALID_PARAMETER;
  }
  return X_ERROR_DEVICE_NOT_CONNECTED;
}

// Retail 17559 atomically replaces the callback and returns zero at 8012BB18.
// Hosted registrations are title-scoped and require a mapped address or zero.
u32 DrvSetContentStorageCallback_entry(u32 callback) {
  auto& state=kernel::GetCurrentState();
  if (callback && !state.GetFunctionDispatcher()->GetFunction(callback)) {
    REXKRNL_WARN("METRO_STORAGE_CALLBACK rejected unmapped callback={:08X}",callback);
    return X_STATUS_INVALID_PARAMETER;
  }
  state.hosted_content_storage_callback.store(callback,std::memory_order_release);
  REXKRNL_INFO("METRO_STORAGE_CALLBACK registered={}",callback!=0);
  return X_STATUS_SUCCESS;
}

void DrvSetSysReqCallback_entry(u32 callback) {
  auto& state=kernel::GetCurrentState();
  if (callback && !state.GetFunctionDispatcher()->GetFunction(callback)) {
    REXKRNL_WARN("METRO_SYSREQ rejected unmapped callback={:08X}",callback);
    return;
  }
  auto& registration=state.hosted_sysreq_registration;
  u64 before=registration.load(std::memory_order_acquire);
  for (;;) {
    const u64 after=((before+(1ull<<32))&0xffffffff00000000ull)|callback;
    if (registration.compare_exchange_weak(before,after,std::memory_order_acq_rel))
      break;
  }
  REXKRNL_INFO("METRO_SYSREQ registration callback={:08X}",callback);
}

namespace {
// A complete sample consists of packet serial number and actual Guide bit.
// Concurrent guest reads of the same controller must not generate duplicate
// requests or replay an older sample. Signed serial comparison handles wrap.
bool HostedGuideRisingEdge(std::atomic<u64>& sample,u32 packet,bool pressed) {
  constexpr u64 valid=1ull<<63;
  const u64 next=valid|(u64{packet}<<1)|(pressed?1ull:0ull);
  u64 previous=sample.load(std::memory_order_acquire);
  for (;;) {
    if ((previous&valid) &&
        static_cast<i32>(packet-static_cast<u32>(previous>>1))<=0)
      return false;
    if (sample.compare_exchange_weak(previous,next,std::memory_order_acq_rel))
      return pressed && !(previous&1);
  }
}

void DispatchHostedGuide(u32 user,u32 context,u32 packet,u16 buttons) {
  auto& runtime=kernel::GetCurrent();
  auto& state=kernel::GetCurrentState();
  if (user>=state.hosted_pad_state.size() ||
      state.hosted_pad_state[user].load(std::memory_order_acquire)!=2)
    return;
  if (!HostedGuideRisingEdge(state.hosted_sysreq_samples[user],packet,(buttons&0x0400)!=0))
    return;
  const u64 registration=state.hosted_sysreq_registration.load(std::memory_order_acquire);
  const u32 callback=static_cast<u32>(registration);
  if (!callback) {
    REXKRNL_INFO("METRO_SYSREQ Guide edge has no registered original callback");
    return;
  }
  const u32 system_process=state.GetSystemProcess();
  if (!system_process || state.IsTerminatingTitle())return;
  // Never re-enter the original driver's callback on the polling guest
  // thread. XAM may hold locks while it reads input. A distinct system
  // guest thread performs the exact original callback, outside host locks.
  auto worker=std::make_unique<KernelThread>(runtime,0,0,
    [&runtime,user,context,registration,callback,system_process]() -> int {
      auto& current=StateOf(runtime);
      if (current.hosted_sysreq_registration.load(std::memory_order_acquire)!=registration ||
          current.hosted_pad_state[user].load(std::memory_order_acquire)!=2 ||
          current.IsTerminatingTitle())return 0;
      auto* thread=KernelThread::GetCallingThread();
      auto* body=thread?thread->GetGuestObject<X_KTHREAD>():nullptr;
      if (!body || static_cast<u32>(body->process)!=system_process ||
          body->process_type!=kXProcTypeSystem)return 1;
      auto* dispatcher=current.GetFunctionDispatcher();
      if (!dispatcher || !dispatcher->GetFunction(callback))return 1;
      u64 args[]={context,0,0};
      REXKRNL_INFO("METRO_SYSREQ deliver callback={:08X} context={:08X} subdevice=0 request=0",
                   callback,context);
      dispatcher->Execute(thread->GetThreadState(),callback,args,3);
      current.hosted_sysreq_delivered.fetch_add(1,std::memory_order_relaxed);
      REXKRNL_INFO("METRO_SYSREQ callback_return");
      return 0;
    },system_process,true);
  auto launched=runtime.GetThreadRegistry().Launch(std::move(worker));
  if (!launched) {
    REXKRNL_WARN("METRO_SYSREQ unable to schedule original callback");
    return;
  }
  CloseOwned(runtime.GetObjectTable(),*launched);
}
} // namespace

}  // namespace rex::kernel::xboxkrnl

namespace rex::kernel {
u32 TitleRuntime::AnnounceHostedPads() {
  auto* thread = KernelThread::GetCallingThread();
  if (!thread || &thread->GetRuntime() != this) return 0;
  auto& state = StateOf(*this);
  auto* input = state.hosted_pad_input;
  auto* dispatcher = state.GetFunctionDispatcher();
  const u32 callback = state.hosted_pad_binding_callback.load(std::memory_order_acquire);
  if (!input || !dispatcher || !callback || !dispatcher->GetFunction(callback)) return 0;
  auto& memory = GetGuestMemory();
  u32 total = 0;
  for (u32 user = 0; user < state.hosted_pad_state.size(); ++user) {
    auto& slot = state.hosted_pad_state[user];
    if (slot.load(std::memory_order_acquire) == 2) { ++total; continue; }
    auto caps = input->GetCapabilities(user);
    if (!caps || caps->subtype == 0) continue;
    u8 previous = 0;
    if (!slot.compare_exchange_strong(previous, 1, std::memory_order_acq_rel)) continue;
    const auto port = memory.Allocate(4, 16, GuestProtect::kReadWrite, GuestHeap::kSystem);
    if (!port) { slot.store(0); continue; }
    if (!memory.Store(*port, u8{0xff})) {
      (void)memory.Free(*port);
      slot.store(0);
      continue;
    }
    // The original binding callback owns port selection and guest bookkeeping.
    // Contexts are stable opaque IDs for hosted pads, not guest pointers.
    const u32 context = 0x10000001 + user;
    u64 args[] = {context, context, 0, 0, *port};
    const u64 status = dispatcher->Execute(thread->GetThreadState(), callback, args, 5);
    const auto assigned = memory.Load<u8>(*port);
    (void)memory.Free(*port);
    if (status == 0 && assigned && *assigned < state.hosted_pad_state.size()) {
      state.hosted_pad_port[user].store(*assigned, std::memory_order_release);
      slot.store(2, std::memory_order_release);
      ++total;
      REXKRNL_INFO("METRO_INPUT bound context={:08X} host_user={} guest_port={}",
                    context, user, static_cast<u32>(*assigned));
    } else {
      state.hosted_pad_port[user].store(0xff);
      slot.store(0, std::memory_order_release);
      REXKRNL_WARN("METRO_INPUT bind failed context={:08X} result={:08X}",
                    context, static_cast<u32>(status));
    }
  }
  return total;
}
} // namespace rex::kernel


REX_EXPORT(__imp__HidReadKeys, rex::kernel::xboxkrnl::HidReadKeys_entry)
REX_EXPORT(__imp__HidGetCapabilities, rex::kernel::xboxkrnl::HidGetCapabilities_entry)
REX_EXPORT(__imp__HidGetLastInputTime, rex::kernel::xboxkrnl::HidGetLastInputTime_entry)
REX_EXPORT(__imp__HidReadMouseChanges, rex::kernel::xboxkrnl::HidReadMouseChanges_entry)

REX_EXPORT(__imp__XInputdGetCapabilities, rex::kernel::xboxkrnl::XInputdGetCapabilities_entry)
REX_EXPORT(__imp__XInputdReadState, rex::kernel::xboxkrnl::XInputdReadState_entry)
REX_EXPORT_STUB(__imp__XInputdWriteState);
REX_EXPORT_STUB(__imp__XInputdNotify);
REX_EXPORT_STUB(__imp__XInputdRawState);
REX_EXPORT(__imp__XInputdGetDeviceStats, rex::kernel::xboxkrnl::XInputdGetDeviceStats_entry)
REX_EXPORT_STUB(__imp__XInputdResetDevice);
REX_EXPORT_STUB(__imp__XInputdSetRingOfLight);
REX_EXPORT_STUB(__imp__XInputdSetRFPowerMode);
REX_EXPORT_STUB(__imp__XInputdSetRadioFrequency);
REX_EXPORT_STUB(__imp__XInputdPassThroughRFCommand);
REX_EXPORT_STUB(__imp__XInputdPowerDownDevice);
REX_EXPORT(__imp__XInputdReadTextKeystroke, rex::kernel::xboxkrnl::XInputdReadTextKeystroke_entry)
REX_EXPORT_STUB(__imp__XInputdSendStayAliveRequest);
REX_EXPORT_STUB(__imp__XInputdFFGetDeviceInfo);
REX_EXPORT_STUB(__imp__XInputdFFSetEffect);
REX_EXPORT_STUB(__imp__XInputdFFUpdateEffect);
REX_EXPORT_STUB(__imp__XInputdFFEffectOperation);
REX_EXPORT_STUB(__imp__XInputdFFDeviceControl);
REX_EXPORT_STUB(__imp__XInputdFFSetDeviceGain);
REX_EXPORT_STUB(__imp__XInputdFFCancelIo);
REX_EXPORT_STUB(__imp__XInputdFFSetRumble);
REX_EXPORT(__imp__XInputdGetLastTextInputTime, rex::kernel::xboxkrnl::XInputdGetLastTextInputTime_entry)
REX_EXPORT_STUB(__imp__XInputdSetTextMessengerIndicator);
REX_EXPORT_STUB(__imp__XInputdSetTextDeviceKeyLocks);
REX_EXPORT_STUB(__imp__XInputdGetTextDeviceKeyLocks);
REX_EXPORT_STUB(__imp__XInputdControl);
REX_EXPORT_STUB(__imp__XInputdSetWifiChannel);
REX_EXPORT_STUB(__imp__XInputdGetDevicePid);

namespace rex::kernel::xboxkrnl {
u32 XInputdGetFailedConnectionOrBind_entry(u32 output) {
  auto& memory=kernel::GetCurrent().GetGuestMemory();
  if (!output || !memory.GetWritableSpan(output,sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;
  if (!memory.Store(output,be_u32{0}))return X_STATUS_ACCESS_VIOLATION;
  return X_STATUS_SUCCESS;
}
}
REX_EXPORT(__imp__XInputdGetFailedConnectionOrBind, rex::kernel::xboxkrnl::XInputdGetFailedConnectionOrBind_entry)
REX_EXPORT_STUB(__imp__XInputdSetFailedConnectionOrBindCallback);
REX_EXPORT_STUB(__imp__XInputdSetMinMaxAuthDelay);

REX_EXPORT(__imp__DrvSetSysReqCallback, rex::kernel::xboxkrnl::DrvSetSysReqCallback_entry)
REX_EXPORT(__imp__DrvSetUserBindingCallback, rex::kernel::xboxkrnl::DrvSetUserBindingCallback_entry)
REX_EXPORT(__imp__DrvSetContentStorageCallback, rex::kernel::xboxkrnl::DrvSetContentStorageCallback_entry)
REX_EXPORT_STUB(__imp__DrvSetAutobind);
namespace rex::kernel::xboxkrnl {
u32 DrvGetContentStorageNotification_entry([[maybe_unused]] u32 notification_address) {
  // Retail 17559 checks its queue before touching the caller's destination
  // and returns STATUS_NO_MORE_ENTRIES at 8012BDD8 when the queue is empty.
  // The hosted runtime has no content-device notification producer yet.
  return 0x8000001Au;
}
}  // hosted storage notification namespace
REX_EXPORT(__imp__DrvGetContentStorageNotification,
           rex::kernel::xboxkrnl::DrvGetContentStorageNotification_entry)
REX_EXPORT_STUB(__imp__DrvXenonButtonPressed);
REX_EXPORT_STUB(__imp__DrvBindToUser);
REX_EXPORT_STUB(__imp__DrvSetDeviceConfigChangeCallback);
REX_EXPORT_STUB(__imp__DrvDeviceConfigChange);
REX_EXPORT_STUB(__imp__DrvSetMicArrayStartCallback);
REX_EXPORT_STUB(__imp__DrvSetAudioLatencyCallback);
