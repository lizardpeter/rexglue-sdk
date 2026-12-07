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

#include <rex/memory/mapped_ptr.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/logging/log_category.h>
#include "kernel/categories.h"
#include <rex/ppc/hook.h>
#include <rex/types.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/module.h>
#include <rex/kernel/object/module_object.h>
#include <rex/kernel/object/object_table.h>
#include <rex/kernel/types/status.h>

#include "kernel/apu.h"
#include <rex/kernel/thread_state.h>
#include "kernel/title_state.h"
#include "kernel/kernel.h"

namespace rex::kernel::xboxkrnl {
using namespace rex::kernel;

constexpr u32 kSpeakerAnalogSurround = 0x00000001;
constexpr u32 kSpeakerDigitalDolbyDigital = 0x00010000;
constexpr u32 kSurroundChannels = 6;
constexpr bool IsRenderHandle(u32 handle) {
  return (handle&0xffff0000u)==0x41550000u &&
         (handle&0xffffu)<kernel::APU::kMaxClients;
}

u32 XAudioGetSpeakerConfig_entry(MappedU32 config_ptr) {
  kernel::APU* apu = kernel::GetCurrentState().GetAPU();
  if (apu && apu->GetOutputChannels() == kSurroundChannels) {
    *config_ptr = kSpeakerDigitalDolbyDigital | kSpeakerAnalogSurround;
  } else {
    *config_ptr = kSpeakerAnalogSurround;
  }
  return X_ERROR_SUCCESS;
}

u32 XAudioGetVoiceCategoryVolumeChangeMask_entry(MappedVoid driver_ptr, MappedU32 out_ptr) {
  const u32 handle=driver_ptr.GetGuestAddress();
  auto* apu=kernel::GetCurrentState().GetAPU();
  if (!IsRenderHandle(handle) || !apu || !apu->IsClientActive(handle&0xffffu)) {
    REXKRNL_DEBUG("METRO_AUDIO rejected volume-mask handle={:08X}",handle);
    return X_E_INVALIDARG;
  }
  auto& memory=kernel::GetCurrent().GetGuestMemory();
  const u32 output=out_ptr.GetGuestAddress();
  if (!output || !memory.GetWritableSpan(output,4))return X_E_INVALIDARG;
  rex::kernel::KernelThread::SleepFor(std::chrono::microseconds(1));
  *out_ptr=0;
  return X_ERROR_SUCCESS;
}

u32 XAudioGetVoiceCategoryVolume_entry([[maybe_unused]] u32 unk, MappedF32 out_ptr) {
  *out_ptr = 1.0f;

  return X_ERROR_SUCCESS;
}

u32 XAudioEnableDucker_entry([[maybe_unused]] u32 unk) {
  return X_ERROR_SUCCESS;
}

u32 XAudioRegisterRenderDriverClient_entry(MappedU32 callback_ptr, MappedU32 driver_ptr) {
  REXKRNL_DEBUG("XAudioRegisterRenderDriverClient called! callback_ptr={:08X} driver_ptr={:08X}",
                callback_ptr.GetGuestAddress(), driver_ptr.GetGuestAddress());
  auto& memory=kernel::GetCurrent().GetGuestMemory();
  const auto descriptor=callback_ptr.GetGuestAddress();
  if (!descriptor || descriptor>0xfffffff8u ||
      !memory.GetReadOnlySpan(descriptor,8))
    return X_E_INVALIDARG;
  u32 callback = callback_ptr[0];

  if (!callback) {
    return X_E_INVALIDARG;
  }
  u32 callback_arg = callback_ptr[1];

  kernel::APU* apu = kernel::GetCurrentState().GetAPU();
  if (!apu) {
    return X_STATUS_UNSUCCESSFUL;
  }
  // Original XAM 17559 caller at 819AC59C builds {callback, object}
  // on its stack. The verified callback at 819A5878 copies r3 into r31,
  // then accesses object+304 and writes object+300 with no indirection.
  // Scope the ABI correction to this exact original registration path.
  auto* thread = KernelThread::GetCallingThread();
  const u32 lr = thread && thread->GetThreadState()
      ? static_cast<u32>(thread->GetThreadState()->GetContext()->lr) : 0;
  auto& runtime=kernel::GetCurrent();
  auto& registry=runtime.GetModuleRegistry();
  auto contract=kernel::RetailRenderContext::kNone;
  u8 callback_cpu=0xff;
  // The live 394ea8ba run reached the original callback but the LR-gated
  // correction never selected direct mode. Use actual mapped module identity,
  // not an assumed LR value at a compiled host import.
  for (const auto candidate : {registry.FindUserModule("xam.xex"),registry.FindUserModule("bootanim.xex"),
                               registry.GetExecutable()}) {
    if (!candidate)continue;
    auto module=runtime.GetObjectTable().Get<ModuleObject>(*candidate);
    const auto* xex=module?module->GetXEX():nullptr;
    if (!xex || !xex->IsExecutableAddress(callback))continue;
    // XAM: live constructor provisioned CPU 4 while registering on CPU 3.
    // Dashboard: run 45975346705 proved its distinct global-tail wrapper,
    // matching configuration/allocator bodies and exact CPU-indexed slots.
    // Never select an uninitialized processor or repair guest allocations.
    const u32 engine_slot=kernel::GetRetailRenderEngineSlot(callback,xex->GetBaseAddress(),
                                                           xex->GetImageSize(),xex->GetEntryPoint());
    if (engine_slot) {
      auto& mem=runtime.GetGuestMemory();
      const auto global=mem.Load<be_u32>(engine_slot);
      const u32 engine=global?static_cast<u32>(*global):0;
      if (!thread || !runtime.FindFunction(callback))return X_E_INVALIDARG;
      const u8 initialized=kernel::GetRetailInitializedCPUMask(mem,engine);
      const auto registration_cpu=thread->GetActiveCPU();
      callback_cpu=kernel::SelectRetailRenderCPU(registration_cpu,initialized);
      REXKRNL_INFO("METRO_AUDIO engine={:08X} engine_slot={:08X} initialized_cpu_mask={:02X} registration_cpu={} selected_cpu={}",
          engine,engine_slot,static_cast<unsigned>(initialized),static_cast<unsigned>(registration_cpu),
          static_cast<unsigned>(callback_cpu));
      if(callback_cpu>=6)return X_E_INVALIDARG;
      // These wrappers retain the original indirect argument ABI.
      break;
    }
    contract=kernel::GetRetailRenderContext(callback,xex->GetBaseAddress(),
                                            xex->GetImageSize(),xex->GetEntryPoint());
    if (contract!=kernel::RetailRenderContext::kNone)break;
  }
  const bool direct_context=contract!=kernel::RetailRenderContext::kNone;
  const u32 output=driver_ptr.GetGuestAddress();
  if (!output || !runtime.GetGuestMemory().GetWritableSpan(output,4))
    return X_E_INVALIDARG;
  REXKRNL_INFO("METRO_AUDIO registration callback={:08X} argument={:08X} lr={:08X} direct={} output={:08X}",
                callback,callback_arg,lr,direct_context,output);
  if (direct_context) {
    // Both independently verified original callbacks access the direct object
    // through +304 and write +300. Refuse invalid contexts before queuing
    // any audio work; don't silently substitute the legacy wrapper.
    if (!runtime.FindFunction(callback) || !callback_arg ||
        callback_arg>0xffffffffu-308u ||
        !runtime.GetGuestMemory().GetReadOnlySpan(callback_arg,308) ||
        !runtime.GetGuestMemory().GetWritableSpan(callback_arg+300,4))
      return X_E_INVALIDARG;
    REXKRNL_INFO("METRO_AUDIO direct_context module={} callback={:08X} object={:08X}",
        contract==kernel::RetailRenderContext::kXam17559?"xam":"bootanim",callback,callback_arg);
  }
  REXKRNL_INFO("METRO_AUDIO callback_processor={}",static_cast<unsigned>(callback_cpu));
  auto index = apu->RegisterClient(callback, callback_arg, direct_context, output, callback_cpu);
  if (!index) {
    return kernel::ToXStatus(index.error());
  }
  // APU publishes the output before scheduling the first callback.
  return X_ERROR_SUCCESS;
}

u32 XAudioUnregisterRenderDriverClient_entry(MappedVoid driver_ptr) {
  const u32 handle=driver_ptr.GetGuestAddress();
  auto* apu=kernel::GetCurrentState().GetAPU();
  if (!IsRenderHandle(handle) || !apu || !apu->UnregisterClient(handle&0xffffu))
    return X_E_INVALIDARG;
  return X_ERROR_SUCCESS;
}

u32 XAudioSubmitRenderDriverFrame_entry(MappedVoid driver_ptr, MappedVoid samples_ptr) {
  const u32 handle=driver_ptr.GetGuestAddress();
  if (!IsRenderHandle(handle))return X_E_INVALIDARG;
  if (kernel::GetCurrentState().audio_submit_logs < 10) {
    REXKRNL_DEBUG("XAudioSubmitRenderDriverFrame: driver={:08X} samples={:08X}",
                  driver_ptr.GetGuestAddress(), samples_ptr.GetGuestAddress());
    ++kernel::GetCurrentState().audio_submit_logs;
  }

  kernel::APU* apu = kernel::GetCurrentState().GetAPU();
  if (!apu || !apu->SubmitFrame(handle&0xffffu,samples_ptr.GetGuestAddress()))
    return X_E_INVALIDARG;
  return X_ERROR_SUCCESS;
}

}  // namespace rex::kernel::xboxkrnl

REX_EXPORT(__imp__XAudioGetSpeakerConfig, rex::kernel::xboxkrnl::XAudioGetSpeakerConfig_entry)
REX_EXPORT(__imp__XAudioGetVoiceCategoryVolumeChangeMask,
           rex::kernel::xboxkrnl::XAudioGetVoiceCategoryVolumeChangeMask_entry)
REX_EXPORT(__imp__XAudioGetVoiceCategoryVolume,
           rex::kernel::xboxkrnl::XAudioGetVoiceCategoryVolume_entry)
REX_EXPORT(__imp__XAudioEnableDucker, rex::kernel::xboxkrnl::XAudioEnableDucker_entry)
REX_EXPORT(__imp__XAudioRegisterRenderDriverClient,
           rex::kernel::xboxkrnl::XAudioRegisterRenderDriverClient_entry)
REX_EXPORT(__imp__XAudioUnregisterRenderDriverClient,
           rex::kernel::xboxkrnl::XAudioUnregisterRenderDriverClient_entry)
REX_EXPORT(__imp__XAudioSubmitRenderDriverFrame,
           rex::kernel::xboxkrnl::XAudioSubmitRenderDriverFrame_entry)

REX_EXPORT_STUB(__imp__XAudioRenderDriverInitialize);
REX_EXPORT_STUB(__imp__XAudioRenderDriverLock);
REX_EXPORT_STUB(__imp__XAudioSetVoiceCategoryVolume);
REX_EXPORT_STUB(__imp__XAudioBeginDigitalBypassMode);
REX_EXPORT_STUB(__imp__XAudioEndDigitalBypassMode);
REX_EXPORT_STUB(__imp__XAudioSubmitDigitalPacket);
REX_EXPORT_STUB(__imp__XAudioQueryDriverPerformance);
REX_EXPORT_STUB(__imp__XAudioGetRenderDriverThread);
REX_EXPORT_STUB(__imp__XAudioSetSpeakerConfig);
REX_EXPORT_STUB(__imp__XAudioOverrideSpeakerConfig);
REX_EXPORT_STUB(__imp__XAudioSuspendRenderDriverClients);
REX_EXPORT_STUB(__imp__XAudioRegisterRenderDriverMECClient);
REX_EXPORT_STUB(__imp__XAudioUnregisterRenderDriverMECClient);
REX_EXPORT_STUB(__imp__XAudioCaptureRenderDriverFrame);
REX_EXPORT_STUB(__imp__XAudioGetRenderDriverTic);
REX_EXPORT_STUB(__imp__XAudioSetDuckerLevel);
REX_EXPORT_STUB(__imp__XAudioIsDuckerEnabled);
REX_EXPORT_STUB(__imp__XAudioGetDuckerLevel);
REX_EXPORT_STUB(__imp__XAudioGetDuckerThreshold);
REX_EXPORT_STUB(__imp__XAudioSetDuckerThreshold);
REX_EXPORT_STUB(__imp__XAudioGetDuckerAttackTime);
REX_EXPORT_STUB(__imp__XAudioSetDuckerAttackTime);
REX_EXPORT_STUB(__imp__XAudioGetDuckerReleaseTime);
REX_EXPORT_STUB(__imp__XAudioSetDuckerReleaseTime);
REX_EXPORT_STUB(__imp__XAudioGetDuckerHoldTime);
REX_EXPORT_STUB(__imp__XAudioSetDuckerHoldTime);
REX_EXPORT_STUB(__imp__XAudioGetUnderrunCount);
REX_EXPORT_STUB(__imp__XAudioSetProcessFrameCallback);
