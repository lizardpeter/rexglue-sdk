/**
 * @file        kernel/apu.h
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <array>
#include <atomic>
#include <memory>
#include <mutex>

#include <rex/platform.h>
#include <rex/apu/audio_system.h>
#include <rex/platform/lock_order.h>
#include <rex/platform/thread.h>
#include <rex/platform/sync.h>
#include <rex/result.h>
#include <rex/kernel/types/status.h>
#include <rex/types.h>
#include <rex/utility.h>

namespace rex {
namespace kernel {
class TitleRuntime;
}  // namespace kernel
}  // namespace rex

namespace rex::kernel {

class XMADecoder;
class GuestMemory;

enum class RetailRenderContext { kNone, kXam17559, kBootanim17559 };
// Match callback entry and exact loaded retail image layout. Generated direct
// calls need not preserve the guest LR at a host kernel export.
constexpr RetailRenderContext GetRetailRenderContext(u32 callback,u32 base,u32 size,u32 entry) {
  if (callback==0x819A5878u && base==0x815f0000u && size==0x610000u && entry==0x81696af0u)
    return RetailRenderContext::kXam17559;
  if (callback==0x9804BEA0u && base==0x98000000u && size==638976u && entry==0)
    return RetailRenderContext::kBootanim17559;
  return RetailRenderContext::kNone;
}

// The exact retail global-tail wrappers ignore the callback argument, load
// their own engine global, and execute the original renderer. Both engines
// index scratch pairs using PCR+268. Match all four image identity fields.
constexpr u32 GetRetailRenderEngineSlot(u32 callback,u32 base,u32 size,u32 entry) {
  if(callback==0x819AE4E8u && base==0x815F0000u && size==0x610000u && entry==0x81696AF0u)
    return 0x81B5B5E4u;
  if(callback==0x92415C28u && base==0x92000000u && size==0x1028000u && entry==0x92196610u)
    return 0x92A5BEF0u;
  return 0;
}
u8 GetRetailInitializedCPUMask(GuestMemory& mem,u32 engine);

// The original engine provisions its scratch buffers in pairs per CPU.
// Keep the registration CPU only if that CPU owns a complete pair; otherwise
// a unique initialized pair is authoritative. Never invent a missing buffer.
constexpr u8 SelectRetailRenderCPU(u8 registration_cpu,u8 initialized_mask) {
  initialized_mask &= 0x3fu;
  if (registration_cpu<6 && (initialized_mask & (1u<<registration_cpu)))
    return registration_cpu;
  if (!initialized_mask || (initialized_mask & (initialized_mask-1)))return 0xff;
  for (u8 cpu=0;cpu<6;++cpu)
    if (initialized_mask & (1u<<cpu))return cpu;
  return 0xff;
}

/** Owns 8 render client slots, the "Audio Worker" thread and the XMA decoder. */
class APU : public NonCopyable {
 public:
  static constexpr u32 kMaxClients = 8;

  /**
   * Creates the APU.
   *
   * @param runtime The runtime the worker belongs to.
   * @param audio The audio system the clients play through, null when the program has none and
   *        every client is refused.
   */
  APU(TitleRuntime& runtime, rex::apu::IAudioSystem* audio);

  ~APU();

  /**
   * Starts the XMA decoder and the audio worker.
   *
   * @return Ok, or a Runtime error with the decoder status as its code.
   */
  [[nodiscard]] Result<void> Setup();

  /** Stops the worker and the decoder and waits for the worker to end. */
  void StopWorker();

  /** Stops the worker and the decoder and closes every client stream. */
  void Shutdown();

  /**
   * Registers a render client and opens its stream.
   *
   * @param callback Guest function the worker calls once per credit.
   * @param callback_arg Title argument passed to the callback.
   * @return The slot index, or a Runtime error with code X_STATUS_NO_MEMORY when 8 clients are
   *         registered or X_STATUS_UNSUCCESSFUL when the audio system refuses the stream.
   */
  [[nodiscard]] Result<u32> RegisterClient(u32 callback, u32 callback_arg,
                             bool direct_context = false, u32 driver_out = 0, u8 callback_cpu = 0xff);

  /**
   * Closes a client stream and drains its credits.
   *
   * @param index A slot index from RegisterClient.
   */
  bool UnregisterClient(u32 index);
  bool IsClientActive(u32 index);

  /**
   * Submits a title frame of a client.
   *
   * @param index A slot index from RegisterClient.
   * @param samples_ptr Guest address of the frame.
   */
  bool SubmitFrame(u32 index, u32 samples_ptr);

  /** Parks or resumes the worker and the XMA decoder. A repeated value returns at once. */
  void SetPaused(bool paused);

  bool IsPaused() const { return paused_.load(); }

  XMADecoder& GetXMADecoder() { return *xma_decoder_; }

  /**
   * Returns the channel count of the audio device. The count is 6 or 2, and 2 with no audio system.
   */
  u32 GetOutputChannels() const;

  /** Returns the credits a slot holds. Used by tests. The credits are the semaphore count. */
  u32 CountCredits(u32 index);

  /**
   * Takes a credit without waiting. Used by tests.
   *
   * @return True when a credit was taken.
   */
  bool TakeCredit(u32 index);

 private:
  struct Client {
    rex::apu::AudioStreamID stream{};
    u32 callback = 0;
    u32 callback_arg = 0;
    u32 wrapped_callback_arg = 0;
    bool in_use = false;
    bool refused_logged = false;
    bool direct_context = false;
    bool in_flight = false;
    bool retiring = false;
    u8 callback_cpu = 0xff;
  };

  void WorkerMain();
  void FinishCallback(u32 index);

  TitleRuntime& runtime_;
  rex::apu::IAudioSystem* audio_;
  u32 queued_frames_;
  std::unique_ptr<XMADecoder> xma_decoder_;
  std::atomic<bool> worker_running_{false};
  X_HANDLE worker_thread_ = 0;
  platform::RankedMutex mutex_{rex::platform::lock_rank::kObjectState};
  std::array<Client, kMaxClients> clients_{};
  std::array<std::unique_ptr<platform::Semaphore>, kMaxClients> semaphores_;
  std::unique_ptr<platform::Event> shutdown_event_;
  std::array<platform::WaitHandle*, kMaxClients + 1> wait_handles_{};
  std::mutex pause_mutex_;
  std::atomic<bool> paused_{false};
  bool parked_ = false;
  platform::Fence pause_fence_;
  std::unique_ptr<platform::Event> resume_event_;
};

}  // namespace rex::kernel
