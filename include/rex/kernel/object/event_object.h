/**
 ******************************************************************************
 * Xenia : Xbox 360 Emulator Research Project                                 *
 ******************************************************************************
 * Copyright 2013 Ben Vanik. All rights reserved.                             *
 * Released under the BSD license - see LICENSE in the root for more details. *
 ******************************************************************************
 *
 * @file        kernel/object/event_object.h
 *
 * @modified    Tom Clay, 2026 - Adapted for ReXGlue runtime
 *
 * @remarks     Parts derived from Xenia (Ben Vanik, 2022).
 * @remarks     Parts derived from Xenia (Ben Vanik, 2015).
 * @remarks     Parts derived from Xenia (Ben Vanik, 2020).
 */

#pragma once

#include <atomic>
#include <memory>
#include <mutex>

#include <rex/assert.h>
#include <rex/kernel/object/object.h>
#include <rex/kernel/types/list.h>
#include <rex/kernel/types/memory.h>
#include <rex/kernel/types/status.h>
#include <rex/kernel/types/thread.h>
#include <rex/module.h>
#include <rex/platform.h>
#include <rex/platform/sync.h>
#include <rex/platform/thread.h>
#include <rex/platform/timer.h>
#include <rex/result.h>
#include <rex/types.h>

namespace rex::kernel {

struct X_KEVENT {
  X_DISPATCH_HEADER header;
};
REX_STATIC_ASSERT_SIZE(X_KEVENT, 0x10);

class IGuestEvent {
 public:
  virtual ~IGuestEvent() = default;

  /**
   * @return The previous state as the kernel reports it, always 1.
   */
  virtual i32 Set() = 0;

  /**
   * @return The previous state as the kernel reports it, always 1.
   */
  virtual i32 Reset() = 0;
};

struct EventObject : IGuestEvent {
  /**
   * @param manual_reset_in True for a notification event, false for a synchronization event.
   * @param initial_state True when the event starts signaled.
   */
  REX_KERNEL_API EventObject(bool manual_reset_in, bool initial_state);

  /**
   * @param header The dispatch header of a title event, whose type and signal state initialize the
   * object.
   */
  REX_KERNEL_API explicit EventObject(const X_DISPATCH_HEADER& header);

  /** True for a notification event, false for a synchronization event that resets on a wait. */
  std::atomic<bool> manual_reset{false};
  /** Host event that carries the signal state and wakes waiters. */
  PublishedPtr<rex::platform::Event> event;

  /**
   * Reads the type and the live state of an event.
   *
   * @param out_type Receives 0 for a manual reset event and 1 otherwise, may be null.
   * @param out_state Receives 1 when signaled and 0 otherwise, may be null.
   */
  REX_KERNEL_API void Query(u32* out_type, u32* out_state);

  REX_KERNEL_API i32 Set() override;

  /**
   * Signals an event and releases the current waiters.
   *
   * @return The previous state as the kernel reports it, always 1.
   */
  REX_KERNEL_API i32 Pulse();

  REX_KERNEL_API i32 Reset() override;

  /**
   * Names the title's view of this event, which Set, Pulse and Reset keep up to date.
   *
   * The console's kernel keeps the state of an event in SignalState, and titles read it there with
   * no kernel call (KeReadStateEvent is an inline read). Only a notification event is mirrored: no
   * wait changes it, so the value is exact. A synchronization event is consumed by host waits.
   *
   * @param header The dispatch header in guest memory, which must outlive its use by the title.
   */
  REX_KERNEL_API void MirrorTo(X_DISPATCH_HEADER* header);

  /**
   * Records that the host event is about to be signaled by a combined signal and wait, which
   * reaches it without Set.
   */
  REX_KERNEL_API void NoteHostSignal();

  /**
   * Takes over a SignalState that the title wrote itself.
   *
   * KeInitializeEvent is inlined in retail code: XAM's tasks (17559 816B99C0) write the header of
   * their completion event straight into recycled heap memory. The object that an earlier event
   * left at the address would otherwise still be signaled, and a wait on the new one would end at
   * once. Only notification events can be told apart, the header of the others is not kept up.
   */
  REX_KERNEL_API void AdoptHeader();

 private:
  void Publish(bool signaled);

  /** Orders the host event and the guest's view of it between threads. */
  std::mutex state_mutex_;
  X_DISPATCH_HEADER* guest_header_ = nullptr;
  bool published_ = false;  /**< The SignalState last written to or taken from the header. */
};

}  // namespace rex::kernel
