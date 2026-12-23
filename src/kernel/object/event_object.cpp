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

#include <chrono>

#include <rex/logging/log_category.h>
#include <rex/kernel/object/event_object.h>
#include <rex/platform/sync.h>

namespace rex::kernel {

EventObject::EventObject(bool manual_reset_in, bool initial_state) : manual_reset(manual_reset_in) {
  event = manual_reset ? rex::platform::Event::CreateManualResetEvent(initial_state)
                       : rex::platform::Event::CreateAutoResetEvent(initial_state);
  REX_ASSERT(event != nullptr);
}

EventObject::EventObject(const X_DISPATCH_HEADER& header) {
  switch (header.type) {
    case 0x00:
      manual_reset = true;
      break;
    case 0x01:
      manual_reset = false;
      break;
    default:
      REX_ASSERT_ALWAYS();
      return;
  }
  const bool initial_state = header.signal_state ? true : false;
  event = manual_reset ? rex::platform::Event::CreateManualResetEvent(initial_state)
                       : rex::platform::Event::CreateAutoResetEvent(initial_state);
  REX_ASSERT(event != nullptr);
}

void EventObject::Query(u32* out_type, u32* out_state) {
  if (out_type) {
    *out_type = manual_reset ? 0x00 : 0x01;
  }
  if (out_state) {
    rex::platform::Event* host = event.get();
    auto result = rex::platform::Wait(host, false, std::chrono::milliseconds(0));
    if (result == rex::platform::WaitResult::kSuccess) {
      *out_state = 1;
      host->Set();
    } else {
      *out_state = 0;
    }
  }
}

void EventObject::MirrorTo(X_DISPATCH_HEADER* header) {
  std::lock_guard lock(state_mutex_);
  guest_header_ = header;
  published_ = header != nullptr && header->signal_state != 0;
}

void EventObject::AdoptHeader() {
  std::lock_guard lock(state_mutex_);
  if (guest_header_ == nullptr || !manual_reset) {
    return;
  }
  const bool signaled = guest_header_->signal_state != 0;
  if (signaled == published_) {
    return;
  }
  published_ = signaled;
  if (signaled) {
    event->Set();
  } else {
    event->Reset();
  }
}

void EventObject::Publish(bool signaled) {
  if (guest_header_ != nullptr && manual_reset) {
    guest_header_->signal_state = signaled ? 1 : 0;
    published_ = signaled;
  }
}

void EventObject::NoteHostSignal() {
  std::lock_guard lock(state_mutex_);
  Publish(true);
}

i32 EventObject::Set() {
  std::lock_guard lock(state_mutex_);
  Publish(true);
  event->Set();
  return 1;
}

i32 EventObject::Pulse() {
  std::lock_guard lock(state_mutex_);
  event->Pulse();
  Publish(false);
  return 1;
}

i32 EventObject::Reset() {
  std::lock_guard lock(state_mutex_);
  Publish(false);
  event->Reset();
  return 1;
}

}  // namespace rex::kernel
