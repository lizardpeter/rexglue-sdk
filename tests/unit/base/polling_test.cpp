/**
 * @file        tests/unit/base/polling_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <atomic>
#include <chrono>
#include <thread>

#include <rex/platform/thread.h>
#include <rex/types.h>

using namespace std::chrono_literals;

REX_TEST_CASE("Polling for long costs little processor time", "[base][polling]") {
  const auto cpu_start = rex::platform::GetCurrentThreadCPUTime();
  const auto end = std::chrono::steady_clock::now() + 400ms;
  while (std::chrono::steady_clock::now() < end) {
    rex::platform::PollingHint();
  }
  CHECK(rex::platform::GetCurrentThreadCPUTime() - cpu_start < 200ms);
}

REX_TEST_CASE("Polling sees every write that is signaled", "[base][polling]") {
  constexpr rex::u32 kRounds = 2000;
  std::atomic<rex::u32> request{0}, reply{0};
  std::thread gpu([&] {
    for (rex::u32 i = 1; i <= kRounds; ++i) {
      while (request.load() != i) {
        rex::platform::PollingHint();
      }
      reply = i;
      rex::platform::SignalPolledMemory();
    }
  });
  for (rex::u32 i = 1; i <= kRounds; ++i) {
    request = i;
    rex::platform::SignalPolledMemory();
    while (reply.load() != i) {
      rex::platform::PollingHint();
    }
  }
  gpu.join();
  CHECK(reply.load() == kRounds);
}

REX_TEST_CASE("Sleeping for milliseconds does not spin", "[base][sleep]") {
  const auto cpu_start = rex::platform::GetCurrentThreadCPUTime();
  for (int i = 0; i < 300; ++i) {
    rex::platform::SleepFor(1ms);
  }
  // Spinning only for the last 250 microseconds of each sleep would take 75 ms.
  CHECK(rex::platform::GetCurrentThreadCPUTime() - cpu_start < 60ms);
}
