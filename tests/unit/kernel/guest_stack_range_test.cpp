/**
 * @file        tests/unit/kernel/guest_stack_range_test.cpp
 * @brief       Guest stacks stay below the physical alias range
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <map>
#include <optional>
#include <vector>

#include <rex/kernel/object/kernel_thread.h>

#include "kernel/guest_stack.h"
#include "test_memory.h"

namespace {

constexpr rex::u32 kPhysicalAliasBase = 0xE0000000;
constexpr rex::u32 kStackSize = 0x10000;

}  // namespace

REX_TEST_CASE("The guest stack range ends below the physical alias range", "[kernel][stack]") {
  CHECK(rex::kernel::KernelThread::kStackAddressRangeBegin <
        rex::kernel::KernelThread::kStackAddressRangeEnd);
  CHECK(rex::kernel::KernelThread::kStackAddressRangeEnd < kPhysicalAliasBase);
}

REX_TEST_CASE("A thread stack lies inside the stack range", "[kernel][stack]") {
  auto& memory = rex::test::GetTestMemory();
  auto stack = rex::kernel::AllocateGuestStack(memory, kStackSize, 0, true);
  REQUIRE(stack);
  CHECK(stack->alloc_base >= rex::kernel::KernelThread::kStackAddressRangeBegin);
  CHECK(stack->base < rex::kernel::KernelThread::kStackAddressRangeEnd);
  CHECK(stack->base < kPhysicalAliasBase);
  rex::kernel::FreeGuestStack(memory, stack->alloc_base);
}

REX_TEST_CASE("A stack made for deferred procedures lies inside the stack range",
              "[kernel][stack]") {
  auto& memory = rex::test::GetTestMemory();
  auto stack = rex::kernel::AllocateGuestStack(memory, kStackSize, 0, false);
  REQUIRE(stack);
  CHECK(stack->base < rex::kernel::KernelThread::kStackAddressRangeEnd);
  rex::kernel::FreeGuestStack(memory, stack->alloc_base);
}

REX_TEST_CASE("A fiber stack with thread storage lies inside the stack range", "[kernel][stack]") {
  auto& memory = rex::test::GetTestMemory();
  auto stack = rex::kernel::AllocateGuestStack(memory, kStackSize, 0x400, true);
  REQUIRE(stack);
  CHECK(stack->base < rex::kernel::KernelThread::kStackAddressRangeEnd);
  rex::kernel::FreeGuestStack(memory, stack->alloc_base);
}

REX_TEST_CASE("A stack's base and limit are page aligned", "[kernel][stack]") {
  auto& memory = rex::test::GetTestMemory();
  // TLS that is not a page multiple must not move them off a page boundary.
  auto stack = rex::kernel::AllocateGuestStack(memory, kStackSize, 0x90, true);
  REQUIRE(stack);
  CHECK(stack->limit % 0x1000 == 0);
  CHECK(stack->base % 0x1000 == 0);
  CHECK(stack->base - stack->limit == kStackSize);
  CHECK(stack->limit >= stack->alloc_base + rex::kernel::kGuestStackPageSize);
  rex::kernel::FreeGuestStack(memory, stack->alloc_base);
}

REX_TEST_CASE("Return addresses are read below each caller's frame", "[kernel][stack]") {
  // Three frames at 1000, 1080 and 1100, and an outermost one that has no caller.
  std::map<rex::u32, rex::u32> words = {{0x1000, 0x1080}, {0x1080, 0x1100}, {0x1100, 0x1200},
                                        {0x1200, 0},      {0x1078, 0xA1},   {0x10F8, 0xA2},
                                        {0x11F8, 0xA3},   {0x1008, 0xBAD},  {0x1088, 0xBAD}};
  const auto read = [&words](rex::u32 address) -> std::optional<rex::u32> {
    auto found = words.find(address);
    return found == words.end() ? std::nullopt : std::optional(found->second);
  };
  CHECK(rex::kernel::GuestReturnAddresses(0x1000, read) == std::vector<rex::u32>{0xA1, 0xA2, 0xA3});
  CHECK(rex::kernel::GuestReturnAddresses(0x1000, read, 2) == std::vector<rex::u32>{0xA1, 0xA2});
  CHECK(rex::kernel::GuestReturnAddresses(0x5000, read).empty());
  // A chain that turns back ends the list.
  words[0x1080] = 0x1000;
  CHECK(rex::kernel::GuestReturnAddresses(0x1000, read) == std::vector<rex::u32>{0xA1});
}
