/**
 * @file        tests/unit/kernel/fiber_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <atomic>
#include <cstring>

#include <rex/platform/lock_order.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/thread_registry.h>
#include <rex/kernel/heap.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/thread_state.h>
#include <rex/kernel/types/thread.h>
#include <rex/memory/endian.h>

#include "kernel_fixture.h"
#include "kernel/guest_stack.h"
#include "kernel/title_state.h"

extern "C" void rexshim_ConvertThreadToFiber(PPCContext& ctx, rex::u8* base);
extern "C" void rexshim_ConvertFiberToThread(PPCContext& ctx, rex::u8* base);
extern "C" void rexshim_CreateFiber(PPCContext& ctx, rex::u8* base);
extern "C" void rexshim_DeleteFiber(PPCContext& ctx, rex::u8* base);
extern "C" void rexshim_SwitchToFiber(PPCContext& ctx, rex::u8* base);
extern "C" void rexshim_XamSwitchToMicroFiber(PPCContext& ctx, rex::u8* base);

using rex::u32;
using rex::u64;
using rex::u8;
using rex::test::Caller;
using rex::test::KernelFixture;

namespace {

std::atomic<int> g_violations{0};

void CountViolation(rex::platform::LockRank, rex::platform::LockRank) {
  ++g_violations;
}

constexpr PPCRegister PPCContext::* kGPRs[] = {
    &PPCContext::r14, &PPCContext::r15, &PPCContext::r16, &PPCContext::r17, &PPCContext::r18,
    &PPCContext::r19, &PPCContext::r20, &PPCContext::r21, &PPCContext::r22, &PPCContext::r23,
    &PPCContext::r24, &PPCContext::r25, &PPCContext::r26, &PPCContext::r27, &PPCContext::r28,
    &PPCContext::r29, &PPCContext::r30, &PPCContext::r31};

constexpr PPCRegister PPCContext::* kFPRs[] = {
    &PPCContext::f14, &PPCContext::f15, &PPCContext::f16, &PPCContext::f17, &PPCContext::f18,
    &PPCContext::f19, &PPCContext::f20, &PPCContext::f21, &PPCContext::f22, &PPCContext::f23,
    &PPCContext::f24, &PPCContext::f25, &PPCContext::f26, &PPCContext::f27, &PPCContext::f28,
    &PPCContext::f29, &PPCContext::f30, &PPCContext::f31};

constexpr PPCVRegister PPCContext::* kVRs[] = {&PPCContext::v14, &PPCContext::v31, &PPCContext::v64,
                                               &PPCContext::v95, &PPCContext::v127};

u32 g_main_fiber = 0;
std::atomic<u32> g_fiber_kthread{0};

void Fill(PPCContext& ctx, u64 gpr, rex::f64 fpr, u8 vr) {
  for (const auto reg : kGPRs) {
    (ctx.*reg).u64 = gpr;
  }
  for (const auto reg : kFPRs) {
    (ctx.*reg).f64 = fpr;
  }
  for (const auto reg : kVRs) {
    std::memset(&(ctx.*reg), vr, sizeof(PPCVRegister));
  }
}

void FiberBody(PPCContext& ctx, u8* base) {
  g_fiber_kthread = Caller(ctx, base, rex::kernel::GetCurrent()).Load32(ctx.r13.u32 + 0x100);
  Fill(ctx, 0xBAD, -1.0, 0xEE);
  ctx.SetCR(0x12345678);
  ctx.lr = 0x8200BEEF;
  ctx.fpscr.StoreToHost(rex::ppc::kRoundUp);
  ctx.r3.u64 = g_main_fiber;
  rexshim_SwitchToFiber(ctx, base);
}

}  // namespace

REX_TEST_CASE("fibers: a switch away and back keeps the nonvolatile state", "[kernel][fibers]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    PPCContext& ctx = c.GetContext();
    auto* memory = StateOf(c.GetRuntime()).GetAddressSpace();
    u8* base = memory->GetVirtualMembase();
    ctx.r3.u64 = 0;
    rexshim_ConvertThreadToFiber(ctx, base);
    g_main_fiber = ctx.r3.u32;
    CHECKED_ELSE(g_main_fiber != 0) {
      FAIL_CHECK("the check above failed");
      return;
    }

    const u32 body = StateOf(c.GetRuntime()).GetFunctionDispatcher()->AllocateThunk(&FiberBody, 0);
    CHECKED_ELSE(body != 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 used = memory->GetTitlePages();
    ctx.r3.u64 = 0;
    ctx.r4.u64 = body;
    ctx.r5.u64 = 0;
    rexshim_CreateFiber(ctx, base);
    const u32 fiber = ctx.r3.u32;
    CHECKED_ELSE(fiber != 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    CHECK(memory->GetTitlePages() == used + 16);

    Fill(ctx, 0x1234, 3.25, 0x5A);
    ctx.SetCR(0x89ABCDEF);
    ctx.lr = 0x82001234;
    ctx.fpscr.StoreToHost(rex::ppc::kRoundDown);
    ctx.r3.u64 = fiber;
    rexshim_SwitchToFiber(ctx, base);

    for (const auto reg : kGPRs) {
      CHECK((ctx.*reg).u64 == 0x1234);
    }
    for (const auto reg : kFPRs) {
      CHECK((ctx.*reg).f64 == 3.25);
    }
    for (const auto reg : kVRs) {
      CHECK((ctx.*reg).u64[0] == 0x5A5A5A5A5A5A5A5Aull);
      CHECK((ctx.*reg).u64[1] == 0x5A5A5A5A5A5A5A5Aull);
    }
    CHECK(ctx.GetCR() == 0x89ABCDEF);
    CHECK(ctx.lr == 0x82001234);
    CHECK(ctx.fpscr.LoadFromHost() == rex::ppc::kRoundDown);
    CHECK(g_fiber_kthread == c.Load32(ctx.r13.u32 + 0x100));

    ctx.r3.u64 = fiber;
    rexshim_DeleteFiber(ctx, base);
    CHECK(memory->GetTitlePages() == used);
    rexshim_ConvertFiberToThread(ctx, base);
    ctx.fpscr.StoreToHost(rex::ppc::kRoundNearest);
  });
}

REX_TEST_CASE("fibers: ResolveGuestStackSize allows 12 KB fiber stacks", "[kernel][fibers]") {
  CHECK(rex::kernel::ResolveGuestStackSize(0x2000, 0x10000, 12 * 1024) == 0x3000);
  CHECK(rex::kernel::ResolveGuestStackSize(0, 0x10000, 12 * 1024) == 0x10000);
  CHECK(rex::kernel::ResolveGuestStackSize(0x3001, 0x10000, 12 * 1024) == 0x4000);
  CHECK(rex::kernel::ResolveGuestStackSize(0x2FFF, 0x10000, 12 * 1024) == 0x3000);
  CHECK(rex::kernel::ResolveGuestStackSize(0x3000, 0x10000, 12 * 1024) == 0x3000);
  CHECK(rex::kernel::ResolveGuestStackSize(0x4000, 0x10000, 12 * 1024) == 0x4000);
  CHECK(rex::kernel::ResolveGuestStackSize(1, 0x10000, 12 * 1024) == 0x3000);
  CHECK(rex::kernel::ResolveGuestStackSize(0, 0x1000, 12 * 1024) == 0x3000);
  CHECK(rex::kernel::ResolveGuestStackSize(0, 0, 12 * 1024) == 0x10000);
}

REX_TEST_CASE("Teardown frees a fiber context in a physical heap without breaking the lock order",
              "[kernel][fibers][lock_order]") {
#ifdef NDEBUG
  SKIP("lock order is checked in debug builds only");
#endif
  g_violations = 0;
  rex::platform::LockOrderHandler previous = nullptr;
  {
    KernelFixture fixture;
    fixture.RunOnGuestThread([](Caller& c) {
      const u32 context = StateOf(c.GetRuntime())
                              .GetAddressSpace()
                              ->SystemHeapAlloc(0x1000, 0x1000, rex::kernel::kSystemHeapPhysical);
      REQUIRE(context != 0);
      c.GetRuntime().GetThreadRegistry().RegisterFiber(
          context, rex::kernel::GuestFiber{nullptr, 0, context, 0, true});
    });
    previous = rex::platform::SetLockOrderHandler(&CountViolation);
  }
  rex::platform::SetLockOrderHandler(previous);
  CHECK(g_violations == 0);
}

namespace {

// XAM micro fiber blocks (17559 817F4A90): stack base +0, +4, limit +8, flags +0x20, LR +0x2C,
// r1 +0x40, r14-r31 from +0xA8, CR +0x138; flags 0x12 also save f14-f31 and v64-v127.
constexpr u32 kMicroBlockSize = 0xA40;
u32 g_bootstrap_block = 0;
std::atomic<int> g_micro_runs{0};
std::atomic<u64> g_micro_r14{0};
std::atomic<u64> g_micro_r1{0};
std::atomic<u32> g_micro_current{0};
std::atomic<bool> g_micro_own_context{false};
PPCContext* g_main_context = nullptr;

void MicroFiberBody(PPCContext& ctx, u8* base) {
  Caller c(ctx, base, rex::kernel::GetCurrent());
  ++g_micro_runs;
  g_micro_r14 = ctx.r14.u64;
  g_micro_r1 = ctx.r1.u64;
  g_micro_current = c.Load32(c.Load32(ctx.r13.u32 + 0x100) + 0x164);
  // The fiber runs with a context of its own, and the thread runs that context.
  g_micro_own_context = &ctx != g_main_context &&
                        rex::kernel::KernelThread::GetCallingThread()->GetThreadState()->GetContext() == &ctx;
  for (int round = 0; round < 2; ++round) {
    Fill(ctx, 0xBAD, -1.0, 0xEE);
    ctx.lr = 0x8200BEEF;
    ctx.r3.u64 = g_bootstrap_block;
    rexshim_XamSwitchToMicroFiber(ctx, base);  // resumed here, not started again
    g_micro_r14 = ctx.r14.u64;
  }
  // Leave the fiber suspended for good: the test ends with it parked.
  ctx.r3.u64 = g_bootstrap_block;
  rexshim_XamSwitchToMicroFiber(ctx, base);
}

}  // namespace

REX_TEST_CASE("micro fibers: XamSwitchToMicroFiber starts, leaves and resumes a fiber",
              "[kernel][fibers]") {
  g_micro_runs = 0;
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    PPCContext& ctx = c.GetContext();
    auto* memory = StateOf(c.GetRuntime()).GetAddressSpace();
    u8* base = memory->GetVirtualMembase();
    const u32 kthread = c.Load32(ctx.r13.u32 + 0x100);
    const u32 stack_base = c.Load32(kthread + 0x5C);
    const u32 stack_limit = c.Load32(kthread + 0x60);
    const u32 stack_alloc_base = static_cast<u32>(
        memory->TranslateVirtual<rex::kernel::X_KTHREAD*>(kthread)->stack_alloc_base);
    const u32 boot = memory->SystemHeapAlloc(kMicroBlockSize);
    const u32 fiber = memory->SystemHeapAlloc(kMicroBlockSize);
    const u32 fiber_stack = memory->SystemHeapAlloc(0x4000);
    REQUIRE(boot != 0);
    REQUIRE(fiber != 0);
    REQUIRE(fiber_stack != 0);
    std::memset(memory->TranslateVirtual(boot), 0, kMicroBlockSize);
    std::memset(memory->TranslateVirtual(fiber), 0, kMicroBlockSize);
    g_bootstrap_block = boot;
    for (const u32 block : {boot, fiber}) {
      c.Store32(block + 0x00, stack_base);
      c.Store32(block + 0x04, stack_alloc_base);
      c.Store32(block + 0x08, stack_limit);
      c.Store32(block + 0x20, 0x12);
    }
    const u32 body =
        StateOf(c.GetRuntime()).GetFunctionDispatcher()->AllocateThunk(&MicroFiberBody, 0);
    REQUIRE(body != 0);
    c.Store32(fiber + 0x2C, body);
    c.Store64(fiber + 0x40, fiber_stack + 0x3F00);
    c.Store64(fiber + 0xA8, 0x7777);  // its r14
    c.Store32(kthread + 0x164, boot);

    const u64 sp = ctx.r1.u64;
    g_main_context = &ctx;
    Fill(ctx, 0x1234, 3.25, 0x5A);
    ctx.SetCR(0x89ABCDEF);
    ctx.lr = 0x82001234;
    ctx.r3.u64 = fiber;
    rexshim_XamSwitchToMicroFiber(ctx, base);

    CHECK(g_micro_runs == 1);
    CHECK(g_micro_r14 == 0x7777);
    CHECK(g_micro_r1 == fiber_stack + 0x3F00);
    CHECK(g_micro_current == fiber);
    CHECK(g_micro_own_context);
    CHECK(rex::kernel::KernelThread::GetCallingThread()->GetThreadState()->GetContext() == &ctx);
    CHECK(c.Load32(kthread + 0x164) == boot);
    CHECK(ctx.r1.u64 == sp);
    for (const auto reg : kGPRs) {
      CHECK((ctx.*reg).u64 == 0x1234);
    }
    for (const auto reg : kFPRs) {
      CHECK((ctx.*reg).f64 == 3.25);
    }
    CHECK(ctx.v64.u64[0] == 0x5A5A5A5A5A5A5A5Aull);
    CHECK(ctx.v127.u64[1] == 0x5A5A5A5A5A5A5A5Aull);
    CHECK(ctx.GetCR() == 0x89ABCDEF);
    CHECK(ctx.lr == 0x82001234);
    CHECK(c.Load32(kthread + 0x5C) == stack_base);
    CHECK(c.Load32(kthread + 0x60) == stack_limit);
    // The fiber's registers as it left them.
    CHECK(rex::memory::load_and_swap<u64>(memory->TranslateVirtual(fiber + 0xA8)) == 0xBAD);
    CHECK(c.Load32(fiber + 0x2C) == 0x8200BEEF);

    // Switching to it again resumes it where it left; it is not started a second time.
    Fill(ctx, 0x4321, 1.5, 0x33);
    ctx.lr = 0x82005678;
    ctx.r3.u64 = fiber;
    rexshim_XamSwitchToMicroFiber(ctx, base);
    CHECK(g_micro_runs == 1);
    CHECK(g_micro_r14 == 0xBAD);
    CHECK(ctx.r14.u64 == 0x4321);
    CHECK(ctx.lr == 0x82005678);
    ctx.fpscr.StoreToHost(rex::ppc::kRoundNearest);
  });
}
