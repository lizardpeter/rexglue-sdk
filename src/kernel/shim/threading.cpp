/**
 * @file        kernel/shim/threading.cpp
 * @brief       Shim fiber routines
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include <algorithm>
#include <cstring>
#include <memory>
#include <tuple>

#include <simde/x86/ssse3.h>

#include <rex/kernel/types/thread.h>
#include <rex/memory/mapped_ptr.h>
#include <rex/ppc/seh.h>
#include <rex/platform/perf.h>
#include <rex/logging/log_category.h>
#include "kernel/categories.h"
#include <rex/ppc/hook.h>
#include "kernel/shim/function.h"
#include <rex/kernel/thread_registry.h>
#include <rex/types.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/heap.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/types/status.h>
#include <rex/platform/thread.h>
#include "kernel/guest_stack.h"
#include <rex/kernel/thread_state.h>
#include <rex/memory/endian.h>
#include <rex/ppc/vmx.h>
#include "kernel/title_state.h"
#include "kernel/thread_registry.h"
#include "kernel/kernel.h"

namespace rex::kernel::shim {
using namespace rex::kernel;

namespace {

struct GuestThreadPtrs {
  X_KTHREAD* kthread;
  X_KPCR* pcr;
  PPCContext* ctx;
  kernel::GuestAddressSpace* mem;
};

GuestThreadPtrs GetGuestThreadPtrs(KernelThread* thread) {
  auto* ctx = thread->GetThreadState()->GetContext();
  auto* mem = StateOf(thread->GetRuntime()).GetAddressSpace();
  auto* pcr = mem->TranslateVirtual<X_KPCR*>(static_cast<u32>(ctx->r13.u64));
  auto* kthread =
      mem->TranslateVirtual<X_KTHREAD*>(static_cast<u32>(pcr->prcb_data.current_thread));
  return {kthread, pcr, ctx, mem};
}

void UpdateGuestStackPointers(X_KTHREAD* kthread, X_KPCR* pcr, PPCContext* ctx, u32 sp,
                              u32 stack_alloc_base, u32 stack_base, u32 stack_limit) {
  kthread->stack_alloc_base = stack_alloc_base;
  kthread->stack_base = stack_base;
  kthread->stack_limit = stack_limit;
  pcr->stack_base_ptr = stack_base;
  pcr->stack_end_ptr = stack_limit;
  ctx->r1.u64 = sp;
}

struct FiberEntryData {
  PPCFunc* start_fn;
  u32 guest_fiber_addr;
  TitleRuntime* runtime;
};

static void FiberEntryPoint(void* raw_arg) {
  auto args = std::unique_ptr<FiberEntryData>(static_cast<FiberEntryData*>(raw_arg));
  auto* thread = KernelThread::GetCallingThread();
  auto* mem = StateOf(*args->runtime).GetAddressSpace();
  PPCContext& ctx = *thread->GetThreadState()->GetContext();
  ctx.fpscr.SetCSR(ctx.fpscr.csr);

  auto* fiber = mem->TranslateVirtual<X_FIBER_CONTEXT*>(args->guest_fiber_addr);
  ctx.r3.u64 = static_cast<u32>(fiber->fiber_data);
#if !REX_PLATFORM_WIN32
  rex::platform::GetSEHThreadState().top = nullptr;
#endif

  try {
    args->start_fn(ctx, mem->GetVirtualMembase());
  } catch (const rex::ThreadStop& stop) {
    thread->RequestStop(stop.exit_code);
  }

  if (thread->GetMainFiber()) {
    REX_PROFILE_FIBER_LEAVE();
    rex::platform::Fiber::SwitchTo(thread->GetMainFiber());
  }
  REXKRNL_WARN("FiberEntryPoint: fiber function returned with no main fiber, terminating");
  std::terminate();
}

/**
 * Converts the fiber of a thread back to a plain thread.
 *
 * @return 1 on success, 0 when the thread is not a fiber.
 */
u32 ResetThreadFiber(KernelThread* thread) {
  TitleRuntime& runtime = thread->GetRuntime();
  auto [kthread, pcr, ctx, mem] = GetGuestThreadPtrs(thread);

  u32 fiber_addr = kthread->fiber_ptr;
  if (!fiber_addr) {
    // ERROR_ALREADY_THREAD
    kthread->last_error = 0x501;
    return 0;
  }

  auto info = runtime.GetThreadRegistry().FindFiber(fiber_addr);
  if (info) {
    info->host_fiber->Destroy();
    runtime.GetThreadRegistry().UnregisterFiber(fiber_addr);
  }

  kthread->fiber_ptr = 0u;
  // Cleared after Destroy so ~KernelThread does not destroy it again.
  thread->SetMainFiber(nullptr);
  mem->SystemHeapFree(fiber_addr);

  return 1;
}

}  // namespace

REX_SHIM_FN(ConvertThreadToFiber, u32, MappedVoid lpParameter) {
  auto* thread = KernelThread::GetCallingThread();
  TitleRuntime& runtime = thread->GetRuntime();
  auto [kthread, pcr, ctx, mem] = GetGuestThreadPtrs(thread);

  if (kthread->fiber_ptr) {
    // ERROR_ALREADY_FIBER
    kthread->last_error = 0x500;
    return 0;
  }

  u32 buf_addr = mem->SystemHeapAlloc(sizeof(X_FIBER_CONTEXT));
  if (!buf_addr) {
    // ERROR_NOT_ENOUGH_MEMORY
    kthread->last_error = 8;
    return 0;
  }
  auto* fiber = mem->TranslateVirtual<X_FIBER_CONTEXT*>(buf_addr);
  std::memset(fiber, 0, sizeof(X_FIBER_CONTEXT));

  fiber->fiber_data = lpParameter.GetGuestAddress();
  fiber->stack_alloc_base = kthread->stack_alloc_base;
  fiber->stack_base = kthread->stack_base;
  fiber->stack_limit = kthread->stack_limit;
  fiber->sp_save = ctx->r1.u64;

  kthread->fiber_ptr = buf_addr;

  auto* host_fiber = thread->GetMainFiber();
  if (!host_fiber) {
    host_fiber = rex::platform::Fiber::ConvertCurrentThread();
    thread->SetMainFiber(host_fiber);
  }

  runtime.GetThreadRegistry().RegisterFiber(
      buf_addr, GuestFiber{host_fiber, kernel::GetCurrentState().fiber_count++, buf_addr, 0, true});

  REXKRNL_DEBUG("ConvertThreadToFiber: fiber={:#010x} param={:#010x}", buf_addr,
                lpParameter.GetGuestAddress());
  return buf_addr;
}

REX_SHIM_FN(ConvertFiberToThread, u32) {
  auto* thread = KernelThread::GetCallingThread();
  auto result = ResetThreadFiber(thread);
  if (result) {
    REXKRNL_DEBUG("ConvertFiberToThread: success");
  }
  return result;
}

REX_SHIM_FN(CreateFiber, u32, u32 dwStackSize, u32 lpStartAddress, MappedVoid lpParameter) {
  auto* thread = KernelThread::GetCallingThread();
  TitleRuntime& runtime = thread->GetRuntime();
  auto* mem = StateOf(runtime).GetAddressSpace();
  auto [kthread, pcr, ctx, _mem] = GetGuestThreadPtrs(thread);

  const auto* process =
      mem->TranslateVirtual<const X_KPROCESS*>(static_cast<u32>(kthread->process));
  const u32 guest_stack_size =
      ResolveGuestStackSize(dwStackSize, process->kernel_stack_size, kMinimumFiberStackSize);
  Result<GuestStack> stack = AllocateGuestStack(*mem, guest_stack_size, 0, true);
  if (!stack) {
    // ERROR_NOT_ENOUGH_MEMORY
    kthread->last_error = 8;
    return 0;
  }
  const u32 stack_top = stack->base;
  const u32 stack_bottom = stack->limit;
  const u32 initial_sp = stack_top - 0x50;
  std::memset(mem->TranslateVirtual(initial_sp), 0, 0x50);

  PPCFunc* start_fn = StateOf(runtime).GetFunctionDispatcher()->GetFunction(lpStartAddress);

  u32 buf_addr = mem->SystemHeapAlloc(sizeof(X_FIBER_CONTEXT));
  if (!buf_addr) {
    FreeGuestStack(*mem, stack->alloc_base);
    kthread->last_error = 8;
    return 0;
  }
  auto* fiber = mem->TranslateVirtual<X_FIBER_CONTEXT*>(buf_addr);
  std::memset(fiber, 0, sizeof(X_FIBER_CONTEXT));

  fiber->fiber_data = lpParameter.GetGuestAddress();
  fiber->stack_alloc_base = stack_top;
  fiber->stack_base = stack_top;
  fiber->stack_limit = stack_bottom;
  fiber->sp_save = initial_sp;

  size_t host_stack =
      std::max(static_cast<size_t>(guest_stack_size), static_cast<size_t>(256u * 1024u));
  auto args_owner = std::make_unique<FiberEntryData>(FiberEntryData{
      start_fn,
      buf_addr,
      &runtime,
  });
  auto* host_fiber = rex::platform::Fiber::Create(host_stack, FiberEntryPoint, args_owner.get());
  if (host_fiber) {
    std::ignore = args_owner.release();
  }

  runtime.GetThreadRegistry().RegisterFiber(
      buf_addr, GuestFiber{host_fiber, kernel::GetCurrentState().fiber_count++, buf_addr,
                           stack->alloc_base, false});

  REXKRNL_DEBUG("CreateFiber: fiber={:#010x} start={:#010x} stack={:#x} param={:#010x}", buf_addr,
                lpStartAddress, guest_stack_size, lpParameter.GetGuestAddress());
  return buf_addr;
}

REX_SHIM_FN(DeleteFiber, void, MappedVoid lpFiber) {
  auto* thread = KernelThread::GetCallingThread();
  TitleRuntime& runtime = thread->GetRuntime();
  auto* mem = StateOf(runtime).GetAddressSpace();
  auto [kthread, pcr, ctx, _mem] = GetGuestThreadPtrs(thread);
  u32 fiber_addr = lpFiber.GetGuestAddress();

  if (static_cast<u32>(kthread->fiber_ptr) == fiber_addr) {
    REXKRNL_DEBUG("DeleteFiber: self delete fiber={:#010x}", fiber_addr);
    REX_PROFILE_FIBER_LEAVE();
    ResetThreadFiber(thread);
    thread->Exit(1);
    return;
  }

  REXKRNL_DEBUG("DeleteFiber: fiber={:#010x}", fiber_addr);

  auto info = runtime.GetThreadRegistry().FindFiber(fiber_addr);
  if (info) {
    if (!info->is_thread_fiber) {
      FreeGuestStack(*mem, info->guest_stack_bottom);
    }
    if (info->host_fiber) {
      info->host_fiber->Destroy();
    }
    runtime.GetThreadRegistry().UnregisterFiber(fiber_addr);
  }
  mem->SystemHeapFree(fiber_addr);
}

REX_SHIM_FN(SwitchToFiber, void, MappedVoid lpFiber) {
  auto* thread = KernelThread::GetCallingThread();
  TitleRuntime& runtime = thread->GetRuntime();
  auto* mem = StateOf(runtime).GetAddressSpace();
  auto [kthread, pcr, ctx, _mem] = GetGuestThreadPtrs(thread);
  u32 target_addr = lpFiber.GetGuestAddress();

  auto target_info = runtime.GetThreadRegistry().FindFiber(target_addr);
  if (!target_info || !target_info->host_fiber) {
    REXKRNL_WARN("SwitchToFiber: no valid fiber for {:#010x}, skipping", target_addr);
    return;
  }

  u32 current_addr = static_cast<u32>(kthread->fiber_ptr);
  if (current_addr) {
    auto* current_fiber = mem->TranslateVirtual<X_FIBER_CONTEXT*>(current_addr);
    ctx->SaveNonVolatiles(current_fiber->register_save_area);
    current_fiber->sp_save = ctx->r1.u64;
    current_fiber->cr_save = ctx->GetCR();
    current_fiber->lr_save = static_cast<u32>(ctx->lr);
  }

  kthread->fiber_ptr = target_addr;

  auto* target_fiber = mem->TranslateVirtual<X_FIBER_CONTEXT*>(target_addr);
  ctx->RestoreNonVolatiles(target_fiber->register_save_area);
  ctx->SetCR(target_fiber->cr_save);
  ctx->lr = target_fiber->lr_save;
  UpdateGuestStackPointers(kthread, pcr, ctx, static_cast<u32>(target_fiber->sp_save),
                           static_cast<u32>(target_fiber->stack_alloc_base),
                           static_cast<u32>(target_fiber->stack_base),
                           static_cast<u32>(target_fiber->stack_limit));

  if (target_info->host_fiber == thread->GetMainFiber()) {
    REX_PROFILE_FIBER_LEAVE();
  } else {
    REX_PROFILE_FIBER_ENTER(runtime.GetThreadRegistry().GetOrCreateFiberName(
        target_info->uid, thread->GetName().c_str()));
  }

#if !REX_PLATFORM_WIN32
  rex::platform::SEHScope* const scope = rex::platform::GetSEHThreadState().top;
#endif
  rex::platform::Fiber::SwitchTo(target_info->host_fiber);
#if !REX_PLATFORM_WIN32
  rex::platform::GetSEHThreadState().top = scope;
#endif
  ctx->fpscr.SetCSR(ctx->fpscr.csr);
  KernelThread::CheckStop();
}


namespace {

// XAM's micro fiber block, as its context switch (17559 817F4A90, after CreateMicroFiber and
// SwitchToMicroFiber in the 2015 reference) reads and writes it.
constexpr u32 kMicroFiberStackBase = 0x00;
constexpr u32 kMicroFiberStackAllocBase = 0x04;
constexpr u32 kMicroFiberStackLimit = 0x08;
constexpr u32 kMicroFiberFlags = 0x20;
constexpr u32 kMicroFiberLr = 0x2C;
constexpr u32 kMicroFiberSp = 0x40;
constexpr u32 kMicroFiberGpr14 = 0xA8;
constexpr u32 kMicroFiberCr = 0x138;
constexpr u32 kMicroFiberFpscr = 0x140;
constexpr u32 kMicroFiberFpr14 = 0x1B8;
constexpr u32 kMicroFiberVr64 = 0x660;
constexpr u32 kMicroFiberFloatFlag = 0x2;   // f14-f31 and the FPSCR
constexpr u32 kMicroFiberVectorFlag = 0x10; // v64-v127, only with the float flag
constexpr u32 kKThreadMicroFiber = 0x164;
constexpr size_t kMicroFiberHostStack = 1024 * 1024;

u8* GuestBytes(kernel::GuestAddressSpace* mem, u32 address) {
  return mem->TranslateVirtual(address);
}

u32 LoadU32(kernel::GuestAddressSpace* mem, u32 address) {
  return rex::memory::load_and_swap<u32>(GuestBytes(mem, address));
}

void SaveMicroFiber(kernel::GuestAddressSpace* mem, PPCContext& ctx, u32 fiber) {
  const u32 flags = LoadU32(mem, fiber + kMicroFiberFlags);
  rex::memory::store_and_swap<u64>(GuestBytes(mem, fiber + kMicroFiberSp), ctx.r1.u64);
  const PPCRegister* gpr = &ctx.r14;
  for (u32 i = 0; i < 18; ++i) {
    rex::memory::store_and_swap<u64>(GuestBytes(mem, fiber + kMicroFiberGpr14 + 8 * i),
                                     gpr[i].u64);
  }
  rex::memory::store_and_swap<u32>(GuestBytes(mem, fiber + kMicroFiberCr), ctx.GetCR());
  rex::memory::store_and_swap<u32>(GuestBytes(mem, fiber + kMicroFiberLr),
                                   static_cast<u32>(ctx.lr));
  if (!(flags & kMicroFiberFloatFlag)) {
    return;
  }
  const PPCRegister* fpr = &ctx.f14;
  for (u32 i = 0; i < 18; ++i) {
    rex::memory::store_and_swap<u64>(GuestBytes(mem, fiber + kMicroFiberFpr14 + 8 * i),
                                     fpr[i].u64);
  }
  rex::memory::store_and_swap<u64>(GuestBytes(mem, fiber + kMicroFiberFpscr),
                                   ctx.fpscr.LoadFromHost());
  if (!(flags & kMicroFiberVectorFlag)) {
    return;
  }
  const PPCVRegister* vr = &ctx.v64;
  for (u32 i = 0; i < 64; ++i) {
    // As stvx128 stores a register.
    simde_mm_store_si128(
        reinterpret_cast<simde__m128i*>(GuestBytes(mem, fiber + kMicroFiberVr64 + 16 * i)),
        simde_mm_shuffle_epi8(simde_mm_load_si128(reinterpret_cast<const simde__m128i*>(vr[i].u8)),
                              simde_mm_load_si128(
                                  reinterpret_cast<const simde__m128i*>(rex::ppc::simd::kVectorMaskL))));
  }
}

void LoadMicroFiber(kernel::GuestAddressSpace* mem, PPCContext& ctx, u32 fiber) {
  const u32 flags = LoadU32(mem, fiber + kMicroFiberFlags);
  if (flags & kMicroFiberFloatFlag) {
    if (flags & kMicroFiberVectorFlag) {
      PPCVRegister* vr = &ctx.v64;
      for (u32 i = 0; i < 64; ++i) {
        // As lvx128 loads a register.
        simde_mm_store_si128(
            reinterpret_cast<simde__m128i*>(vr[i].u8),
            simde_mm_shuffle_epi8(
                simde_mm_load_si128(reinterpret_cast<const simde__m128i*>(
                    GuestBytes(mem, fiber + kMicroFiberVr64 + 16 * i))),
                simde_mm_load_si128(reinterpret_cast<const simde__m128i*>(rex::ppc::simd::kVectorMaskL))));
      }
    }
    PPCRegister* fpr = &ctx.f14;
    for (u32 i = 0; i < 18; ++i) {
      fpr[i].u64 =
          rex::memory::load_and_swap<u64>(GuestBytes(mem, fiber + kMicroFiberFpr14 + 8 * i));
    }
    ctx.fpscr.StoreToHost(static_cast<u32>(
        rex::memory::load_and_swap<u64>(GuestBytes(mem, fiber + kMicroFiberFpscr))));
  }
  ctx.SetCR(LoadU32(mem, fiber + kMicroFiberCr));
  ctx.lr = LoadU32(mem, fiber + kMicroFiberLr);
  PPCRegister* gpr = &ctx.r14;
  for (u32 i = 0; i < 18; ++i) {
    gpr[i].u64 =
        rex::memory::load_and_swap<u64>(GuestBytes(mem, fiber + kMicroFiberGpr14 + 8 * i));
  }
}

struct MicroFiberStart {
  TitleRuntime* runtime;
  ::PPCContext* context;
  u32 entry;
};

ThreadRegistry& Registry(TitleRuntime& runtime) {
  return static_cast<ThreadRegistry&>(runtime.GetThreadRegistry());
}

/** A micro fiber's first run: the guest code its saved return address names. */
void MicroFiberEntryPoint(void* raw_arg) {
  auto start = std::unique_ptr<MicroFiberStart>(static_cast<MicroFiberStart*>(raw_arg));
  auto* thread = KernelThread::GetCallingThread();
  auto* mem = StateOf(*start->runtime).GetAddressSpace();
  PPCContext& ctx = *start->context;
  ctx.fpscr.SetCSR(ctx.fpscr.csr);
#if !REX_PLATFORM_WIN32
  rex::platform::GetSEHThreadState().top = nullptr;
#endif
  PPCFunc* entry = StateOf(*start->runtime).GetFunctionDispatcher()->GetFunction(start->entry);
  if (!entry) {
    REXKRNL_FATAL("XamSwitchToMicroFiber: no function at the new fiber's start {:#010x}",
                  start->entry);
  }
  try {
    entry(ctx, mem->GetVirtualMembase());
  } catch (const rex::ThreadStop& stop) {
    // The thread stops: unwind it from its own host stack.
    thread = KernelThread::GetCallingThread();
    thread->RequestStop(stop.exit_code);
    thread->GetThreadState()->SetContext(nullptr);
    if (thread->GetMainFiber()) {
      rex::platform::Fiber::SwitchTo(thread->GetMainFiber());
    }
    std::terminate();
  }
  // The start trampoline ends in KeBugCheck; a micro fiber never returns.
  REXKRNL_FATAL("XamSwitchToMicroFiber: the fiber started at {:#010x} returned", start->entry);
}

}  // namespace

/**
 * XAM's micro fiber context switch (17559 817F4A90). The original saves the running fiber's
 * non-volatile registers, stack pointer, CR and LR into the fiber block KTHREAD +0x164 names
 * (f14-f31, the FPSCR and v64-v127 too when the block's flags ask), loads the target's
 * (r3), stores the target in KTHREAD +0x164 and ends in KeSetCurrentStackPointers, which
 * continues at the target's saved LR on the target's stack. Recompiled code cannot jump into
 * another call stack, so each micro fiber runs on a host fiber with a context of its own: the
 * running one is parked by its block and the target's is resumed, or started at its saved LR
 * when it has not run. The CoroutineScheduler resumes coroutines from whichever thread runs its
 * next cycle (MmDoubleMapMemory maps a coroutine's stack pages under that thread's stack), so
 * the parked fibers belong to the runtime, and the resumed context takes the running thread's
 * r13 and thread state, which the original leaves to the thread too.
 */
REX_SHIM_FN_RAW(XamSwitchToMicroFiber) {
  auto* thread = KernelThread::GetCallingThread();
  TitleRuntime& runtime = thread->GetRuntime();
  ThreadRegistry& registry = Registry(runtime);
  auto* mem = StateOf(runtime).GetAddressSpace();
  auto [kthread, pcr, thread_ctx, _mem] = GetGuestThreadPtrs(thread);
  const u32 kthread_address = static_cast<u32>(pcr->prcb_data.current_thread);
  const u32 current = LoadU32(mem, kthread_address + kKThreadMicroFiber);
  const u32 target = static_cast<u32>(ctx.r3.u64);
  if (!current || !target) {
    REXKRNL_FATAL("XamSwitchToMicroFiber: current {:#010x} target {:#010x}", current, target);
  }
  if (current == target) {
    REXKRNL_FATAL("XamSwitchToMicroFiber: switch from fiber {:#010x} to itself", current);
  }

  SaveMicroFiber(mem, ctx, current);
  registry.ParkMicroFiber(current, {rex::platform::Fiber::GetCurrent(), &ctx, ctx.r1.u64,
                                    static_cast<u32>(ctx.lr)});

  const u64 target_sp = rex::memory::load_and_swap<u64>(GuestBytes(mem, target + kMicroFiberSp));
  const u32 target_lr = LoadU32(mem, target + kMicroFiberLr);
  ThreadRegistry::MicroFiber next;
  if (auto parked = registry.TakeMicroFiber(target)) {
    // A parked context resumes only where its fiber left; a block that now holds another
    // start (its old fiber deleted and the block reused) starts afresh.
    if (parked->sp == target_sp && parked->lr == target_lr) {
      next = *parked;
    } else {
      registry.DiscardMicroFiber(*parked);
    }
  }
  if (!next.host_fiber) {
    auto start = std::make_unique<MicroFiberStart>(MicroFiberStart{&runtime, nullptr, target_lr});
    next = registry.CreateMicroFiber(ctx, MicroFiberEntryPoint, start.get(), kMicroFiberHostStack);
    if (!next.host_fiber) {
      REXKRNL_FATAL("XamSwitchToMicroFiber: no host fiber for micro fiber {:#010x}", target);
    }
    start->context = next.context;
    std::ignore = start.release();
  }

  PPCContext& to = *next.context;
  // The thread's own registers stay with the thread.
  to.r13 = ctx.r13;
  to.thread_state = ctx.thread_state;
  to.msr = ctx.msr;
  to.r3 = ctx.r3;
  LoadMicroFiber(mem, to, target);
  rex::memory::store_and_swap<u32>(GuestBytes(mem, kthread_address + kKThreadMicroFiber), target);
  // KeSetCurrentStackPointers(sp, thread, +4, +0, +8), as the original calls it.
  UpdateGuestStackPointers(kthread, pcr, &to, static_cast<u32>(target_sp),
                           LoadU32(mem, target + kMicroFiberStackAllocBase),
                           LoadU32(mem, target + kMicroFiberStackBase),
                           LoadU32(mem, target + kMicroFiberStackLimit));
  thread->GetThreadState()->SetContext(&to);

#if !REX_PLATFORM_WIN32
  rex::platform::SEHScope* const scope = rex::platform::GetSEHThreadState().top;
#endif
  rex::platform::Fiber::SwitchTo(next.host_fiber);
#if !REX_PLATFORM_WIN32
  rex::platform::GetSEHThreadState().top = scope;
#endif
  // Resumed, perhaps on another thread: the switch that resumed this fiber loaded its registers
  // and made its context the running one.
  ctx.fpscr.SetCSR(ctx.fpscr.csr);
  KernelThread::CheckStop();
}

}  // namespace rex::kernel::shim
