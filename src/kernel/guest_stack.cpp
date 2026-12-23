#include "kernel/guest_stack.h"

#include <algorithm>

#include <rex/logging/log_category.h>
#include <rex/math.h>
#include <rex/kernel/types/status.h>
#include <rex/kernel/heap.h>
#include <rex/kernel/object/kernel_thread.h>

namespace rex::kernel {

u32 ResolveGuestStackSize(u32 requested, u32 guest_default, u32 minimum) {
  const u32 fallback = guest_default ? guest_default : kDefaultGuestStackSize;
  const u32 size = requested ? requested : fallback;
  return std::max(rex::RoundUpNonZero(size, 4096u), minimum);
}

u32 ResolveTLSSlotCount(u32 xex_slot_count) {
  constexpr u32 kMaximumSlots = 256;
  if (xex_slot_count > kMaximumSlots) {
    REXSYS_ERROR("TLS slot count {} exceeds the {} slot process bitmap", xex_slot_count,
                 kMaximumSlots);
  }
  return std::min(rex::RoundUp(xex_slot_count, 4u), kMaximumSlots);
}

Result<GuestStack> AllocateGuestStack(GuestAddressSpace& memory, u32 size, u32 tls_size,
                                      bool title_memory) {
  BaseHeap* heap = memory.LookupHeap(KernelThread::kStackAddressRangeBegin);
  size = rex::RoundUpNonZero(size, 4096u);
  // The TLS block takes whole 4 KiB pages above the stack base, so the base and the limit
  // (base - size) are page aligned like the kernel's StackBase and StackLimit: XAM's micro
  // fibers (BootstrapMicroFiber, SwitchToMicroFiber) double map the thread's stack pages from
  // KTHREAD StackLimit with MmDoubleMapMemory, which takes page-aligned addresses.
  tls_size = rex::RoundUp(tls_size, 4096u);
  const u32 committed_size = rex::RoundUpNonZero(size + tls_size, kGuestStackPageSize);
  const u32 alloc_size = committed_size + kGuestStackPageSize;
  u32 alloc_base = 0;
  if (!heap->AllocRange(KernelThread::kStackAddressRangeBegin, KernelThread::kStackAddressRangeEnd,
                        alloc_size, kGuestStackPageSize, kMemoryAllocationReserve,
                        kMemoryProtectNoAccess, false, &alloc_base)) {
    return Err<GuestStack>(StatusError(X_STATUS_NO_MEMORY));
  }
  const u32 commit =
      kMemoryAllocationCommit | (title_memory ? static_cast<u32>(kMemoryAllocationTitle) : 0u);
  const u32 read_write = kMemoryProtectRead | kMemoryProtectWrite;
  if (!heap->AllocFixed(alloc_base + kGuestStackPageSize, committed_size, kGuestStackPageSize,
                        commit, read_write) ||
      !heap->AllocFixed(alloc_base, kGuestStackPageSize, kGuestStackPageSize,
                        kMemoryAllocationCommit, read_write) ||
      !heap->Protect(alloc_base, kGuestStackPageSize, kMemoryProtectNoAccess)) {
    heap->Release(alloc_base);
    return Err<GuestStack>(StatusError(X_STATUS_NO_MEMORY));
  }
  const u32 top = alloc_base + alloc_size;
  memory.Fill(alloc_base + kGuestStackPageSize, committed_size - tls_size, 0xBE);
  return GuestStack{alloc_base, top - tls_size - size, top - tls_size};
}

void FreeGuestStack(GuestAddressSpace& memory, u32 alloc_base) {
  if (alloc_base) {
    memory.LookupHeap(alloc_base)->Release(alloc_base);
  }
}

std::vector<u32> GuestReturnAddresses(u32 frame, const std::function<std::optional<u32>(u32)>& read,
                                      size_t limit) {
  std::vector<u32> found;
  while (found.size() < limit) {
    const std::optional<u32> caller = read(frame);
    // The chain only grows toward the stack base; the outermost frame holds 0.
    if (!caller || *caller <= frame) break;
    const std::optional<u32> address = read(*caller - 8);
    if (!address) break;
    found.push_back(*address);
    frame = *caller;
  }
  return found;
}

}  // namespace rex::kernel
