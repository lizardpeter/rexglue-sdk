/**
 * @file        kernel/guest_stack.h
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <functional>
#include <optional>
#include <vector>

#include <rex/platform.h>
#include <rex/result.h>
#include <rex/types.h>

namespace rex::kernel {

class GuestAddressSpace;

/** Bytes in a page of the stack heap, the guard below every guest stack. */
inline constexpr u32 kGuestStackPageSize = 64 * 1024;

inline constexpr u32 kMinimumThreadStackSize = 16 * 1024;

inline constexpr u32 kMinimumFiberStackSize = 12 * 1024;

/** Title default stack when the process block holds none. */
inline constexpr u32 kDefaultGuestStackSize = 64 * 1024;

/** Address range of a guest stack and the TLS block above it. */
struct GuestStack {
  /** First byte of the allocation, the guard page. */
  u32 alloc_base = 0;
  /** Lowest usable stack address (page aligned). */
  u32 limit = 0;
  /** Highest stack address, where the TLS block starts (page aligned). */
  u32 base = 0;
};

/**
 * Resolves the stack size a caller asked for.
 *
 * @param requested Requested stack bytes, 0 for the title default.
 * @param guest_default The title default from the process block, 0 for kDefaultGuestStackSize.
 * @param minimum The smallest size the caller allows.
 * @return The size rounded up to 4 KB and raised to the minimum.
 */
[[nodiscard]] u32 ResolveGuestStackSize(u32 requested, u32 guest_default, u32 minimum);

/**
 * Resolves the TLS slot count of a process.
 *
 * @param xex_slot_count The XEX slot count, 0 when the header is missing.
 * @return The slot count, rounded up to a multiple of 4 and at most 256.
 */
[[nodiscard]] u32 ResolveTLSSlotCount(u32 xex_slot_count);

/**
 * Allocates a guest stack in the stack range.
 *
 * @param size Stack bytes from ResolveGuestStackSize.
 * @param tls_size Bytes of TLS block placed above the stack.
 * @param title_memory True when the pages count against the title memory budget.
 * @return The stack, or an error when the range or the budget has no room.
 */
[[nodiscard]] Result<GuestStack> AllocateGuestStack(GuestAddressSpace& memory, u32 size,
                                                    u32 tls_size, bool title_memory);

/**
 * Releases a stack from AllocateGuestStack.
 *
 * @param alloc_base The first byte of the stack allocation, 0 for none.
 */
void FreeGuestStack(GuestAddressSpace& memory, u32 alloc_base);

/**
 * Lists the return addresses of the functions on a guest stack, the innermost caller first.
 *
 * Every frame starts with the address of its caller's frame. A function stores its link register
 * 8 bytes below its caller's frame, so a leaf's slot, which it never writes, may hold an old value.
 *
 * @param frame The guest r1.
 * @param read Reads a big endian word, or nothing where no memory is mapped.
 * @param limit The most addresses to return.
 */
[[nodiscard]] std::vector<u32> GuestReturnAddresses(
    u32 frame, const std::function<std::optional<u32>(u32)>& read, size_t limit = 32);

}  // namespace rex::kernel
