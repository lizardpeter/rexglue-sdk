/**
 * @file        tests/unit/kernel/memory_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"

#include <rex/kernel/types/status.h>
#include <rex/kernel/thread_state.h>

#include "kernel_fixture.h"

using rex::test::Caller;
using rex::test::KernelFixture;

namespace {
constexpr u32 kMemCommit = 0x1000;
constexpr u32 kMemReserve = 0x2000;
constexpr u32 kMemDecommit = 0x4000;
constexpr u32 kMemRelease = 0x8000;
constexpr u32 kMemReset = 0x80000;
constexpr u32 kMemTopDown = 0x100000;
constexpr u32 kMemNoZero = 0x800000;
constexpr u32 kPageNoAccess = 0x01;
constexpr u32 kPageReadOnly = 0x02;
constexpr u32 kPageReadWrite = 0x04;
constexpr u32 kPageSize = 0x10000;
constexpr u32 kStateOffset = 16;
}  // namespace

REX_TEST_CASE("memory: a reset leaves committed pages committed", "[kernel][memory]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 base_ptr = c.Alloc(4);
    const u32 size_ptr = c.Alloc(4);
    c.Store32(base_ptr, 0);
    c.Store32(size_ptr, kPageSize);
    CHECKED_ELSE(c.Kernel("NtAllocateVirtualMemory",
                          {base_ptr, size_ptr, kMemCommit | kMemReserve, kPageReadWrite, 0}) == 0) {
      FAIL_CHECK("the check above failed");
      return;
    }
    const u32 base = c.Load32(base_ptr);
    c.Store32(size_ptr, kPageSize);
    CHECK(c.Kernel("NtAllocateVirtualMemory", {base_ptr, size_ptr, kMemReset, kPageReadWrite, 0}) ==
          0);
    CHECK(c.Load32(base_ptr) == base);
    const u32 info = c.Alloc(28);
    REQUIRE(c.Kernel("NtQueryVirtualMemory", {base, info, 0}) == 0);
    CHECK(c.Load32(info + kStateOffset) == kMemCommit);
  });
}

REX_TEST_CASE("memory: an address outside every heap fails instead of reaching a null heap",
              "[kernel][memory]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    constexpr u32 kUnmapped = 0x7F100000;
    constexpr u32 kUnmappedHigh = 0xFFE00000;
    const u32 base_ptr = c.Alloc(4);
    const u32 size_ptr = c.Alloc(4);
    const u32 old_ptr = c.Alloc(4);
    for (const u32 address : {kUnmapped, kUnmappedHigh}) {
      c.Store32(base_ptr, address);
      c.Store32(size_ptr, kPageSize);
      CHECK(c.Kernel("NtProtectVirtualMemory", {base_ptr, size_ptr, kPageReadWrite, old_ptr, 0}) ==
            rex::kernel::X_STATUS_INVALID_PARAMETER);
      c.Store32(base_ptr, address);
      c.Store32(size_ptr, 0);
      CHECK(c.Kernel("NtFreeVirtualMemory", {base_ptr, size_ptr, kMemRelease, 0}) ==
            rex::kernel::X_STATUS_MEMORY_NOT_ALLOCATED);
      c.Kernel("MmFreePhysicalMemory", {0, address});
      CHECK(c.Kernel("MmQueryAddressProtect", {address}) == 0);
      CHECK(c.Kernel("MmQueryAllocationSize", {address}) == 0);
    }
  });
}

REX_TEST_CASE("memory: regions 0 to 3 use the guest heap and larger values are rejected",
              "[kernel][memory]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 base_ptr = c.Alloc(4);
    const u32 size_ptr = c.Alloc(4);
    const u32 old_ptr = c.Alloc(4);
    for (const u32 region : {0u, 1u, 2u, 3u}) {
      c.Store32(base_ptr, 0);
      c.Store32(size_ptr, kPageSize);
      CHECKED_ELSE(
          c.Kernel("NtAllocateVirtualMemory",
                   {base_ptr, size_ptr, kMemCommit | kMemReserve, kPageReadWrite, region}) == 0) {
        FAIL_CHECK("the check above failed");
        return;
      }
      CHECK(c.Kernel("NtProtectVirtualMemory",
                     {base_ptr, size_ptr, kPageReadWrite, old_ptr, region}) == 0);
      c.Store32(size_ptr, 0);
      CHECK(c.Kernel("NtFreeVirtualMemory", {base_ptr, size_ptr, kMemRelease, region}) == 0);
    }
    for (const u32 region : {4u, 0x100u, 0xFFFFFFFFu}) {
      c.Store32(base_ptr, 0);
      c.Store32(size_ptr, kPageSize);
      CHECK(c.Kernel("NtAllocateVirtualMemory",
                     {base_ptr, size_ptr, kMemCommit | kMemReserve, kPageReadWrite, region}) ==
            rex::kernel::X_STATUS_INVALID_PARAMETER);
      CHECK(c.Load32(base_ptr) == 0);
      CHECK(c.Kernel("NtProtectVirtualMemory",
                     {base_ptr, size_ptr, kPageReadWrite, old_ptr, region}) ==
            rex::kernel::X_STATUS_INVALID_PARAMETER);
      CHECK(c.Kernel("NtFreeVirtualMemory", {base_ptr, size_ptr, kMemRelease, region}) ==
            rex::kernel::X_STATUS_INVALID_PARAMETER);
    }
  });
}

REX_TEST_CASE("memory: an allocation type outside the accepted set is rejected",
              "[kernel][memory]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 base_ptr = c.Alloc(4);
    const u32 size_ptr = c.Alloc(4);
    for (const u32 type :
         {0u, kMemDecommit, kMemRelease, kMemCommit | kMemDecommit, kMemReserve | 0x80000000u,
          kMemReset | kMemCommit, kMemReset | kMemTopDown, kMemTopDown, kMemNoZero}) {
      INFO(type);
      c.Store32(base_ptr, 0);
      c.Store32(size_ptr, kPageSize);
      CHECK(c.Kernel("NtAllocateVirtualMemory", {base_ptr, size_ptr, type, kPageReadWrite, 0}) ==
            rex::kernel::X_STATUS_INVALID_PARAMETER);
      CHECK(c.Load32(base_ptr) == 0);
    }
  });
}

REX_TEST_CASE("memory: top down and no zero allocations are accepted", "[kernel][memory]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 low_ptr = c.Alloc(4);
    const u32 high_ptr = c.Alloc(4);
    const u32 size_ptr = c.Alloc(4);
    c.Store32(low_ptr, 0);
    c.Store32(size_ptr, kPageSize);
    CHECK(c.Kernel("NtAllocateVirtualMemory",
                   {low_ptr, size_ptr, kMemCommit | kMemReserve, kPageReadWrite, 0}) == 0);
    c.Store32(high_ptr, 0);
    c.Store32(size_ptr, kPageSize);
    CHECK(c.Kernel("NtAllocateVirtualMemory",
                   {high_ptr, size_ptr, kMemCommit | kMemReserve | kMemTopDown | kMemNoZero,
                    kPageReadWrite, 0}) == 0);
    CHECK(c.Load32(high_ptr) > c.Load32(low_ptr));
  });
}

REX_TEST_CASE("memory: a free type other than decommit or release is rejected",
              "[kernel][memory]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 base_ptr = c.Alloc(4);
    const u32 size_ptr = c.Alloc(4);
    c.Store32(base_ptr, 0);
    c.Store32(size_ptr, kPageSize);
    REQUIRE(c.Kernel("NtAllocateVirtualMemory",
                     {base_ptr, size_ptr, kMemCommit | kMemReserve, kPageReadWrite, 0}) == 0);
    const u32 base = c.Load32(base_ptr);
    for (const u32 type : {0u, kMemCommit, kMemDecommit | kMemRelease, kMemRelease | kMemReset}) {
      INFO(type);
      c.Store32(base_ptr, base);
      c.Store32(size_ptr, 0);
      CHECK(c.Kernel("NtFreeVirtualMemory", {base_ptr, size_ptr, type, 0}) ==
            rex::kernel::X_STATUS_INVALID_PARAMETER);
    }
    c.Store32(base_ptr, base);
    c.Store32(size_ptr, kPageSize);
    CHECK(c.Kernel("NtFreeVirtualMemory", {base_ptr, size_ptr, kMemDecommit, 0}) == 0);
    c.Store32(base_ptr, base);
    c.Store32(size_ptr, 0);
    CHECK(c.Kernel("NtFreeVirtualMemory", {base_ptr, size_ptr, kMemRelease, 0}) == 0);
  });
}

REX_TEST_CASE("memory: allocation and protection accept only the kernel protection set",
              "[kernel][memory]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 base_ptr = c.Alloc(4);
    const u32 size_ptr = c.Alloc(4);
    const u32 old_ptr = c.Alloc(4);
    for (const u32 protect :
         {kPageNoAccess, kPageReadOnly, kPageReadWrite, 0x20u, 0x40u, 0x104u, 0x1002u, 0x2004u}) {
      INFO(protect);
      c.Store32(base_ptr, 0);
      c.Store32(size_ptr, kPageSize);
      CHECKED_ELSE(c.Kernel("NtAllocateVirtualMemory",
                            {base_ptr, size_ptr, kMemCommit | kMemReserve, protect, 0}) == 0) {
        FAIL_CHECK("the check above failed");
        continue;
      }
      CHECK(c.Kernel("NtProtectVirtualMemory", {base_ptr, size_ptr, protect, old_ptr, 0}) == 0);
      c.Store32(size_ptr, 0);
      CHECK(c.Kernel("NtFreeVirtualMemory", {base_ptr, size_ptr, kMemRelease, 0}) == 0);
    }
    c.Store32(base_ptr, 0);
    c.Store32(size_ptr, kPageSize);
    REQUIRE(c.Kernel("NtAllocateVirtualMemory",
                     {base_ptr, size_ptr, kMemCommit | kMemReserve, kPageReadWrite, 0}) == 0);
    const u32 base = c.Load32(base_ptr);
    for (const u32 protect :
         {0u, 0x08u, 0x10u, 0x80u, 0x200u, 0x400u, 0x206u, 0x404u, 0x800u, 0x4000u, 0x03u, 0x24u,
          0x60u, 0x21u, 0x41u, 0x1001u, 0x2001u, 0x101u, 0xFFFF0004u}) {
      INFO(protect);
      c.Store32(base_ptr, 0);
      c.Store32(size_ptr, kPageSize);
      CHECK(c.Kernel("NtAllocateVirtualMemory",
                     {base_ptr, size_ptr, kMemCommit | kMemReserve, protect, 0}) ==
            rex::kernel::X_STATUS_INVALID_PAGE_PROTECTION);
      c.Store32(base_ptr, base);
      c.Store32(size_ptr, kPageSize);
      CHECK(c.Kernel("NtProtectVirtualMemory", {base_ptr, size_ptr, protect, old_ptr, 0}) ==
            rex::kernel::X_STATUS_INVALID_PAGE_PROTECTION);
    }
  });
}


REX_TEST_CASE("metro_vm: original XAM heap reserve query commit protect release", "[kernel][metro_vm]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 a=c.Alloc(4), n=c.Alloc(4), old=c.Alloc(4), info=c.Alloc(28);
    c.Store32(a,0); c.Store32(n,0x30000);
    REQUIRE(c.Kernel("NtAllocateVirtualMemory",{a,n,0x60002000,4,3})==0);
    const u32 base=c.Load32(a);
    REQUIRE(base!=0);
    REQUIRE(c.Kernel("NtQueryVirtualMemory",{base,info,3})==0);
    CHECK(c.Load32(info)==base);
    CHECK(c.Load32(info+16)==0x2000);
    c.Store32(n,0x10000);
    REQUIRE(c.Kernel("NtAllocateVirtualMemory",{a,n,0x60001000,4,3})==0);
    c.Store32(base+0x100,0x11223344);
    c.Store32(a,base+0x8000); c.Store32(n,0x10000);
    REQUIRE(c.Kernel("NtAllocateVirtualMemory",{a,n,0x60001000,4,3})==0);
    CHECK(c.Load32(a)==base);
    CHECK(c.Load32(n)==0x20000);
    CHECK(c.Load32(base+0x100)==0x11223344);
    CHECK(c.Load32(base+0x10000)==0);
    c.Store32(a,base+0xffff); c.Store32(n,2);
    REQUIRE(c.Kernel("NtProtectVirtualMemory",{a,n,2,old,3})==0);
    CHECK(c.Load32(a)==base);
    CHECK(c.Load32(n)==0x20000);
    CHECK(c.Load32(old)==4);
    REQUIRE(c.Kernel("NtQueryVirtualMemory",{base+0x10000,info,3})==0);
    CHECK(c.Load32(info+20)==2);
    c.Store32(a,base); c.Store32(n,0x20000);
    REQUIRE(c.Kernel("NtProtectVirtualMemory",{a,n,4,old,3})==0);
    CHECK(c.Load32(old)==2);
    c.Store32(a,base); c.Store32(n,0x20000);
    REQUIRE(c.Kernel("NtFreeVirtualMemory",{a,n,0x4000,3})==0);
    c.Store32(a,base); c.Store32(n,0);
    REQUIRE(c.Kernel("NtFreeVirtualMemory",{a,n,0x8000,3})==0);
  });
}

REX_TEST_CASE("metro_vm: invalid pointers ranges and selectors fail without writing output", "[kernel][metro_vm]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 a=c.Alloc(4), n=c.Alloc(4), info=c.Alloc(28);
    c.Store32(a,0); c.Store32(n,0x10000);
    CHECK(c.Kernel("NtAllocateVirtualMemory",{a,n,0x3000,4,4})==rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(a)==0);
    CHECK(c.Kernel("NtAllocateVirtualMemory",{a,a,0x3000,4,3})==rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtAllocateVirtualMemory",{0x7f100000,n,0x3000,4,3})==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtFreeVirtualMemory",{0,n,0x8000,3})==rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtProtectVirtualMemory",{a,n,4,a,3})==rex::kernel::X_STATUS_INVALID_PARAMETER);
    REQUIRE(c.Kernel("NtAllocateVirtualMemory",{a,n,0x60003000,4,3})==0);
    const u32 base=c.Load32(a);
    c.Store32(info,0xDEADBEEF);
    CHECK(c.Kernel("NtQueryVirtualMemory",{base,info,4})==rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(info)==0xDEADBEEF);
    CHECK(c.Kernel("NtQueryVirtualMemory",{base,0x7f100000,3})==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    c.Store32(n,0xffffffff);
    CHECK(c.Kernel("NtProtectVirtualMemory",{a,n,2,0,3})==rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(n)==0xffffffff);
    c.Store32(n,0);
    CHECK(c.Kernel("NtFreeVirtualMemory",{a,n,0x8000,3})==0);
  });
}

REX_TEST_CASE("memory: every committed readable image page is valid to KeGetImagePageTableEntry",
              "[kernel][memory]") {
  // The 17559 images' Lua runtime checks bit 0 for any image string (Guide.TFA at 90100000,
  // the dashboard at 92000000); a free page never has it.
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    auto* heap = rex::kernel::ThreadState::Get()->GetAddressSpace()->LookupHeap(0x90100000);
    REQUIRE(heap);
    for (const u32 image : {0x90100000u, 0x92000000u}) {
      REQUIRE(heap->AllocFixed(image, 0x1000, 0x1000,
                               rex::kernel::kMemoryAllocationReserve |
                                   rex::kernel::kMemoryAllocationCommit,
                               rex::kernel::kMemoryProtectRead));
      CHECK((c.Kernel("KeGetImagePageTableEntry", {image + 0x10}) & 1) == 1);
    }
    CHECK((c.Kernel("KeGetImagePageTableEntry", {0x90200000}) & 1) == 0);
  });
}
