/**
 ******************************************************************************
 * Xenia : Xbox 360 Emulator Research Project                                 *
 ******************************************************************************
 * Copyright 2020 Ben Vanik. All rights reserved.                             *
 * Released under the BSD license - see LICENSE in the root for more details. *
 ******************************************************************************
 *
 * @modified    Tom Clay, 2026 - Adapted for ReXGlue runtime
 */

#include "platform_win.h"

#include <algorithm>
#include <format>
#include <map>
#include <mutex>
#include <random>
#include <string_view>
#include <vector>

#include <rex/logging/log_category.h>
#include <rex/memory/virtual_memory.h>

#if WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP | WINAPI_PARTITION_SYSTEM | \
                            WINAPI_PARTITION_GAMES)
#define REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
#endif

namespace rex {
namespace memory {

size_t GetPageSize() {
  static size_t value = 0;
  if (!value) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    value = si.dwPageSize;
  }
  return value;
}

size_t GetAllocationGranularity() {
  static size_t value = 0;
  if (!value) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    value = si.dwAllocationGranularity;
  }
  return value;
}

DWORD ToWin32ProtectFlags(PageAccess access) {
  switch (access) {
    case PageAccess::kNoAccess:
      return PAGE_NOACCESS;
    case PageAccess::kReadOnly:
      return PAGE_READONLY;
    case PageAccess::kReadWrite:
      return PAGE_READWRITE;
    case PageAccess::kExecuteReadOnly:
      return PAGE_EXECUTE_READ;
    case PageAccess::kExecuteReadWrite:
      return PAGE_EXECUTE_READWRITE;
    default:
      REX_UNHANDLED_CASE(access);
      return PAGE_NOACCESS;
  }
}

PageAccess ToXeniaProtectFlags(DWORD access) {
  if (access & PAGE_GUARD) {
    access &= ~PAGE_GUARD;
  }

  switch (access) {
    case PAGE_NOACCESS:
      return PageAccess::kNoAccess;
    case PAGE_READONLY:
      return PageAccess::kReadOnly;
    case PAGE_READWRITE:
      return PageAccess::kReadWrite;
    case PAGE_EXECUTE_READ:
      return PageAccess::kExecuteReadOnly;
    case PAGE_EXECUTE_READWRITE:
      return PageAccess::kExecuteReadWrite;
    default:
      return PageAccess::kNoAccess;
  }
}

namespace {

/**
 * Runs an operation on each allocation a range spans. RemapFileView splits a view into several,
 * and VirtualProtect and VirtualAlloc take only one at a time.
 */
template <typename Operation>
bool ForEachAllocation(void* base_address, size_t length, const Operation& operation) {
  u8* const end = static_cast<u8*>(base_address) + length;
  u8* start = static_cast<u8*>(base_address);
  while (start < end) {
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery(start, &info, sizeof(info)) || info.State == MEM_FREE) {
      return false;
    }
    const void* const allocation = info.AllocationBase;
    u8* next = start;
    while (next < end && VirtualQuery(next, &info, sizeof(info)) && info.State != MEM_FREE &&
           info.AllocationBase == allocation) {
      next = static_cast<u8*>(info.BaseAddress) + info.RegionSize;
    }
    next = std::min(next, end);
    if (!operation(start, static_cast<size_t>(next - start))) {
      return false;
    }
    start = next;
  }
  return true;
}

}  // namespace

bool IsWritableExecutableMemorySupported() {
#ifdef REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
  return true;
#else
  return false;
#endif
}

void* AllocFixed(void* base_address, size_t length, AllocationType allocation_type,
                 PageAccess access) {
  DWORD alloc_type = 0;
  switch (allocation_type) {
    case AllocationType::kReserve:
      alloc_type = MEM_RESERVE;
      break;
    case AllocationType::kCommit:
      alloc_type = MEM_COMMIT;
      break;
    case AllocationType::kReserveCommit:
      alloc_type = MEM_RESERVE | MEM_COMMIT;
      break;
    default:
      REX_UNHANDLED_CASE(allocation_type);
      break;
  }
  DWORD protect = ToWin32ProtectFlags(access);
#ifdef REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
  void* result = VirtualAlloc(base_address, length, alloc_type, protect);
  if (!result && base_address && allocation_type == AllocationType::kCommit &&
      ForEachAllocation(base_address, length, [=](void* start, size_t size) {
        return VirtualAlloc(start, size, alloc_type, protect) != nullptr;
      })) {
    result = base_address;
  }
  return result;
#else
  return VirtualAllocFromApp(base_address, length, static_cast<ULONG>(alloc_type),
                             static_cast<ULONG>(protect));
#endif
}

bool DeallocFixed(void* base_address, size_t length, DeallocationType deallocation_type) {
  DWORD free_type = 0;
  switch (deallocation_type) {
    case DeallocationType::kRelease:
      free_type = MEM_RELEASE;
      length = 0;
      break;
    case DeallocationType::kDecommit:
      free_type = MEM_DECOMMIT;
      break;
    default:
      REX_UNHANDLED_CASE(deallocation_type);
      break;
  }
  return VirtualFree(base_address, length, free_type) ? true : false;
}

bool Protect(void* base_address, size_t length, PageAccess access, PageAccess* out_old_access) {
  if (out_old_access) {
    *out_old_access = PageAccess::kNoAccess;
  }
  DWORD new_protect = ToWin32ProtectFlags(access);
#ifdef REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
  DWORD old_protect = 0;
  BOOL result = VirtualProtect(base_address, length, new_protect, &old_protect);
  if (!result) {
    bool first = true;
    result = ForEachAllocation(base_address, length, [&](void* start, size_t size) {
      DWORD previous = 0;
      const BOOL changed = VirtualProtect(start, size, new_protect, &previous);
      if (first) {
        old_protect = previous;
        first = false;
      }
      return changed != FALSE;
    });
  }
#else
  ULONG old_protect = 0;
  BOOL result =
      VirtualProtectFromApp(base_address, length, static_cast<ULONG>(new_protect), &old_protect);
#endif
  if (!result) {
    return false;
  }
  if (out_old_access) {
    *out_old_access = ToXeniaProtectFlags(old_protect);
  }
  return true;
}

bool QueryProtect(void* base_address, size_t& length, PageAccess& access_out) {
  access_out = PageAccess::kNoAccess;

  MEMORY_BASIC_INFORMATION info;
  ZeroMemory(&info, sizeof(info));

  SIZE_T result = VirtualQuery(base_address, &info, sizeof(info));
  if (!result) {
    return false;
  }

  length = info.RegionSize;
  access_out = ToXeniaProtectFlags(info.Protect);
  return true;
}

FileMappingHandle CreateFileMappingHandle(const std::filesystem::path& path, size_t length,
                                          PageAccess access, bool commit) {
  DWORD protect = ToWin32ProtectFlags(access) | (commit ? SEC_COMMIT : SEC_RESERVE);
  auto full_path = "Local" / path;
#ifdef REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
  HANDLE h =
      CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, protect, static_cast<DWORD>(length >> 32),
                         static_cast<DWORD>(length), full_path.c_str());
#else
  HANDLE h = CreateFileMappingFromApp(INVALID_HANDLE_VALUE, nullptr, static_cast<ULONG>(protect),
                                      static_cast<ULONG64>(length), full_path.c_str());
#endif
  if (!h) {
    return kFileMappingHandleInvalid;
  }
  if (GetLastError() == ERROR_ALREADY_EXISTS) {
    CloseHandle(h);
    return kFileMappingHandleInvalid;
  }
  return h;
}

std::filesystem::path CreateFileMappingName(std::string_view prefix) {
  std::random_device random;
  return std::format("{}{}_{:08x}{:08x}", prefix, GetCurrentProcessId(), random(), random());
}

void RemoveStaleFileMappings([[maybe_unused]] std::string_view prefix) {}

void CloseFileMappingHandle(FileMappingHandle handle,
                            [[maybe_unused]] const std::filesystem::path& path) {
  CloseHandle(handle);
}

namespace {

#ifdef REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
// VirtualAlloc2 and MapViewOfFile3 need Windows 10 1803. The import libraries of the desktop
// Windows SDK do not provide them, so they are resolved from kernelbase.dll.
using VirtualAlloc2Function = PVOID(WINAPI*)(HANDLE process, PVOID base_address, SIZE_T size,
                                             ULONG allocation_type, ULONG protect,
                                             void* extended_parameters, ULONG parameter_count);
using MapViewOfFile3Function = PVOID(WINAPI*)(HANDLE file_mapping, HANDLE process,
                                              PVOID base_address, ULONG64 offset, SIZE_T view_size,
                                              ULONG allocation_type, ULONG protect,
                                              void* extended_parameters, ULONG parameter_count);

struct PlaceholderFunctions {
  VirtualAlloc2Function alloc = nullptr;
  MapViewOfFile3Function map = nullptr;
};

const PlaceholderFunctions& GetPlaceholderFunctions() {
  static const PlaceholderFunctions kFunctions = [] {
    PlaceholderFunctions resolved;
    if (HMODULE kernelbase = GetModuleHandleW(L"kernelbase.dll")) {
      resolved.alloc =
          reinterpret_cast<VirtualAlloc2Function>(GetProcAddress(kernelbase, "VirtualAlloc2"));
      resolved.map =
          reinterpret_cast<MapViewOfFile3Function>(GetProcAddress(kernelbase, "MapViewOfFile3"));
    }
    if (!resolved.alloc || !resolved.map) {
      REXSYS_ERROR("MapFileView needs VirtualAlloc2 and MapViewOfFile3 from Windows 10 1803");
      resolved = {};
    }
    return resolved;
  }();
  return kFunctions;
}
#endif

void* ReservePlaceholder(void* base_address, size_t length) {
#ifdef REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
  const PlaceholderFunctions& functions = GetPlaceholderFunctions();
  if (!functions.alloc) {
    return nullptr;
  }
  return functions.alloc(GetCurrentProcess(), base_address, length,
                         MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
#else
  // VirtualAlloc2FromApp and MapViewOfFile3FromApp require 10.0.17134.0.
  return VirtualAlloc2FromApp(GetCurrentProcess(), base_address, length,
                              MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
#endif
}

void* ReplacePlaceholder(HANDLE handle, void* placeholder, size_t length, DWORD protect,
                         size_t file_offset) {
#ifdef REX_BASE_MEMORY_WIN_USE_DESKTOP_FUNCTIONS
  return GetPlaceholderFunctions().map(handle, GetCurrentProcess(), placeholder,
                                       static_cast<ULONG64>(file_offset), length,
                                       MEM_REPLACE_PLACEHOLDER, protect, nullptr, 0);
#else
  return MapViewOfFile3FromApp(handle, GetCurrentProcess(), placeholder,
                               static_cast<ULONG64>(file_offset), length, MEM_REPLACE_PLACEHOLDER,
                               static_cast<ULONG>(protect), nullptr, 0);
#endif
}

/** A view in a placeholder, as MapFileView made it or RemapFileView left it. */
struct MappedView {
  size_t length = 0;
  FileMappingHandle handle = nullptr;
  size_t file_offset = 0;
  DWORD protect = 0;  // the protection it was mapped with, which bounds VirtualProtect
};

struct ViewTable {
  std::mutex mutex;
  std::map<u8*, MappedView> views;
};

ViewTable& GetViewTable() {
  static ViewTable table;
  return table;
}

/**
 * Holds every other thread of the process still. Replacing a view takes it out of the address
 * space for a moment, and the guest's threads use the pages around the replaced ones all the
 * time. While they are held any of them may own the heap's lock, or a logger's, so the holder
 * must make system calls only.
 */
class OtherThreadsHeld {
 public:
  OtherThreadsHeld() {
    threads_.reserve(kMaximumThreads);
    using NtGetNextThreadFunction = LONG(NTAPI*)(HANDLE process, HANDLE thread, ACCESS_MASK access,
                                                 ULONG attributes, ULONG flags, HANDLE* next);
    static const auto kNextThread = reinterpret_cast<NtGetNextThreadFunction>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtGetNextThread"));
    if (!kNextThread) {
      return;
    }
    // A thread that still runs can start another, so go around until a pass finds none.
    for (bool found = true; found;) {
      found = false;
      HANDLE previous = nullptr;
      HANDLE thread = nullptr;
      while (kNextThread(GetCurrentProcess(), previous,
                         THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                             THREAD_QUERY_LIMITED_INFORMATION,
                         0, 0, &thread) >= 0) {
        if (previous) {
          CloseHandle(previous);
        }
        previous = thread;
        const DWORD id = GetThreadId(thread);
        if (id == GetCurrentThreadId() ||
            std::ranges::any_of(threads_, [id](const Thread& held) { return held.id == id; })) {
          continue;
        }
        if (threads_.size() == kMaximumThreads) {
          CloseHandle(previous);
          return;
        }
        HANDLE own = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &own, 0, FALSE,
                             DUPLICATE_SAME_ACCESS)) {
          CloseHandle(previous);
          return;
        }
        if (SuspendThread(own) == static_cast<DWORD>(-1)) {
          CloseHandle(own);  // it is ending
          continue;
        }
        // SuspendThread only asks; reading the context waits until the thread has stopped.
        CONTEXT context;
        context.ContextFlags = CONTEXT_CONTROL;
        GetThreadContext(own, &context);
        threads_.push_back({own, id});
        found = true;
      }
      if (previous) {
        CloseHandle(previous);
      }
    }
    complete_ = true;
  }

  ~OtherThreadsHeld() {
    for (const Thread& thread : threads_) {
      ResumeThread(thread.handle);
      CloseHandle(thread.handle);
    }
  }

  OtherThreadsHeld(const OtherThreadsHeld&) = delete;
  OtherThreadsHeld& operator=(const OtherThreadsHeld&) = delete;

  [[nodiscard]] bool IsComplete() const { return complete_; }

 private:
  static constexpr size_t kMaximumThreads = 4096;

  struct Thread {
    HANDLE handle;
    DWORD id;
  };

  std::vector<Thread> threads_;
  bool complete_ = false;
};

struct ProtectedRange {
  void* address;
  size_t length;
  DWORD protect;
};

/**
 * Lists the committed ranges of a view whose protection is not the one it was mapped with.
 *
 * @return False when ranges has no room left. It is never made larger.
 */
bool ReadProtections(u8* base, const MappedView& view, std::vector<ProtectedRange>& ranges) {
  for (u8* at = base; at < base + view.length;) {
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery(at, &info, sizeof(info))) {
      return false;
    }
    if (info.State == MEM_COMMIT && info.Protect != view.protect) {
      if (ranges.size() == ranges.capacity()) {
        return false;
      }
      ranges.push_back({at, info.RegionSize, info.Protect});
    }
    at += info.RegionSize;
  }
  return true;
}

/**
 * Splits the view holding edge there, so that a view starts at edge. Both parts keep their
 * bytes and the protection of every page.
 */
bool SplitView(ViewTable& table, u8* edge) {
  auto after = table.views.upper_bound(edge);
  if (after == table.views.begin()) {
    return false;
  }
  const auto found = std::prev(after);
  u8* const base = found->first;
  const MappedView whole = found->second;
  if (edge == base || edge == base + whole.length) {
    return true;
  }
  if (edge > base + whole.length) {
    return false;
  }
  MappedView first = whole;
  first.length = static_cast<size_t>(edge - base);
  MappedView second = whole;
  second.length = whole.length - first.length;
  second.file_offset = whole.file_offset + first.length;

  for (size_t room = 4096;; room *= 2) {
    std::vector<ProtectedRange> protections;
    protections.reserve(room);
    bool read = false;
    bool replaced = false;
    DWORD error = 0;
    {
      const OtherThreadsHeld held;
      if (!held.IsComplete()) {
        return false;
      }
      read = ReadProtections(base, whole, protections);
      if (read) {
        replaced =
            UnmapViewOfFileEx(base, MEM_PRESERVE_PLACEHOLDER) &&
            VirtualFree(base, first.length, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) &&
            ReplacePlaceholder(first.handle, base, first.length, first.protect,
                               first.file_offset) == base &&
            ReplacePlaceholder(second.handle, edge, second.length, second.protect,
                               second.file_offset) == edge;
        for (const ProtectedRange& range : protections) {
          DWORD old_protect = 0;
          u8* const start = static_cast<u8*>(range.address);
          u8* const end = start + range.length;
          if (start < edge && end > edge) {
            replaced = replaced &&
                       VirtualProtect(start, static_cast<size_t>(edge - start), range.protect,
                                      &old_protect) &&
                       VirtualProtect(edge, static_cast<size_t>(end - edge), range.protect,
                                      &old_protect);
          } else {
            replaced =
                replaced && VirtualProtect(start, range.length, range.protect, &old_protect);
          }
        }
        error = GetLastError();
      }
    }
    if (read) {
      if (!replaced) {
        REXSYS_ERROR("Splitting a {} byte file view failed (error {})", whole.length,
                     error);
        return false;
      }
      break;
    }
    if (room >= size_t{1} << 20) {
      return false;
    }
  }
  found->second = first;
  table.views.emplace(edge, second);
  return true;
}

}  // namespace

void* MapFileView(FileMappingHandle handle, void* base_address, size_t length, PageAccess access,
                  size_t file_offset) {
  if (access == PageAccess::kNoAccess || file_offset % GetPageSize() != 0) {
    return nullptr;
  }
  // A view that replaces a placeholder needs a page aligned file offset, not a multiple of the
  // allocation granularity, so the mapping can start at a 4 KiB offset.
  void* placeholder = ReservePlaceholder(base_address, length);
  if (!placeholder) {
    return nullptr;
  }
  void* mapping =
      ReplacePlaceholder(handle, placeholder, length, ToWin32ProtectFlags(access), file_offset);
  if (!mapping) {
    VirtualFree(placeholder, 0, MEM_RELEASE);
    return nullptr;
  }
  ViewTable& table = GetViewTable();
  const std::scoped_lock lock(table.mutex);
  table.views[static_cast<u8*>(mapping)] = {length, handle, file_offset,
                                            ToWin32ProtectFlags(access)};
  return mapping;
}

bool UnmapFileView([[maybe_unused]] FileMappingHandle handle, void* base_address, size_t length) {
  ViewTable& table = GetViewTable();
  const std::scoped_lock lock(table.mutex);
  u8* const base = static_cast<u8*>(base_address);
  const auto first = table.views.find(base);
  if (first == table.views.end()) {
    return false;
  }
  // RemapFileView may have left it in several parts.
  const auto last = table.views.lower_bound(base + std::max(length, first->second.length));
  bool unmapped = true;
  for (auto view = first; view != last; ++view) {
    unmapped = UnmapViewOfFile(view->first) && unmapped;
  }
  table.views.erase(first, last);
  return unmapped;
}

bool RemapFileView(FileMappingHandle handle, void* address, size_t length, PageAccess access,
                   size_t file_offset) {
  const size_t page = GetPageSize();
  if (!address || !length || reinterpret_cast<uintptr_t>(address) % page || file_offset % page ||
      length % page) {
    return false;
  }
  u8* const start = static_cast<u8*>(address);
  ViewTable& table = GetViewTable();
  const std::scoped_lock lock(table.mutex);
  // Pages remapped once have a view of their own, so only the first time splits one.
  if (!SplitView(table, start) || !SplitView(table, start + length)) {
    return false;
  }
  const auto first = table.views.find(start);
  const auto last = table.views.lower_bound(start + length);
  if (first == table.views.end()) {
    return false;
  }
  const DWORD protect = first->second.protect;
  size_t parts = 0;
  size_t covered = 0;
  for (auto view = first; view != last; ++view) {
    ++parts;
    covered += view->second.length;
  }
  if (covered != length) {
    return false;
  }
  for (auto view = first; view != last; ++view) {
    if (!UnmapViewOfFileEx(view->first, MEM_PRESERVE_PLACEHOLDER)) {
      REXSYS_ERROR("Unmapping part of a file view failed (error {})", GetLastError());
      return false;
    }
  }
  if ((parts > 1 && !VirtualFree(start, length, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS)) ||
      ReplacePlaceholder(handle, start, length, protect, file_offset) != start) {
    REXSYS_ERROR("Replacing part of a file view failed (error {})", GetLastError());
    return false;
  }
  table.views.erase(first, last);
  table.views[start] = {length, handle, file_offset, protect};

  // Pages of the mapping that are not committed have no protection to set.
  const DWORD wanted = ToWin32ProtectFlags(access);
  for (u8* at = start; wanted != protect && at < start + length;) {
    MEMORY_BASIC_INFORMATION info;
    DWORD old_protect = 0;
    if (!VirtualQuery(at, &info, sizeof(info)) ||
        (info.State == MEM_COMMIT &&
         !VirtualProtect(at, info.RegionSize, wanted, &old_protect))) {
      return false;
    }
    at += info.RegionSize;
  }
  return true;
}

}  // namespace memory
}  // namespace rex
