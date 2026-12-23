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

#include <atomic>
#include <rex/logging/log_category.h>
#include "kernel/categories.h"
#include <rex/ppc/hook.h>
#include <rex/memory/mapped_ptr.h>
#include <rex/kernel/module.h>
#include <rex/types.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/object/module_object.h>
#include <rex/kernel/types/thread.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/types/status.h>
#include "kernel/stub_log.h"
#include "kernel/title_state.h"
#include "kernel/kernel.h"
#include <rex/kernel/types/xex.h>
#include <rex/kernel/types/io.h>
#include <rex/kernel/guest_memory.h>
#include <string>
#include <rex/filesystem/file_system.h>
#include <rex/filesystem/file.h>
#include <algorithm>
#include <cstring>
#include <span>
#include <rex/kernel/object/object_table.h>

namespace rex::kernel::xboxkrnl {
using namespace rex::kernel;

/** Privilege 6 selects the flag 0x40 (kXEXSystemInsecureSockets). */
u32 XexCheckExecutablePrivilege_entry(u32 privilege) {
  REXKRNL_TRACE(
      "XexCheckExecutablePrivilege "
      "priv={}",
      static_cast<u32>(privilege));
  u32 mask = 1 << privilege;

  auto module = kernel::GetCurrent().GetObjectTable().Get<ModuleObject>(
      kernel::GetCurrent().GetModuleRegistry().GetExecutable().value_or(0));
  if (!module) {
    return 0;
  }

  u32 flags = 0;
  module->OptHeader<u32>(kXEXHeaderSystemFlags, &flags);

  return (flags & mask) > 0;
}

/**
 * The loaded user module whose image holds pc (retail 8007B498, XexPcToFileHeader). A module name
 * or handle of -1 means this for the address the export returns to, so that code in a DLL can ask
 * for its own module.
 */
Pinned<ModuleObject> ModuleAtAddress(u32 pc) {
  auto& runtime = kernel::GetCurrent();
  for (const X_HANDLE handle : runtime.GetModuleRegistry().GetUserModules()) {
    auto module = runtime.GetObjectTable().Get<ModuleObject>(handle);
    const auto* xex = module ? module->GetXEX() : nullptr;
    if (xex && pc >= xex->GetBaseAddress() && pc - xex->GetBaseAddress() < xex->GetImageSize()) {
      return module;
    }
  }
  return {};
}

constexpr u32 kCallingModule = 0xFFFFFFFF;

/**
 * @param entry Receives the module's loader entry; it is left alone when no module holds pc.
 * @return The base of the image, 0 when no module holds pc.
 */
u32 XexPcToFileHeader_entry(u32 pc, MappedU32 entry) {
  const auto module = ModuleAtAddress(pc);
  if (!module) return 0;
  *entry = module->hmodule_ptr;
  return module->GetXEX()->GetBaseAddress();
}

/** XexGetModuleHandle for the name -1. */
u32 GetCallingModuleHandle_entry(u32 pc, MappedU32 hmodule_ptr) {
  const auto module = ModuleAtAddress(pc);
  *hmodule_ptr = module ? module->hmodule_ptr : 0;
  return module ? X_STATUS_SUCCESS : X_STATUS_NOT_FOUND;
}

u32 XexGetModuleHandle_entry(MappedString module_name, MappedU32 hmodule_ptr) {
  X_HANDLE module_handle = 0;

  if (!module_name) {
    module_handle = kernel::GetCurrent().GetModuleRegistry().GetExecutable().value_or(0);
  } else {
    module_handle =
        kernel::GetCurrent().FindGuestModule(module_name.GetValue());
  }

  auto module = kernel::GetCurrent().GetObjectTable().Get<ModuleObject>(module_handle);
  if (!module) {
    *hmodule_ptr = 0;
    return X_ERROR_NOT_FOUND;
  }

  *hmodule_ptr = module->hmodule_ptr;

  return X_ERROR_SUCCESS;
}

u32 XexGetModuleSection_entry(MappedVoid hmodule, MappedString name, MappedU32 data_ptr,
                              MappedU32 size_ptr) {
  X_STATUS result = X_STATUS_SUCCESS;

  auto module = kernel::GetCurrent().GetObjectTable().Get<ModuleObject>(
      ModuleObject::FromHModule(kernel::GetCurrent(), hmodule));
  if (module) {
    u32 section_data = 0;
    u32 section_size = 0;
    result = module->GetSection(name.GetValue(), &section_data, &section_size);
    if (XSUCCEEDED(result)) {
      *data_ptr = section_data;
      *size_ptr = section_size;
    }
  } else {
    result = X_STATUS_INVALID_HANDLE;
  }

  return result;
}

u32 XexLoadImage_entry(MappedString module_name, [[maybe_unused]] u32 module_flags,
                       [[maybe_unused]] u32 min_version, MappedU32 hmodule_ptr) {
  X_STATUS result = X_STATUS_UNSUCCESSFUL;

  auto& runtime = kernel::GetCurrent();
  auto& modules = runtime.GetModuleRegistry();
  u32 hmodule = 0;
  {
    std::lock_guard lock(modules.GetLoadCountMutex());
    auto module = runtime.GetObjectTable().Get<ModuleObject>(
        runtime.FindGuestModule(module_name.GetValue()));
    if (module) {
      hmodule = module->hmodule_ptr;
      auto ldr_data =
          StateOf(runtime).GetAddressSpace()->TranslateVirtual<X_LDR_DATA_TABLE_ENTRY*>(hmodule);
      ldr_data->load_count++;
      result = X_STATUS_SUCCESS;
    }
  }

  if (!hmodule && runtime.IsSelectedRetailXamName(module_name.GetValue())) {
    *hmodule_ptr = 0;
    return X_STATUS_INVALID_HANDLE;
  }

  if (!hmodule) {
    auto loaded = modules.LoadUserModule(module_name.GetValue());
    auto user_module =
        runtime.GetObjectTable().Get<ModuleObject>(loaded ? *loaded : static_cast<X_HANDLE>(0));
    if (user_module) {
      hmodule = user_module->hmodule_ptr;
      result = X_STATUS_SUCCESS;
    } else if (!loaded) {
      result = ToXStatus(loaded.error());
    }
  }

  *hmodule_ptr = hmodule;
  REXKRNL_INFO("XexLoadImage {} -> {:08X} module {:08X}", module_name.GetValue(), result, hmodule);

  return result;
}

u32 XexUnloadImage_entry(MappedVoid hmodule) {
  const X_HANDLE module_handle = ModuleObject::FromHModule(kernel::GetCurrent(), hmodule);
  auto module = kernel::GetCurrent().GetObjectTable().Get<ModuleObject>(module_handle);
  if (!module) {
    return X_STATUS_INVALID_HANDLE;
  }
  if (module->type == ModuleType::kKernel) {
    return X_STATUS_SUCCESS;
  }

  // Decrement and check under the lock so concurrent unloads cannot both see 0 and double free.
  bool last_ref;
  {
    std::lock_guard lock(kernel::GetCurrent().GetModuleRegistry().GetLoadCountMutex());
    auto ldr_data = hmodule.As<X_LDR_DATA_TABLE_ENTRY*>();
    // The system instance is owned by the title startup, not by the
    // guest dynamic-load reference. Preserve that reference until shutdown.
    if (hmodule.GetGuestAddress() == StateOf(kernel::GetCurrent()).retail_xam_hmodule &&
        ldr_data->load_count <= 1) return X_STATUS_SUCCESS;
    if (!ldr_data->load_count) return X_STATUS_INVALID_HANDLE;
    last_ref = (--ldr_data->load_count == 0);
  }

  if (last_ref) {
    kernel::GetCurrent().GetModuleRegistry().UnloadUserModule(module_handle);
  }

  return X_STATUS_SUCCESS;
}

u32 XexUnloadImageAndExitThread_entry(MappedVoid hmodule, u32 exit_code) {
  XexUnloadImage_entry(hmodule);
  KernelThread::GetCallingThread()->Exit(static_cast<int>(exit_code));
}

u32 XexGetProcedureAddress_entry(MappedVoid hmodule, u32 ordinal, MappedU32 out_function_ptr) {
  REX_ASSERT(ordinal != 0);

  u32 caller_address = 0;
  auto* thread = KernelThread::GetCallingThread();
  if (thread && thread->GetThreadState() && thread->GetThreadState()->GetContext()) {
    caller_address = static_cast<u32>(thread->GetThreadState()->GetContext()->lr);
  }

  bool is_string_name = (ordinal & 0xFFFF0000) != 0;
  auto string_name = reinterpret_cast<const char*>(
      kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual(ordinal));

  X_STATUS result = X_STATUS_INVALID_HANDLE;

  X_HANDLE module_handle = 0;
  if (!hmodule) {
    module_handle = kernel::GetCurrent().GetModuleRegistry().GetExecutable().value_or(0);
  } else {
    module_handle = ModuleObject::FromHModule(kernel::GetCurrent(), hmodule);
  }
  auto module = kernel::GetCurrent().GetObjectTable().Get<ModuleObject>(module_handle);
  if (module) {
    u32 ptr;
    if (is_string_name) {
      ptr = module->GetExportAddress(string_name);
    } else {
      ptr = module->GetExportAddress(kernel::GetCurrent(), ordinal, caller_address);
    }
    if (ptr) {
      *out_function_ptr = ptr;
      result = X_STATUS_SUCCESS;
    } else {
      if (is_string_name) {
        REXKRNL_WARN("ERROR: XexGetProcedureAddress export '{}' in '{}' not found!", string_name,
                     module->name);
      } else {
        REXKRNL_WARN(
            "ERROR: XexGetProcedureAddress ordinal {} (0x{:X}) in '{}' not "
            "found!",
            ordinal, ordinal, module->name);
      }
      *out_function_ptr = 0;
      result = X_STATUS_DRIVER_ENTRYPOINT_NOT_FOUND;
    }
  }

  return result;
}

void ExRegisterTitleTerminateNotification_entry(GuestPtrT<X_EX_TITLE_TERMINATE_REGISTRATION> reg,
                                                u32 create) {
  if (create) {
    kernel::GetCurrentState().RegisterTitleTerminateNotification(reg.GetGuestAddress());
  } else {
    kernel::GetCurrentState().RemoveTitleTerminateNotification(reg.GetGuestAddress());
  }
}

u32 VerifyXexHeaders(u8* headers, u32 headers_size, u32 headers_address);

/**
 * Retail 8007C130: reads the XEX2 headers of the image named by the counted string (ANSI_STRING)
 * into the buffer and checks them (XexpVerifyXexHeaders); the security info offset at +0x10
 * becomes its address in the buffer. STATUS_BUFFER_TOO_SMALL when the buffer holds less than
 * 0x800 bytes or the headers.
 */
u32 XexLoadImageHeaders_entry(u32 name_address, MappedVoid headers, u32 size) {
  constexpr u32 kBufferTooSmall = 0xC0000023, kInvalidImage = 0xC000007B, kPage = 0x800;
  if (size < kPage) return kBufferTooSmall;
  if (!name_address || !headers) return X_STATUS_INVALID_PARAMETER;
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  const auto name = guest.Load<X_ANSI_STRING>(name_address);
  if (!name || !name->pointer || !name->length) return X_STATUS_OBJECT_NAME_INVALID;
  const auto characters = guest.GetReadOnlySpan(name->pointer, name->length);
  if (!characters) return X_STATUS_ACCESS_VIOLATION;
  const std::string path(reinterpret_cast<const char*>(characters->data()), characters->size());
  auto* fs = kernel::GetCurrentState().GetFileSystem();
  filesystem::OpenOptions options;
  options.access = filesystem::Access::kReadAccess;
  auto opened = fs->Open(path, options);
  if (!opened) return ToXStatus(opened.error());
  u8* buffer = headers.As<u8*>();
  auto read = opened->file->Read(std::span<u8>(buffer, kPage), 0);
  if (!read) return ToXStatus(read.error());
  if (*read != kPage || std::memcmp(buffer, "XEX2", 4) != 0) return kInvalidImage;
  const u32 headers_size = u32{buffer[8]} << 24 | u32{buffer[9]} << 16 | u32{buffer[10]} << 8 |
                           buffer[11];
  if (headers_size < kPage || headers_size > 0x10000 || (headers_size & (kPage - 1)))
    return kInvalidImage;
  if (headers_size > size) return kBufferTooSmall;
  if (headers_size > kPage) {
    read = opened->file->Read(std::span<u8>(buffer + kPage, headers_size - kPage), kPage);
    if (!read) return ToXStatus(read.error());
    if (*read != headers_size - kPage) return kInvalidImage;
  }
  return VerifyXexHeaders(buffer, headers_size, headers.GetGuestAddress());
}

namespace {
/** The title ID in the execution info of raw XEX headers, 0 when they hold none. */
u32 TitleOfHeaders(const u8* headers, u32 size) {
  constexpr u32 kFirst = 0x18, kTitle = 0xC;
  auto word = [headers](u32 at) { return static_cast<u32>(*reinterpret_cast<const be_u32*>(headers + at)); };
  const u32 count = word(0x14);
  for (u32 at = kFirst; (at - kFirst) / 8 < count && at + 8 <= size; at += 8) {
    if (word(at) != kXEXHeaderExecutionInfo) continue;
    const u32 info = word(at + 4);
    return size >= kTitle + 4 && info <= size - kTitle - 4 ? word(info + kTitle) : 0;
  }
  return 0;
}
}  // namespace

/**
 * XexVerifyImageHeaders: checks headers already read from an image. XAM's loader asks only before
 * it replaces the running title. This runtime cannot do that itself, so a title is accepted only
 * when the host can start it in this one's place (TitleRuntime::AllowTitleLaunch): the others have
 * no recompiled code, and XAM takes its own path for a title that will not start. Reporting
 * success for one left the console waiting for a launch that never came.
 *
 * @return X_STATUS_SUCCESS for a title the host can start, X_STATUS_NOT_SUPPORTED for another
 *         valid image, or why it is not one.
 */
u32 XexVerifyImageHeaders_entry(MappedVoid headers, u32 size) {
  constexpr u32 kBufferTooSmall = 0xC0000023, kInvalidImage = 0xC000007B, kPage = 0x800;
  if (!headers)
    return X_STATUS_INVALID_PARAMETER;
  if (size < kPage)
    return kBufferTooSmall;
  const u8* buffer = headers.As<u8*>();
  if (std::memcmp(buffer, "XEX2", 4) != 0)
    return kInvalidImage;
  const u32 title = TitleOfHeaders(buffer, size);
  if (std::ranges::contains(StateOf(kernel::GetCurrent()).launchable_titles, title))
    return X_STATUS_SUCCESS;
  REXKRNL_ERROR("XexVerifyImageHeaders: title {:08X} was launched, which this program has no code for",
                title);
  return X_STATUS_NOT_SUPPORTED;
}

u32 KeGetCurrentProcessType_entry();

namespace {
// The time of the last Kerberos KDC reply, which XNet records after verifying a ticket reply.
std::atomic<u64> g_last_kdc_time{0};
}  // namespace

/**
 * Records the time of the last KDC reply (2015 kernel 800A2228). Only the system process may
 * set it.
 *
 * @param time The KDC time, in 100 ns units since 1601.
 * @return X_STATUS_SUCCESS, or X_STATUS_ACCESS_DENIED outside the system process.
 */
u32 XexSetLastKdcTime_entry(u64 time) {
  constexpr u32 kSystemProcess = 2;
  if (KeGetCurrentProcessType_entry() != kSystemProcess) return X_STATUS_ACCESS_DENIED;
  g_last_kdc_time.store(time, std::memory_order_release);
  return X_STATUS_SUCCESS;
}

}  // namespace rex::kernel::xboxkrnl

REX_EXPORT(__imp__XexCheckExecutablePrivilege,
           rex::kernel::xboxkrnl::XexCheckExecutablePrivilege_entry)

REX_HOOK_RAW(__imp__XexGetModuleHandle) {
  using namespace rex::kernel::xboxkrnl;
  if (ctx.r3.u32 != kCallingModule) {
    ::rex::ppc::GuestToHostThunk<XexGetModuleHandle_entry>(ctx, base);
    return;
  }
  ctx.r3.u64 = static_cast<::rex::u32>(ctx.lr);
  ::rex::ppc::GuestToHostThunk<GetCallingModuleHandle_entry>(ctx, base);
}

REX_HOOK_RAW(__imp__XexGetModuleSection) {
  using namespace rex::kernel::xboxkrnl;
  if (ctx.r3.u32 == kCallingModule) {
    const auto module = ModuleAtAddress(static_cast<::rex::u32>(ctx.lr));
    if (!module) {
      ctx.r3.u64 = rex::kernel::X_STATUS_INVALID_HANDLE;
      return;
    }
    ctx.r3.u64 = module->hmodule_ptr;
  }
  ::rex::ppc::GuestToHostThunk<XexGetModuleSection_entry>(ctx, base);
}
REX_EXPORT(__imp__XexPcToFileHeader, rex::kernel::xboxkrnl::XexPcToFileHeader_entry)

REX_EXPORT(__imp__XexLoadImage, rex::kernel::xboxkrnl::XexLoadImage_entry)
REX_EXPORT(__imp__XexUnloadImage, rex::kernel::xboxkrnl::XexUnloadImage_entry)
REX_EXPORT(__imp__XexUnloadImageAndExitThread,
           rex::kernel::xboxkrnl::XexUnloadImageAndExitThread_entry)
REX_EXPORT(__imp__XexGetProcedureAddress, rex::kernel::xboxkrnl::XexGetProcedureAddress_entry)
REX_EXPORT(__imp__ExRegisterTitleTerminateNotification,
           rex::kernel::xboxkrnl::ExRegisterTitleTerminateNotification_entry)
REX_EXPORT(__imp__XexLoadImageHeaders, rex::kernel::xboxkrnl::XexLoadImageHeaders_entry)
REX_EXPORT(__imp__XexVerifyImageHeaders, rex::kernel::xboxkrnl::XexVerifyImageHeaders_entry)

REX_EXPORT_STUB(__imp__XexLoadExecutable);
REX_EXPORT_STUB(__imp__XexLoadImageFromMemory);
REX_EXPORT_STUB(__imp__XexRegisterPatchDescriptor);
REX_EXPORT_STUB(__imp__XexSendDeferredNotifications);
REX_EXPORT_STUB(__imp__XexStartExecutable);
REX_EXPORT_STUB(__imp__XexUnloadTitleModules);
REX_EXPORT_STUB(__imp__XexGetModuleImportVersions);
REX_EXPORT_STUB(__imp__XexActivationGetNonce);
REX_EXPORT_STUB(__imp__XexActivationSetLicense);
REX_EXPORT_STUB(__imp__XexActivationVerifyOwnership);
REX_EXPORT_STUB(__imp__XexDisableVerboseDbgPrint);
REX_EXPORT_STUB(__imp__XexImportTraceEnable);
REX_EXPORT_STUB(__imp__XexSetExecutablePrivilege);
REX_EXPORT(__imp__XexSetLastKdcTime, rex::kernel::xboxkrnl::XexSetLastKdcTime_entry)
REX_EXPORT_STUB(__imp__XexTransformImageKey);
REX_EXPORT_STUB(__imp__XexShimDisable);
REX_EXPORT_STUB(__imp__XexShimEnable);
REX_EXPORT_STUB(__imp__XexShimEntryDisable);
REX_EXPORT_STUB(__imp__XexShimEntryEnable);
REX_EXPORT_STUB(__imp__XexShimEntryRegister);
REX_EXPORT_STUB(__imp__XexShimLock);
REX_EXPORT_STUB(__imp__XexTitleHash);
REX_EXPORT_STUB(__imp__XexTitleHashClose);
REX_EXPORT_STUB(__imp__XexTitleHashContinue);
REX_EXPORT_STUB(__imp__XexTitleHashOpen);
REX_EXPORT_STUB(__imp__XexReserveCodeBuffer);
REX_EXPORT_STUB(__imp__XexCommitCodeBuffer);
REX_EXPORT_STUB(__imp__XexRegisterUsermodeModule);
