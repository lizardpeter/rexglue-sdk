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

#include "kernel/module_registry.h"

#include <filesystem>
#include <mutex>
#include <ranges>
#include <utility>

#include <rex/ppc/image.h>
#include <rex/logging/log_category.h>
#include <rex/math.h>
#include <rex/platform/file.h>
#include <rex/ppc/call.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/types/status.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/object/module_object.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/string/text.h>
#include <rex/string/path.h>
#include "kernel/title_state.h"

namespace rex::kernel {

namespace {

bool SameObject(const ObjectPin& a, const ObjectPin& b) {
  return &a.GetKernelObject() == &b.GetKernelObject();
}

}  // namespace

ModuleRegistry::ModuleRegistry(TitleRuntime& runtime, ObjectTable& table)
    : runtime_(runtime), table_(table) {}

X_HANDLE ModuleRegistry::AddKernel(X_HANDLE handle) {
  Result<X_HANDLE> owned = table_.Duplicate(handle);
  if (!owned) {
    return 0;
  }
  std::lock_guard lock(mutex_);
  kernel_modules_.push_back(*owned);
  return *owned;
}

bool ModuleRegistry::AddUser(X_HANDLE handle) {
  auto module = table_.Get<ModuleObject>(handle);
  if (!module) {
    return false;
  }
  for (X_HANDLE listed : GetUserModules()) {
    if (auto other = table_.Get<ModuleObject>(listed);
        other && rex::string::utf8_equal_case(other->path, module->path)) {
      return false;
    }
  }
  Result<X_HANDLE> owned = table_.Duplicate(handle);
  if (!owned) {
    return false;
  }
  std::lock_guard lock(mutex_);
  user_modules_.push_back(*owned);
  generation_.fetch_add(1, std::memory_order_acq_rel);
  return true;
}

bool ModuleRegistry::RemoveUser(X_HANDLE handle) {
  auto target = table_.Get(handle);
  if (!target) {
    return false;
  }
  X_HANDLE listed = 0;
  for (X_HANDLE candidate : GetUserModules()) {
    if (auto pin = table_.Get(candidate); pin && SameObject(pin, target)) {
      listed = candidate;
      break;
    }
  }
  if (!listed) {
    return false;
  }
  {
    std::lock_guard lock(mutex_);
    if (std::erase(user_modules_, listed) == 0) {
      return false;
    }
    generation_.fetch_add(1, std::memory_order_acq_rel);
  }
  CloseOwned(table_, listed);
  return true;
}

std::optional<X_HANDLE> ModuleRegistry::FindKernelModule(std::string_view name) {
  for (X_HANDLE handle : GetKernelModules()) {
    if (auto module = table_.Get<ModuleObject>(handle); module && module->IsNamed(name)) {
      return handle;
    }
  }
  return std::nullopt;
}

std::optional<X_HANDLE> ModuleRegistry::FindUserModule(std::string_view name) {
  for (X_HANDLE handle : GetUserModules()) {
    if (auto module = table_.Get<ModuleObject>(handle); module && module->IsNamed(name)) {
      return handle;
    }
  }
  return std::nullopt;
}

bool ModuleRegistry::IsKernelModule(std::string_view name) {
  return !name.empty() && FindKernelModule(name).has_value();
}

std::optional<X_HANDLE> ModuleRegistry::GetExecutable() const {
  std::lock_guard lock(mutex_);
  if (!executable_) {
    return std::nullopt;
  }
  return executable_;
}

void ModuleRegistry::SetExecutable(X_HANDLE handle) {
  X_HANDLE owned = 0;
  if (handle) {
    Result<X_HANDLE> duplicate = table_.Duplicate(handle);
    if (!duplicate) {
      return;
    }
    owned = *duplicate;
  }
  X_HANDLE previous = 0;
  {
    std::lock_guard lock(mutex_);
    previous = executable_;
    executable_ = owned;
  }
  if (previous) {
    CloseOwned(table_, previous);
  }
}

std::vector<X_HANDLE> ModuleRegistry::GetKernelModules() {
  std::lock_guard lock(mutex_);
  return kernel_modules_;
}

std::vector<X_HANDLE> ModuleRegistry::GetUserModules() {
  std::lock_guard lock(mutex_);
  return user_modules_;
}

bool ModuleRegistry::BeginLoad(std::string_view path) {
  std::lock_guard lock(mutex_);
  return loading_paths_.emplace(string::StringKeyIgnoreCase::Create(path)).second;
}

void ModuleRegistry::EndLoad(const std::string& path) {
  std::lock_guard lock(mutex_);
  loading_paths_.erase(string::StringKeyIgnoreCase(std::string_view(path)));
}

void ModuleRegistry::Shutdown() {
  std::vector<X_HANDLE> kernel;
  std::vector<X_HANDLE> user;
  X_HANDLE executable = 0;
  {
    std::lock_guard lock(mutex_);
    kernel.swap(kernel_modules_);
    user.swap(user_modules_);
    executable = std::exchange(executable_, 0);
  }
  for (X_HANDLE handle : std::views::reverse(user)) {
    CloseOwned(table_, handle);
  }
  if (executable) {
    CloseOwned(table_, executable);
  }
  for (X_HANDLE handle : std::views::reverse(kernel)) {
    CloseOwned(table_, handle);
  }
}

void ModuleRegistry::UnloadAll() {
  const std::vector<X_HANDLE> loaded = GetUserModules();
  for (X_HANDLE module : std::views::reverse(loaded)) {
    if (table_.Get<ModuleObject>(module)) {
      UnloadUserModule(module, false);
    }
  }
  Shutdown();
  std::lock_guard lock(recompiled_mutex_);
  if (!module_libraries_.empty()) {
    REXSYS_ERROR("ModuleRegistry: {} recompiled libraries still loaded after module sweep",
                 module_libraries_.size());
    module_libraries_.clear();
  }
}

void ModuleRegistry::DrainLibraries() {
  std::lock_guard lock(recompiled_mutex_);
  deferred_unload_libraries_.clear();
}

std::optional<X_HANDLE> ModuleRegistry::GetModule(std::string_view name, bool user_only) {
  if (name.empty()) {
    return GetExecutable();
  } else if (rex::string::utf8_equal_case(name, "kernel32.dll")) {
    return std::nullopt;
  }

  if (!user_only) {
    if (auto kernel_module = FindKernelModule(name)) {
      return kernel_module;
    }
  }

  std::string path(name);
  if (auto entry = StateOf(runtime_).GetFileSystem()->Stat(name)) {
    path = entry->absolute_path;
  }

  return FindUserModule(path);
}

Result<X_HANDLE> ModuleRegistry::RegisterKernelModule(X_HANDLE created) {
  const X_HANDLE owned = AddKernel(created);
  if (!owned) {
    return Err<X_HANDLE>(StatusError(X_STATUS_INVALID_HANDLE));
  }
  return owned;
}

Result<X_HANDLE> ModuleRegistry::FindImportLibrary(const ModuleObject& importer,
                                                   std::string_view importer_path,
                                                   const XEXModule::ImportLibrary& library,
                                                   bool call_entry) {
  for (X_HANDLE handle : ImportableModules()) {
    auto module = table_.Get<ModuleObject>(handle);
    if (module &&
        rex::string::utf8_equal_case(rex::string::utf8_find_base_name_from_guest_path(module->path),
                                     library.name)) {
      REXSYS_DEBUG("Import library '{}' of '{}' matched the loaded module '{}'", library.file_name,
                   importer.name, module->path);
      AcquireReference(*module);
      return handle;
    }
  }
  const std::string directory = rex::string::utf8_find_base_guest_path(importer_path);
  for (const std::string& candidate :
       {library.file_name, library.name + ".xex", library.name + ".dll"}) {
    const std::string path = rex::string::utf8_join_guest_paths(directory, candidate);
    if (!StateOf(runtime_).GetFileSystem()->Stat(path)) {
      continue;
    }
    REXSYS_DEBUG("Import library '{}' of '{}' matched the file '{}'", library.file_name,
                 importer.name, path);
    return LoadUserModule(path, call_entry);
  }
  std::vector<std::string> candidates;
  {
    std::lock_guard lock(mutex_);
    candidates = import_candidates_;
  }
  for (const std::string& candidate : candidates) {
    const std::string file_name = rex::string::utf8_find_name_from_guest_path(candidate);
    if (rex::string::utf8_equal_case(file_name, library.file_name) ||
        rex::string::utf8_equal_case(file_name, library.name + ".xex") ||
        rex::string::utf8_equal_case(file_name, library.name + ".dll")) {
      REXSYS_DEBUG("Import library '{}' of '{}' matched the listed file '{}'", library.file_name,
                   importer.name, candidate);
      return LoadUserModule(candidate, call_entry);
    }
  }
  REXSYS_ERROR("Import library '{}' of '{}' matches no loaded module or file", library.file_name,
               importer.name);
  return Err<X_HANDLE>(StatusError(X_STATUS_DLL_NOT_FOUND));
}

void ModuleRegistry::PatchImportSlot(u32 slot, u32 value) {
  auto* memory = StateOf(runtime_).GetAddressSpace();
  auto* heap = memory->LookupHeap(slot);
  const u32 page = slot & ~(heap->GetPageSize() - 1);
  u32 previous = 0;
  const bool unlocked =
      heap->Protect(page, heap->GetPageSize(), kMemoryProtectRead | kMemoryProtectWrite, &previous);
  *memory->TranslateVirtual<be_u32*>(slot) = value;
  if (unlocked) {
    heap->Protect(page, heap->GetPageSize(), previous);
  }
}

void ModuleRegistry::AcquireReference(ModuleObject& module) {
  std::lock_guard lock(load_count_mutex_);
  StateOf(runtime_)
      .GetAddressSpace()
      ->TranslateVirtual<X_LDR_DATA_TABLE_ENTRY*>(module.hmodule_ptr)
      ->load_count++;
}

void ModuleRegistry::ReleaseReference(X_HANDLE handle, bool call_entry) {
  auto module = table_.Get<ModuleObject>(handle);
  if (!module) {
    return;
  }
  bool last;
  {
    std::lock_guard lock(load_count_mutex_);
    auto* ldr_data = StateOf(runtime_).GetAddressSpace()->TranslateVirtual<X_LDR_DATA_TABLE_ENTRY*>(
        module->hmodule_ptr);
    last = (--ldr_data->load_count == 0);
  }
  if (last) {
    UnloadUserModule(handle, call_entry);
  }
}

void ModuleRegistry::ReleaseDependencies(ModuleObject& module, bool call_entry) {
  const std::vector<X_HANDLE> dependencies = std::move(module.user.dependencies);
  module.user.dependencies.clear();
  for (X_HANDLE dependency : std::views::reverse(dependencies)) {
    ReleaseReference(dependency, call_entry);
  }
}

X_STATUS ModuleRegistry::ResolveImports(ModuleObject& module, std::string_view path,
                                        bool call_entry) {
  const XEXModule* xex = module.GetXEX();
  if (!xex) {
    return X_STATUS_UNSUCCESSFUL;
  }
  for (const XEXModule::ImportLibrary& library : xex->GetImportLibraries()) {

    if (xex->GetBaseAddress()==0x913E0000 && xex->GetImageSize()==299008 &&
        StateOf(runtime_).retail_xam_hmodule && library.name=="xam") {
      const auto handle=runtime_.FindGuestModule("xam.xex");
      auto dep=table_.Get<ModuleObject>(handle);
      if (!dep || dep->hmodule_ptr!=StateOf(runtime_).retail_xam_hmodule ||
          !dep->GetXEX() || library.imports.size()!=233)
        return X_STATUS_DLL_NOT_FOUND;
      std::size_t verified=0;
      for (const auto& import:library.imports) {
        const auto target=dep->GetXEX()->GetExportAddress(static_cast<u16>(import.ordinal));
        const bool exact=[&]() {
          switch (import.ordinal) {
          case 0x0001: return import.value_address == 0x913E079C && import.thunk_address == 0x913FE014 && target == 0x81742490;
          case 0x0002: return import.value_address == 0x913E07A0 && import.thunk_address == 0x913FE024 && target == 0x81742440;
          case 0x0193: return import.value_address == 0x913E05E4 && import.thunk_address == 0x913FD814 && target == 0x816F4AB8;
          case 0x0196: return import.value_address == 0x913E05A0 && import.thunk_address == 0x913FD704 && target == 0x816F2480;
          case 0x0197: return import.value_address == 0x913E057C && import.thunk_address == 0x913FD674 && target == 0x816F1928;
          case 0x0199: return import.value_address == 0x913E05B8 && import.thunk_address == 0x913FD764 && target == 0x816F4AE0;
          case 0x01A3: return import.value_address == 0x913E0464 && import.thunk_address == 0x913FD214 && target == 0x8169CF20;
          case 0x01A5: return import.value_address == 0x913E0728 && import.thunk_address == 0x913FDD24 && target == 0x816A0D70;
          case 0x01AA: return import.value_address == 0x913E0450 && import.thunk_address == 0x913FD1C4 && target == 0x8169CEB0;
          case 0x01AB: return import.value_address == 0x913E044C && import.thunk_address == 0x913FD1B4 && target == 0x8169CF98;
          case 0x01AF: return import.value_address == 0x913E0724 && import.thunk_address == 0x913FDD14 && target == 0x816BA440;
          case 0x01B1: return import.value_address == 0x913E0704 && import.thunk_address == 0x913FDC94 && target == 0x816B7B80;
          case 0x01B2: return import.value_address == 0x913E070C && import.thunk_address == 0x913FDCB4 && target == 0x816BA658;
          case 0x01B3: return import.value_address == 0x913E0718 && import.thunk_address == 0x913FDCE4 && target == 0x816B8090;
          case 0x01B4: return import.value_address == 0x913E0708 && import.thunk_address == 0x913FDCA4 && target == 0x816BA660;
          case 0x01B5: return import.value_address == 0x913E0794 && import.thunk_address == 0x913FDFF4 && target == 0x816BA6B0;
          case 0x01BF: return import.value_address == 0x913E06F4 && import.thunk_address == 0x913FDC54 && target == 0x816E0DE8;
          case 0x01C2: return import.value_address == 0x913E0710 && import.thunk_address == 0x913FDCC4 && target == 0x816B7B98;
          case 0x01C5: return import.value_address == 0x913E0748 && import.thunk_address == 0x913FDDA4 && target == 0x816C8E70;
          case 0x01CB: return import.value_address == 0x913E061C && import.thunk_address == 0x913FD8F4 && target == 0x816E2030;
          case 0x01CD: return import.value_address == 0x913E0458 && import.thunk_address == 0x913FD1E4 && target == 0x816E16E0;
          case 0x01CE: return import.value_address == 0x913E045C && import.thunk_address == 0x913FD1F4 && target == 0x816E0C68;
          case 0x01CF: return import.value_address == 0x913E0454 && import.thunk_address == 0x913FD1D4 && target == 0x816E03B8;
          case 0x01D4: return import.value_address == 0x913E0658 && import.thunk_address == 0x913FD9E4 && target == 0x816E1768;
          case 0x01E5: return import.value_address == 0x913E06F8 && import.thunk_address == 0x913FDC64 && target == 0x816E09F8;
          case 0x01E6: return import.value_address == 0x913E0700 && import.thunk_address == 0x913FDC84 && target == 0x816E35A8;
          case 0x01E7: return import.value_address == 0x913E06BC && import.thunk_address == 0x913FDB74 && target == 0x816BF0E8;
          case 0x01E8: return import.value_address == 0x913E06C0 && import.thunk_address == 0x913FDB84 && target == 0x816BED50;
          case 0x01EA: return import.value_address == 0x913E075C && import.thunk_address == 0x913FDDF4 && target == 0x816E67A0;
          case 0x01EB: return import.value_address == 0x913E0758 && import.thunk_address == 0x913FDDE4 && target == 0x816E67E8;
          case 0x01EC: return import.value_address == 0x913E0750 && import.thunk_address == 0x913FDDC4 && target == 0x816E6AB0;
          case 0x01ED: return import.value_address == 0x913E0754 && import.thunk_address == 0x913FDDD4 && target == 0x816E6858;
          case 0x01F4: return import.value_address == 0x913E0420 && import.thunk_address == 0x913FD104 && target == 0x816A2F88;
          case 0x01F5: return import.value_address == 0x913E05AC && import.thunk_address == 0x913FD734 && target == 0x816A2588;
          case 0x01F6: return import.value_address == 0x913E077C && import.thunk_address == 0x913FDF94 && target == 0x816A2FF8;
          case 0x01F7: return import.value_address == 0x913E0768 && import.thunk_address == 0x913FDE24 && target == 0x816A2F80;
          case 0x01F8: return import.value_address == 0x913E0500 && import.thunk_address == 0x913FD484 && target == 0x816A26F8;
          case 0x01FB: return import.value_address == 0x913E0744 && import.thunk_address == 0x913FDD94 && target == 0x816A2898;
          case 0x01FC: return import.value_address == 0x913E0770 && import.thunk_address == 0x913FDE44 && target == 0x816A2CF0;
          case 0x0200: return import.value_address == 0x913E0624 && import.thunk_address == 0x913FD914 && target == 0x8168EEB8;
          case 0x020A: return import.value_address == 0x913E0628 && import.thunk_address == 0x913FD924 && target == 0x816D8590;
          case 0x020B: return import.value_address == 0x913E0494 && import.thunk_address == 0x913FD2D4 && target == 0x816D7D38;
          case 0x020C: return import.value_address == 0x913E0574 && import.thunk_address == 0x913FD654 && target == 0x816D86A8;
          case 0x020F: return import.value_address == 0x913E043C && import.thunk_address == 0x913FD174 && target == 0x816E0BF0;
          case 0x0210: return import.value_address == 0x913E0408 && import.thunk_address == 0x913FD0A4 && target == 0x816DD118;
          case 0x0211: return import.value_address == 0x913E0790 && import.thunk_address == 0x913FDFE4 && target == 0x816D8698;
          case 0x0214: return import.value_address == 0x913E067C && import.thunk_address == 0x913FDA74 && target == 0x816D8878;
          case 0x0215: return import.value_address == 0x913E0680 && import.thunk_address == 0x913FDA84 && target == 0x816D8860;
          case 0x0219: return import.value_address == 0x913E06A4 && import.thunk_address == 0x913FDB14 && target == 0x816B1F28;
          case 0x021A: return import.value_address == 0x913E06A0 && import.thunk_address == 0x913FDB04 && target == 0x816B1968;
          case 0x021E: return import.value_address == 0x913E068C && import.thunk_address == 0x913FDAB4 && target == 0x816DAD00;
          case 0x021F: return import.value_address == 0x913E0498 && import.thunk_address == 0x913FD2E4 && target == 0x816B1A20;
          case 0x0221: return import.value_address == 0x913E0404 && import.thunk_address == 0x913FD094 && target == 0x816DAA60;
          case 0x022A: return import.value_address == 0x913E0788 && import.thunk_address == 0x913FDFC4 && target == 0x816B16A8;
          case 0x0231: return import.value_address == 0x913E04FC && import.thunk_address == 0x913FD474 && target == 0x816DB860;
          case 0x0232: return import.value_address == 0x913E056C && import.thunk_address == 0x913FD634 && target == 0x816D7860;
          case 0x0244: return import.value_address == 0x913E0468 && import.thunk_address == 0x913FD224 && target == 0x816CDD58;
          case 0x0245: return import.value_address == 0x913E05B0 && import.thunk_address == 0x913FD744 && target == 0x816C8890;
          case 0x0246: return import.value_address == 0x913E04D0 && import.thunk_address == 0x913FD3C4 && target == 0x816CAF08;
          case 0x0248: return import.value_address == 0x913E046C && import.thunk_address == 0x913FD234 && target == 0x816CAD70;
          case 0x024B: return import.value_address == 0x913E0478 && import.thunk_address == 0x913FD264 && target == 0x816BC9D0;
          case 0x024C: return import.value_address == 0x913E0474 && import.thunk_address == 0x913FD254 && target == 0x816BCAA8;
          case 0x0250: return import.value_address == 0x913E071C && import.thunk_address == 0x913FDCF4 && target == 0x816F1070;
          case 0x025E: return import.value_address == 0x913E0714 && import.thunk_address == 0x913FDCD4 && target == 0x816EEF60;
          case 0x026E: return import.value_address == 0x913E074C && import.thunk_address == 0x913FDDB4 && target == 0x816EF338;
          case 0x0279: return import.value_address == 0x913E0720 && import.thunk_address == 0x913FDD04 && target == 0x816EEDB8;
          case 0x0280: return import.value_address == 0x913E0660 && import.thunk_address == 0x913FDA04 && target == 0x816E0298;
          case 0x0282: return import.value_address == 0x913E0780 && import.thunk_address == 0x913FDFA4 && target == 0x816E0250;
          case 0x028A: return import.value_address == 0x913E0590 && import.thunk_address == 0x913FD6C4 && target == 0x816A9378;
          case 0x028B: return import.value_address == 0x913E0594 && import.thunk_address == 0x913FD6D4 && target == 0x816A8C00;
          case 0x0291: return import.value_address == 0x913E0734 && import.thunk_address == 0x913FDD54 && target == 0x816A8E50;
          case 0x0292: return import.value_address == 0x913E066C && import.thunk_address == 0x913FDA34 && target == 0x816ABB38;
          case 0x0293: return import.value_address == 0x913E0674 && import.thunk_address == 0x913FDA54 && target == 0x816ABBC0;
          case 0x0294: return import.value_address == 0x913E0730 && import.thunk_address == 0x913FDD44 && target == 0x816F00E8;
          case 0x02BE: return import.value_address == 0x913E0400 && import.thunk_address == 0x913FD084 && target == 0x816C19C8;
          case 0x02BF: return import.value_address == 0x913E04B0 && import.thunk_address == 0x913FD344 && target == 0x816C1CF0;
          case 0x02C0: return import.value_address == 0x913E04C0 && import.thunk_address == 0x913FD384 && target == 0x816C3DE8;
          case 0x02C2: return import.value_address == 0x913E04C4 && import.thunk_address == 0x913FD394 && target == 0x816C2210;
          case 0x02C4: return import.value_address == 0x913E04C8 && import.thunk_address == 0x913FD3A4 && target == 0x816C40F0;
          case 0x02C5: return import.value_address == 0x913E04E4 && import.thunk_address == 0x913FD414 && target == 0x816C4710;
          case 0x02D0: return import.value_address == 0x913E04E0 && import.thunk_address == 0x913FD404 && target == 0x816C48A0;
          case 0x02D1: return import.value_address == 0x913E04D8 && import.thunk_address == 0x913FD3E4 && target == 0x816C3628;
          case 0x02E8: return import.value_address == 0x913E04CC && import.thunk_address == 0x913FD3B4 && target == 0x816C6168;
          case 0x02E9: return import.value_address == 0x913E04A8 && import.thunk_address == 0x913FD324 && target == 0x816CB168;
          case 0x02F2: return import.value_address == 0x913E06FC && import.thunk_address == 0x913FDC74 && target == 0x81691EE8;
          case 0x02F3: return import.value_address == 0x913E078C && import.thunk_address == 0x913FDFD4 && target == 0x81670460;
          case 0x0300: return import.value_address == 0x913E04DC && import.thunk_address == 0x913FD3F4 && target == 0x816C27F0;
          case 0x0305: return import.value_address == 0x913E04B8 && import.thunk_address == 0x913FD364 && target == 0x816C3EF8;
          case 0x030B: return import.value_address == 0x913E04BC && import.thunk_address == 0x913FD374 && target == 0x816C4008;
          case 0x0310: return import.value_address == 0x913E0638 && import.thunk_address == 0x913FD964 && target == 0x816FB3C8;
          case 0x031B: return import.value_address == 0x913E0608 && import.thunk_address == 0x913FD8A4 && target == 0x816C8A48;
          case 0x031E: return import.value_address == 0x913E0604 && import.thunk_address == 0x913FD894 && target == 0x816C8B00;
          case 0x0320: return import.value_address == 0x913E05E0 && import.thunk_address == 0x913FD804 && target == 0x817AB6D0;
          case 0x0322: return import.value_address == 0x913E0508 && import.thunk_address == 0x913FD4A4 && target == 0x817B3D98;
          case 0x0325: return import.value_address == 0x913E05FC && import.thunk_address == 0x913FD874 && target == 0x817B8B58;
          case 0x0326: return import.value_address == 0x913E0580 && import.thunk_address == 0x913FD684 && target == 0x817B40D0;
          case 0x0327: return import.value_address == 0x913E0488 && import.thunk_address == 0x913FD2A4 && target == 0x817AEFE8;
          case 0x0328: return import.value_address == 0x913E0514 && import.thunk_address == 0x913FD4D4 && target == 0x817BCB90;
          case 0x0329: return import.value_address == 0x913E0530 && import.thunk_address == 0x913FD544 && target == 0x817BDDE8;
          case 0x032A: return import.value_address == 0x913E0428 && import.thunk_address == 0x913FD124 && target == 0x817BD708;
          case 0x032D: return import.value_address == 0x913E0678 && import.thunk_address == 0x913FDA64 && target == 0x817BC6E8;
          case 0x032E: return import.value_address == 0x913E0524 && import.thunk_address == 0x913FD514 && target == 0x817BD6A8;
          case 0x032F: return import.value_address == 0x913E0520 && import.thunk_address == 0x913FD504 && target == 0x817BCD68;
          case 0x0331: return import.value_address == 0x913E051C && import.thunk_address == 0x913FD4F4 && target == 0x817BCC38;
          case 0x0332: return import.value_address == 0x913E0538 && import.thunk_address == 0x913FD564 && target == 0x817BC610;
          case 0x0334: return import.value_address == 0x913E0534 && import.thunk_address == 0x913FD554 && target == 0x817C5290;
          case 0x0335: return import.value_address == 0x913E052C && import.thunk_address == 0x913FD534 && target == 0x817BDC78;
          case 0x0336: return import.value_address == 0x913E05F8 && import.thunk_address == 0x913FD864 && target == 0x817BD0D8;
          case 0x0337: return import.value_address == 0x913E0640 && import.thunk_address == 0x913FD984 && target == 0x817BC660;
          case 0x0338: return import.value_address == 0x913E0668 && import.thunk_address == 0x913FDA24 && target == 0x817C47D0;
          case 0x0339: return import.value_address == 0x913E0540 && import.thunk_address == 0x913FD584 && target == 0x817BFCB0;
          case 0x033A: return import.value_address == 0x913E048C && import.thunk_address == 0x913FD2B4 && target == 0x817B3770;
          case 0x033B: return import.value_address == 0x913E05C4 && import.thunk_address == 0x913FD794 && target == 0x817BE048;
          case 0x033C: return import.value_address == 0x913E0564 && import.thunk_address == 0x913FD614 && target == 0x817AE900;
          case 0x033F: return import.value_address == 0x913E041C && import.thunk_address == 0x913FD0F4 && target == 0x817AF168;
          case 0x0340: return import.value_address == 0x913E05D0 && import.thunk_address == 0x913FD7C4 && target == 0x817BC088;
          case 0x0342: return import.value_address == 0x913E05C8 && import.thunk_address == 0x913FD7A4 && target == 0x817C18E0;
          case 0x0346: return import.value_address == 0x913E0484 && import.thunk_address == 0x913FD294 && target == 0x817AE868;
          case 0x0348: return import.value_address == 0x913E0434 && import.thunk_address == 0x913FD154 && target == 0x817AEAB8;
          case 0x0349: return import.value_address == 0x913E05B4 && import.thunk_address == 0x913FD754 && target == 0x817BFD58;
          case 0x034A: return import.value_address == 0x913E0650 && import.thunk_address == 0x913FD9C4 && target == 0x817B8A58;
          case 0x034B: return import.value_address == 0x913E05F4 && import.thunk_address == 0x913FD854 && target == 0x8177DA10;
          case 0x034C: return import.value_address == 0x913E05D4 && import.thunk_address == 0x913FD7D4 && target == 0x8177DAC8;
          case 0x034E: return import.value_address == 0x913E05CC && import.thunk_address == 0x913FD7B4 && target == 0x8177DB78;
          case 0x034F: return import.value_address == 0x913E05EC && import.thunk_address == 0x913FD834 && target == 0x8177DA38;
          case 0x0350: return import.value_address == 0x913E0600 && import.thunk_address == 0x913FD884 && target == 0x8177DA60;
          case 0x0353: return import.value_address == 0x913E05E8 && import.thunk_address == 0x913FD824 && target == 0x8177DAA0;
          case 0x0355: return import.value_address == 0x913E05D8 && import.thunk_address == 0x913FD7E4 && target == 0x8177D978;
          case 0x0357: return import.value_address == 0x913E058C && import.thunk_address == 0x913FD6B4 && target == 0x817C4A58;
          case 0x0358: return import.value_address == 0x913E0634 && import.thunk_address == 0x913FD954 && target == 0x817C56E0;
          case 0x0359: return import.value_address == 0x913E063C && import.thunk_address == 0x913FD974 && target == 0x817C5390;
          case 0x035A: return import.value_address == 0x913E062C && import.thunk_address == 0x913FD934 && target == 0x817C54D0;
          case 0x035B: return import.value_address == 0x913E065C && import.thunk_address == 0x913FD9F4 && target == 0x817C4D90;
          case 0x035C: return import.value_address == 0x913E0664 && import.thunk_address == 0x913FDA14 && target == 0x817C4DE8;
          case 0x035D: return import.value_address == 0x913E0558 && import.thunk_address == 0x913FD5E4 && target == 0x817C4E98;
          case 0x035E: return import.value_address == 0x913E0554 && import.thunk_address == 0x913FD5D4 && target == 0x817C4E40;
          case 0x035F: return import.value_address == 0x913E0418 && import.thunk_address == 0x913FD0E4 && target == 0x817B3D10;
          case 0x0361: return import.value_address == 0x913E05DC && import.thunk_address == 0x913FD7F4 && target == 0x817BAB20;
          case 0x0362: return import.value_address == 0x913E060C && import.thunk_address == 0x913FD8B4 && target == 0x817B8A68;
          case 0x0363: return import.value_address == 0x913E0544 && import.thunk_address == 0x913FD594 && target == 0x817C1240;
          case 0x0364: return import.value_address == 0x913E0470 && import.thunk_address == 0x913FD244 && target == 0x817DA200;
          case 0x0368: return import.value_address == 0x913E059C && import.thunk_address == 0x913FD6F4 && target == 0x817AE9D8;
          case 0x036A: return import.value_address == 0x913E04F8 && import.thunk_address == 0x913FD464 && target == 0x817AB8C0;
          case 0x036C: return import.value_address == 0x913E0610 && import.thunk_address == 0x913FD8C4 && target == 0x817B41D8;
          case 0x036D: return import.value_address == 0x913E0614 && import.thunk_address == 0x913FD8D4 && target == 0x817B4328;
          case 0x036E: return import.value_address == 0x913E0490 && import.thunk_address == 0x913FD2C4 && target == 0x817ACA98;
          case 0x0371: return import.value_address == 0x913E0510 && import.thunk_address == 0x913FD4C4 && target == 0x817DA2C8;
          case 0x0372: return import.value_address == 0x913E05BC && import.thunk_address == 0x913FD774 && target == 0x817C0D70;
          case 0x0377: return import.value_address == 0x913E050C && import.thunk_address == 0x913FD4B4 && target == 0x817B3FB0;
          case 0x0379: return import.value_address == 0x913E040C && import.thunk_address == 0x913FD0B4 && target == 0x817A90F0;
          case 0x037A: return import.value_address == 0x913E0410 && import.thunk_address == 0x913FD0C4 && target == 0x817A9860;
          case 0x037B: return import.value_address == 0x913E0414 && import.thunk_address == 0x913FD0D4 && target == 0x817A9310;
          case 0x037C: return import.value_address == 0x913E0430 && import.thunk_address == 0x913FD144 && target == 0x817AED90;
          case 0x037E: return import.value_address == 0x913E0578 && import.thunk_address == 0x913FD664 && target == 0x817BD450;
          case 0x0381: return import.value_address == 0x913E0694 && import.thunk_address == 0x913FDAD4 && target == 0x817C1720;
          case 0x0382: return import.value_address == 0x913E0698 && import.thunk_address == 0x913FDAE4 && target == 0x817C1788;
          case 0x0383: return import.value_address == 0x913E0784 && import.thunk_address == 0x913FDFB4 && target == 0x817C1608;
          case 0x0384: return import.value_address == 0x913E0518 && import.thunk_address == 0x913FD4E4 && target == 0x817BCBE8;
          case 0x038A: return import.value_address == 0x913E054C && import.thunk_address == 0x913FD5B4 && target == 0x817C0008;
          case 0x038F: return import.value_address == 0x913E0690 && import.thunk_address == 0x913FDAC4 && target == 0x817C1690;
          case 0x0395: return import.value_address == 0x913E0548 && import.thunk_address == 0x913FD5A4 && target == 0x817BFF00;
          case 0x0397: return import.value_address == 0x913E0424 && import.thunk_address == 0x913FD114 && target == 0x817BE098;
          case 0x039E: return import.value_address == 0x913E0550 && import.thunk_address == 0x913FD5C4 && target == 0x817C0B70;
          case 0x03A3: return import.value_address == 0x913E0528 && import.thunk_address == 0x913FD524 && target == 0x817BDBC0;
          case 0x03B1: return import.value_address == 0x913E073C && import.thunk_address == 0x913FDD74 && target == 0x817BD1B0;
          case 0x03B9: return import.value_address == 0x913E055C && import.thunk_address == 0x913FD5F4 && target == 0x817C1C18;
          case 0x03BA: return import.value_address == 0x913E0560 && import.thunk_address == 0x913FD604 && target == 0x817C1D40;
          case 0x03C0: return import.value_address == 0x913E0684 && import.thunk_address == 0x913FDA94 && target == 0x816C3A88;
          case 0x03C1: return import.value_address == 0x913E0644 && import.thunk_address == 0x913FD994 && target == 0x81692418;
          case 0x03C6: return import.value_address == 0x913E04F0 && import.thunk_address == 0x913FD444 && target == 0x816C4A98;
          case 0x03C7: return import.value_address == 0x913E04EC && import.thunk_address == 0x913FD434 && target == 0x816C49F0;
          case 0x03C9: return import.value_address == 0x913E064C && import.thunk_address == 0x913FD9B4 && target == 0x81692440;
          case 0x03D2: return import.value_address == 0x913E0688 && import.thunk_address == 0x913FDAA4 && target == 0x81699010;
          case 0x03D3: return import.value_address == 0x913E0568 && import.thunk_address == 0x913FD624 && target == 0x817AB190;
          case 0x03DF: return import.value_address == 0x913E0738 && import.thunk_address == 0x913FDD64 && target == 0x817BD140;
          case 0x03E0: return import.value_address == 0x913E0588 && import.thunk_address == 0x913FD6A4 && target == 0x816C7E28;
          case 0x03E1: return import.value_address == 0x913E0584 && import.thunk_address == 0x913FD694 && target == 0x816C7E70;
          case 0x03E2: return import.value_address == 0x913E053C && import.thunk_address == 0x913FD574 && target == 0x817BFC10;
          case 0x03E4: return import.value_address == 0x913E0618 && import.thunk_address == 0x913FD8E4 && target == 0x81725388;
          case 0x03E5: return import.value_address == 0x913E05A4 && import.thunk_address == 0x913FD714 && target == 0x817253D8;
          case 0x03E6: return import.value_address == 0x913E0654 && import.thunk_address == 0x913FD9D4 && target == 0x817253E0;
          case 0x03E7: return import.value_address == 0x913E0620 && import.thunk_address == 0x913FD904 && target == 0x81725408;
          case 0x03EE: return import.value_address == 0x913E076C && import.thunk_address == 0x913FDE34 && target == 0x81721AC0;
          case 0x0414: return import.value_address == 0x913E0504 && import.thunk_address == 0x913FD494 && target == 0x8171B9A8;
          case 0x0416: return import.value_address == 0x913E0764 && import.thunk_address == 0x913FDE14 && target == 0x8171C888;
          case 0x0419: return import.value_address == 0x913E0760 && import.thunk_address == 0x913FDE04 && target == 0x81722020;
          case 0x041A: return import.value_address == 0x913E0440 && import.thunk_address == 0x913FD184 && target == 0x8171CE28;
          case 0x042B: return import.value_address == 0x913E0774 && import.thunk_address == 0x913FDE54 && target == 0x8171D460;
          case 0x0438: return import.value_address == 0x913E049C && import.thunk_address == 0x913FD2F4 && target == 0x81722A30;
          case 0x043A: return import.value_address == 0x913E0570 && import.thunk_address == 0x913FD644 && target == 0x81722390;
          case 0x043B: return import.value_address == 0x913E0778 && import.thunk_address == 0x913FDE64 && target == 0x817223B8;
          case 0x0440: return import.value_address == 0x913E06B4 && import.thunk_address == 0x913FDB54 && target == 0x8171CA90;
          case 0x0441: return import.value_address == 0x913E06C4 && import.thunk_address == 0x913FDB94 && target == 0x81722098;
          case 0x0444: return import.value_address == 0x913E06C8 && import.thunk_address == 0x913FDBA4 && target == 0x8171C890;
          case 0x0467: return import.value_address == 0x913E06B0 && import.thunk_address == 0x913FDB44 && target == 0x8171C378;
          case 0x0468: return import.value_address == 0x913E05A8 && import.thunk_address == 0x913FD724 && target == 0x81722738;
          case 0x046B: return import.value_address == 0x913E04F4 && import.thunk_address == 0x913FD454 && target == 0x816C5F68;
          case 0x04A7: return import.value_address == 0x913E0460 && import.thunk_address == 0x913FD204 && target == 0x8169CFF0;
          case 0x04AC: return import.value_address == 0x913E04D4 && import.thunk_address == 0x913FD3D4 && target == 0x816FC4B0;
          case 0x04B2: return import.value_address == 0x913E072C && import.thunk_address == 0x913FDD34 && target == 0x816FC4C8;
          case 0x04C1: return import.value_address == 0x913E05C0 && import.thunk_address == 0x913FD784 && target == 0x81698BF8;
          case 0x0515: return import.value_address == 0x913E0670 && import.thunk_address == 0x913FDA44 && target == 0x816E3C80;
          case 0x0527: return import.value_address == 0x913E0740 && import.thunk_address == 0x913FDD84 && target == 0x817C0AA0;
          case 0x0540: return import.value_address == 0x913E0630 && import.thunk_address == 0x913FD944 && target == 0x816E16F0;
          case 0x0581: return import.value_address == 0x913E06EC && import.thunk_address == 0x913FDC34 && target == 0x81810678;
          case 0x0582: return import.value_address == 0x913E06E8 && import.thunk_address == 0x913FDC24 && target == 0x818106A0;
          case 0x0596: return import.value_address == 0x913E0444 && import.thunk_address == 0x913FD194 && target == 0x816AD210;
          case 0x0598: return import.value_address == 0x913E0448 && import.thunk_address == 0x913FD1A4 && target == 0x816AD208;
          case 0x05D8: return import.value_address == 0x913E0438 && import.thunk_address == 0x913FD164 && target == 0x81964638;
          case 0x0659: return import.value_address == 0x913E0798 && import.thunk_address == 0x913FE004 && target == 0x817F59F8;
          case 0x070C: return import.value_address == 0x913E0480 && import.thunk_address == 0x913FD284 && target == 0x8169AD08;
          case 0x0814: return import.value_address == 0x913E042C && import.thunk_address == 0x913FD134 && target == 0x817BDCE0;
          case 0x082A: return import.value_address == 0x913E05F0 && import.thunk_address == 0x913FD844 && target == 0x817BCAA0;
          case 0x0838: return import.value_address == 0x913E04AC && import.thunk_address == 0x913FD334 && target == 0x8169D250;
          case 0x0839: return import.value_address == 0x913E04A4 && import.thunk_address == 0x913FD314 && target == 0x816A1330;
          case 0x085E: return import.value_address == 0x913E069C && import.thunk_address == 0x913FDAF4 && target == 0x816F9ED8;
          case 0x085F: return import.value_address == 0x913E06A8 && import.thunk_address == 0x913FDB24 && target == 0x816F9E90;
          case 0x0878: return import.value_address == 0x913E06F0 && import.thunk_address == 0x913FDC44 && target == 0x816E1500;
          case 0x0885: return import.value_address == 0x913E06AC && import.thunk_address == 0x913FDB34 && target == 0x817FC990;
          case 0x0A5A: return import.value_address == 0x913E06B8 && import.thunk_address == 0x913FDB64 && target == 0x816B0A90;
          case 0x0A5C: return import.value_address == 0x913E06DC && import.thunk_address == 0x913FDBF4 && target == 0x816B0AA0;
          case 0x0A5D: return import.value_address == 0x913E06D4 && import.thunk_address == 0x913FDBD4 && target == 0x816B0AA8;
          case 0x0A5E: return import.value_address == 0x913E06D8 && import.thunk_address == 0x913FDBE4 && target == 0x816B0AB8;
          case 0x0A5F: return import.value_address == 0x913E0648 && import.thunk_address == 0x913FD9A4 && target == 0x816B0AB0;
          case 0x0A61: return import.value_address == 0x913E06CC && import.thunk_address == 0x913FDBB4 && target == 0x816B0AC8;
          case 0x0A62: return import.value_address == 0x913E06D0 && import.thunk_address == 0x913FDBC4 && target == 0x816B0AD0;
          case 0x0A63: return import.value_address == 0x913E06E4 && import.thunk_address == 0x913FDC14 && target == 0x816B0AD8;
          case 0x0A64: return import.value_address == 0x913E06E0 && import.thunk_address == 0x913FDC04 && target == 0x816B0AE0;
          case 0x0AEA: return import.value_address == 0x913E04E8 && import.thunk_address == 0x913FD424 && target == 0x816DAAC8;
          case 0x0AFF: return import.value_address == 0x913E04A0 && import.thunk_address == 0x913FD304 && target == 0x816AFB78;
          case 0x0B34: return import.value_address == 0x913E0598 && import.thunk_address == 0x913FD6E4 && target == 0x816E3F78;
          case 0x0B39: return import.value_address == 0x913E04B4 && import.thunk_address == 0x913FD354 && target == 0x816C1C60;
          case 0x0B46: return import.value_address == 0x913E047C && import.thunk_address == 0x913FD274 && target == 0x8168AF28;
            default: return false;
          }
        }();
        if (!exact || !runtime_.FindFunction(target)) return X_STATUS_DRIVER_ORDINAL_NOT_FOUND;
        ++verified;
      }
      AcquireReference(*dep);
      module.user.dependencies.push_back(handle);
      for (const auto& import:library.imports)
        PatchImportSlot(import.value_address,import.thunk_address);
      REXSYS_INFO("METRO_HUD retail_xam_bindings={}",verified);
      continue;
    }
    const std::string_view metro_profile_name=[&]()->std::string_view {
      if (!StateOf(runtime_).retail_xam_hmodule) return {};
      if (rex::string::utf8_equal_case(path,"flash:\\signin.xex")) return "signin.xex";
      if (rex::string::utf8_equal_case(path,"flash:\\deviceselector.xex")) return "deviceselector.xex";
      if (rex::string::utf8_equal_case(path,"flash:\\vk.xex")) return "vk.xex";
      if (rex::string::utf8_equal_case(path,"flash:\\gamerprofile.xex")) return "gamerprofile.xex";
      if (rex::string::utf8_equal_case(path,"flash:\\createprofile.xex")) return "createprofile.xex";
      return {};
    }();
    if (!metro_profile_name.empty() && library.name=="xam") {
      const auto handle=runtime_.FindGuestModule("xam.xex");
      auto dep=table_.Get<ModuleObject>(handle);
      if (!dep || dep->hmodule_ptr!=StateOf(runtime_).retail_xam_hmodule || !dep->GetXEX())
        return X_STATUS_DLL_NOT_FOUND;
      if (library.imports.empty()) return X_STATUS_DRIVER_ORDINAL_NOT_FOUND;
      std::size_t verified=0;
      for (const auto& import:library.imports) {
        const auto target=dep->GetXEX()->GetExportAddress(static_cast<u16>(import.ordinal));
        const bool exact=[&]() {
        if (metro_profile_name=="signin.xex") {
          if (!(xex->GetBaseAddress()==0x90100000u && xex->GetImageSize()==274432u && module.user.entry_point==0x901054E0u) || library.imports.size()!=232u) return false;
          switch (import.ordinal) {
            case 0x0001u: return import.value_address==0x90100794u && import.thunk_address==0x9011E31Cu && target==0x81742490u;
            case 0x0002u: return import.value_address==0x9010079Cu && import.thunk_address==0x9011E33Cu && target==0x81742440u;
            case 0x0135u: return import.value_address==0x901006C0u && import.thunk_address==0x9011DF5Cu && target==0x81735880u;
            case 0x013Bu: return import.value_address==0x901005FCu && import.thunk_address==0x9011DC4Cu && target==0x817358E8u;
            case 0x013Cu: return import.value_address==0x901005F8u && import.thunk_address==0x9011DC3Cu && target==0x81735918u;
            case 0x0191u: return import.value_address==0x90100638u && import.thunk_address==0x9011DD3Cu && target==0x816F14E8u;
            case 0x0193u: return import.value_address==0x90100460u && import.thunk_address==0x9011D5DCu && target==0x816F4AB8u;
            case 0x0196u: return import.value_address==0x90100434u && import.thunk_address==0x9011D52Cu && target==0x816F2480u;
            case 0x019Du: return import.value_address==0x9010063Cu && import.thunk_address==0x9011DD4Cu && target==0x816F4C78u;
            case 0x01A5u: return import.value_address==0x90100670u && import.thunk_address==0x9011DE1Cu && target==0x816A0D70u;
            case 0x01A6u: return import.value_address==0x9010066Cu && import.thunk_address==0x9011DE0Cu && target==0x8169F4A8u;
            case 0x01A7u: return import.value_address==0x90100664u && import.thunk_address==0x9011DDECu && target==0x816A0490u;
            case 0x01A8u: return import.value_address==0x90100668u && import.thunk_address==0x9011DDFCu && target==0x816A0430u;
            case 0x01AFu: return import.value_address==0x9010054Cu && import.thunk_address==0x9011D98Cu && target==0x816BA440u;
            case 0x01B1u: return import.value_address==0x90100560u && import.thunk_address==0x9011D9DCu && target==0x816B7B80u;
            case 0x01B2u: return import.value_address==0x90100550u && import.thunk_address==0x9011D99Cu && target==0x816BA658u;
            case 0x01B3u: return import.value_address==0x90100568u && import.thunk_address==0x9011D9FCu && target==0x816B8090u;
            case 0x01B4u: return import.value_address==0x90100554u && import.thunk_address==0x9011D9ACu && target==0x816BA660u;
            case 0x01B6u: return import.value_address==0x90100558u && import.thunk_address==0x9011D9BCu && target==0x816B8098u;
            case 0x01B8u: return import.value_address==0x90100578u && import.thunk_address==0x9011DA3Cu && target==0x816B8190u;
            case 0x01C2u: return import.value_address==0x90100564u && import.thunk_address==0x9011D9ECu && target==0x816B7B98u;
            case 0x01CBu: return import.value_address==0x90100494u && import.thunk_address==0x9011D6ACu && target==0x816E2030u;
            case 0x01CEu: return import.value_address==0x90100658u && import.thunk_address==0x9011DDBCu && target==0x816E0C68u;
            case 0x01CFu: return import.value_address==0x90100654u && import.thunk_address==0x9011DDACu && target==0x816E03B8u;
            case 0x01E8u: return import.value_address==0x90100648u && import.thunk_address==0x9011DD7Cu && target==0x816BED50u;
            case 0x01EAu: return import.value_address==0x90100420u && import.thunk_address==0x9011D4DCu && target==0x816E67A0u;
            case 0x01EBu: return import.value_address==0x9010041Cu && import.thunk_address==0x9011D4CCu && target==0x816E67E8u;
            case 0x01ECu: return import.value_address==0x90100414u && import.thunk_address==0x9011D4ACu && target==0x816E6AB0u;
            case 0x01EDu: return import.value_address==0x90100418u && import.thunk_address==0x9011D4BCu && target==0x816E6858u;
            case 0x01F4u: return import.value_address==0x901005F4u && import.thunk_address==0x9011DC2Cu && target==0x816A2F88u;
            case 0x01F5u: return import.value_address==0x90100430u && import.thunk_address==0x9011D51Cu && target==0x816A2588u;
            case 0x01F7u: return import.value_address==0x90100744u && import.thunk_address==0x9011E16Cu && target==0x816A2F80u;
            case 0x01F8u: return import.value_address==0x90100528u && import.thunk_address==0x9011D8FCu && target==0x816A26F8u;
            case 0x01FBu: return import.value_address==0x9010048Cu && import.thunk_address==0x9011D68Cu && target==0x816A2898u;
            case 0x01FDu: return import.value_address==0x90100788u && import.thunk_address==0x9011E2ECu && target==0x816CDFE0u;
            case 0x01FEu: return import.value_address==0x90100790u && import.thunk_address==0x9011E30Cu && target==0x816CAFD8u;
            case 0x01FFu: return import.value_address==0x9010078Cu && import.thunk_address==0x9011E2FCu && target==0x816CB070u;
            case 0x0204u: return import.value_address==0x90100728u && import.thunk_address==0x9011E0FCu && target==0x817C04B0u;
            case 0x0208u: return import.value_address==0x901004DCu && import.thunk_address==0x9011D7CCu && target==0x816D8A58u;
            case 0x020Au: return import.value_address==0x901004C4u && import.thunk_address==0x9011D76Cu && target==0x816D8590u;
            case 0x020Bu: return import.value_address==0x901004E8u && import.thunk_address==0x9011D7FCu && target==0x816D7D38u;
            case 0x020Cu: return import.value_address==0x901004A8u && import.thunk_address==0x9011D6FCu && target==0x816D86A8u;
            case 0x020Du: return import.value_address==0x901004B8u && import.thunk_address==0x9011D73Cu && target==0x816D8720u;
            case 0x020Fu: return import.value_address==0x90100640u && import.thunk_address==0x9011DD5Cu && target==0x816E0BF0u;
            case 0x0210u: return import.value_address==0x9010043Cu && import.thunk_address==0x9011D54Cu && target==0x816DD118u;
            case 0x0211u: return import.value_address==0x901004ACu && import.thunk_address==0x9011D70Cu && target==0x816D8698u;
            case 0x0212u: return import.value_address==0x901004A0u && import.thunk_address==0x9011D6DCu && target==0x816DD548u;
            case 0x0214u: return import.value_address==0x901004E4u && import.thunk_address==0x9011D7ECu && target==0x816D8878u;
            case 0x0215u: return import.value_address==0x901004E0u && import.thunk_address==0x9011D7DCu && target==0x816D8860u;
            case 0x0216u: return import.value_address==0x901004B4u && import.thunk_address==0x9011D72Cu && target==0x816DAB88u;
            case 0x0219u: return import.value_address==0x9010050Cu && import.thunk_address==0x9011D88Cu && target==0x816B1F28u;
            case 0x021Au: return import.value_address==0x90100510u && import.thunk_address==0x9011D89Cu && target==0x816B1968u;
            case 0x021Bu: return import.value_address==0x901004B0u && import.thunk_address==0x9011D71Cu && target==0x816DAC48u;
            case 0x021Cu: return import.value_address==0x901004D4u && import.thunk_address==0x9011D7ACu && target==0x816DAB28u;
            case 0x021Fu: return import.value_address==0x901005F0u && import.thunk_address==0x9011DC1Cu && target==0x816B1A20u;
            case 0x0220u: return import.value_address==0x90100524u && import.thunk_address==0x9011D8ECu && target==0x816D91B0u;
            case 0x0221u: return import.value_address==0x901004D0u && import.thunk_address==0x9011D79Cu && target==0x816DAA60u;
            case 0x0223u: return import.value_address==0x90100514u && import.thunk_address==0x9011D8ACu && target==0x816DE798u;
            case 0x0224u: return import.value_address==0x901004ECu && import.thunk_address==0x9011D80Cu && target==0x816D7D40u;
            case 0x022Cu: return import.value_address==0x901004BCu && import.thunk_address==0x9011D74Cu && target==0x816D7F28u;
            case 0x0230u: return import.value_address==0x901005CCu && import.thunk_address==0x9011DB8Cu && target==0x816DC468u;
            case 0x0231u: return import.value_address==0x901005B4u && import.thunk_address==0x9011DB2Cu && target==0x816DB860u;
            case 0x0232u: return import.value_address==0x901005B8u && import.thunk_address==0x9011DB3Cu && target==0x816D7860u;
            case 0x0233u: return import.value_address==0x901005D0u && import.thunk_address==0x9011DB9Cu && target==0x816DB078u;
            case 0x0234u: return import.value_address==0x901005D4u && import.thunk_address==0x9011DBACu && target==0x816D78A0u;
            case 0x0235u: return import.value_address==0x901005B0u && import.thunk_address==0x9011DB1Cu && target==0x816DB950u;
            case 0x0237u: return import.value_address==0x901005A8u && import.thunk_address==0x9011DAFCu && target==0x816DBC60u;
            case 0x0238u: return import.value_address==0x901005ACu && import.thunk_address==0x9011DB0Cu && target==0x816D7898u;
            case 0x0239u: return import.value_address==0x901005DCu && import.thunk_address==0x9011DBCCu && target==0x816DAFC8u;
            case 0x023Au: return import.value_address==0x901005D8u && import.thunk_address==0x9011DBBCu && target==0x816DB020u;
            case 0x023Cu: return import.value_address==0x901005BCu && import.thunk_address==0x9011DB4Cu && target==0x816DEF78u;
            case 0x023Du: return import.value_address==0x901005C0u && import.thunk_address==0x9011DB5Cu && target==0x816DF210u;
            case 0x0244u: return import.value_address==0x901006ACu && import.thunk_address==0x9011DF0Cu && target==0x816CDD58u;
            case 0x0245u: return import.value_address==0x90100428u && import.thunk_address==0x9011D4FCu && target==0x816C8890u;
            case 0x0246u: return import.value_address==0x9010042Cu && import.thunk_address==0x9011D50Cu && target==0x816CAF08u;
            case 0x0248u: return import.value_address==0x901006A4u && import.thunk_address==0x9011DEECu && target==0x816CAD70u;
            case 0x0249u: return import.value_address==0x901006B0u && import.thunk_address==0x9011DF1Cu && target==0x816C8780u;
            case 0x024Bu: return import.value_address==0x90100404u && import.thunk_address==0x9011D46Cu && target==0x816BC9D0u;
            case 0x024Cu: return import.value_address==0x90100400u && import.thunk_address==0x9011D45Cu && target==0x816BCAA8u;
            case 0x0250u: return import.value_address==0x901005A4u && import.thunk_address==0x9011DAECu && target==0x816F1070u;
            case 0x0255u: return import.value_address==0x90100520u && import.thunk_address==0x9011D8DCu && target==0x816997B8u;
            case 0x0256u: return import.value_address==0x901004D8u && import.thunk_address==0x9011D7BCu && target==0x816DE330u;
            case 0x0259u: return import.value_address==0x90100590u && import.thunk_address==0x9011DA9Cu && target==0x816EE3F0u;
            case 0x025Au: return import.value_address==0x901005A0u && import.thunk_address==0x9011DADCu && target==0x816EEB78u;
            case 0x025Cu: return import.value_address==0x90100594u && import.thunk_address==0x9011DAACu && target==0x816EFE38u;
            case 0x025Du: return import.value_address==0x90100598u && import.thunk_address==0x9011DABCu && target==0x816EEE58u;
            case 0x025Eu: return import.value_address==0x9010058Cu && import.thunk_address==0x9011DA8Cu && target==0x816EEF60u;
            case 0x0279u: return import.value_address==0x9010059Cu && import.thunk_address==0x9011DACCu && target==0x816EEDB8u;
            case 0x0282u: return import.value_address==0x90100798u && import.thunk_address==0x9011E32Cu && target==0x816E0250u;
            case 0x028Bu: return import.value_address==0x9010057Cu && import.thunk_address==0x9011DA4Cu && target==0x816A8C00u;
            case 0x028Eu: return import.value_address==0x90100588u && import.thunk_address==0x9011DA7Cu && target==0x816A93C8u;
            case 0x0291u: return import.value_address==0x90100580u && import.thunk_address==0x9011DA5Cu && target==0x816A8E50u;
            case 0x0299u: return import.value_address==0x901006A8u && import.thunk_address==0x9011DEFCu && target==0x816CAC60u;
            case 0x02BEu: return import.value_address==0x90100694u && import.thunk_address==0x9011DEACu && target==0x816C19C8u;
            case 0x02C0u: return import.value_address==0x90100698u && import.thunk_address==0x9011DEBCu && target==0x816C3DE8u;
            case 0x02CFu: return import.value_address==0x90100674u && import.thunk_address==0x9011DE2Cu && target==0x816C5A78u;
            case 0x02D1u: return import.value_address==0x90100688u && import.thunk_address==0x9011DE7Cu && target==0x816C3628u;
            case 0x02D6u: return import.value_address==0x90100684u && import.thunk_address==0x9011DE6Cu && target==0x816C6220u;
            case 0x02E9u: return import.value_address==0x90100644u && import.thunk_address==0x9011DD6Cu && target==0x816CB168u;
            case 0x02F2u: return import.value_address==0x90100700u && import.thunk_address==0x9011E05Cu && target==0x81691EE8u;
            case 0x0315u: return import.value_address==0x90100718u && import.thunk_address==0x9011E0BCu && target==0x816C8BF0u;
            case 0x031Bu: return import.value_address==0x90100708u && import.thunk_address==0x9011E07Cu && target==0x816C8A48u;
            case 0x031Eu: return import.value_address==0x90100634u && import.thunk_address==0x9011DD2Cu && target==0x816C8B00u;
            case 0x0320u: return import.value_address==0x90100458u && import.thunk_address==0x9011D5BCu && target==0x817AB6D0u;
            case 0x0322u: return import.value_address==0x9010046Cu && import.thunk_address==0x9011D60Cu && target==0x817B3D98u;
            case 0x0325u: return import.value_address==0x90100480u && import.thunk_address==0x9011D65Cu && target==0x817B8B58u;
            case 0x0326u: return import.value_address==0x90100454u && import.thunk_address==0x9011D5ACu && target==0x817B40D0u;
            case 0x0327u: return import.value_address==0x9010062Cu && import.thunk_address==0x9011DD0Cu && target==0x817AEFE8u;
            case 0x032Au: return import.value_address==0x90100618u && import.thunk_address==0x9011DCBCu && target==0x817BD708u;
            case 0x032Cu: return import.value_address==0x9010061Cu && import.thunk_address==0x9011DCCCu && target==0x817BC600u;
            case 0x032Du: return import.value_address==0x901006F0u && import.thunk_address==0x9011E01Cu && target==0x817BC6E8u;
            case 0x0331u: return import.value_address==0x901006E4u && import.thunk_address==0x9011DFECu && target==0x817BCC38u;
            case 0x0334u: return import.value_address==0x90100620u && import.thunk_address==0x9011DCDCu && target==0x817C5290u;
            case 0x0336u: return import.value_address==0x9010047Cu && import.thunk_address==0x9011D64Cu && target==0x817BD0D8u;
            case 0x0338u: return import.value_address==0x90100624u && import.thunk_address==0x9011DCECu && target==0x817C47D0u;
            case 0x0339u: return import.value_address==0x901006ECu && import.thunk_address==0x9011E00Cu && target==0x817BFCB0u;
            case 0x033Au: return import.value_address==0x90100630u && import.thunk_address==0x9011DD1Cu && target==0x817B3770u;
            case 0x033Bu: return import.value_address==0x9010075Cu && import.thunk_address==0x9011E23Cu && target==0x817BE048u;
            case 0x033Cu: return import.value_address==0x901006D8u && import.thunk_address==0x9011DFBCu && target==0x817AE900u;
            case 0x033Fu: return import.value_address==0x901006E0u && import.thunk_address==0x9011DFDCu && target==0x817AF168u;
            case 0x0340u: return import.value_address==0x90100444u && import.thunk_address==0x9011D56Cu && target==0x817BC088u;
            case 0x0342u: return import.value_address==0x90100760u && import.thunk_address==0x9011E24Cu && target==0x817C18E0u;
            case 0x0346u: return import.value_address==0x901006D4u && import.thunk_address==0x9011DFACu && target==0x817AE868u;
            case 0x0347u: return import.value_address==0x90100740u && import.thunk_address==0x9011E15Cu && target==0x817AEC98u;
            case 0x0348u: return import.value_address==0x9010073Cu && import.thunk_address==0x9011E14Cu && target==0x817AEAB8u;
            case 0x0349u: return import.value_address==0x9010045Cu && import.thunk_address==0x9011D5CCu && target==0x817BFD58u;
            case 0x034Au: return import.value_address==0x901006DCu && import.thunk_address==0x9011DFCCu && target==0x817B8A58u;
            case 0x034Bu: return import.value_address==0x90100478u && import.thunk_address==0x9011D63Cu && target==0x8177DA10u;
            case 0x034Cu: return import.value_address==0x90100448u && import.thunk_address==0x9011D57Cu && target==0x8177DAC8u;
            case 0x034Eu: return import.value_address==0x90100440u && import.thunk_address==0x9011D55Cu && target==0x8177DB78u;
            case 0x034Fu: return import.value_address==0x90100468u && import.thunk_address==0x9011D5FCu && target==0x8177DA38u;
            case 0x0350u: return import.value_address==0x90100484u && import.thunk_address==0x9011D66Cu && target==0x8177DA60u;
            case 0x0353u: return import.value_address==0x90100464u && import.thunk_address==0x9011D5ECu && target==0x8177DAA0u;
            case 0x0355u: return import.value_address==0x9010044Cu && import.thunk_address==0x9011D58Cu && target==0x8177D978u;
            case 0x0357u: return import.value_address==0x90100600u && import.thunk_address==0x9011DC5Cu && target==0x817C4A58u;
            case 0x0358u: return import.value_address==0x90100604u && import.thunk_address==0x9011DC6Cu && target==0x817C56E0u;
            case 0x0359u: return import.value_address==0x90100608u && import.thunk_address==0x9011DC7Cu && target==0x817C5390u;
            case 0x035Au: return import.value_address==0x9010060Cu && import.thunk_address==0x9011DC8Cu && target==0x817C54D0u;
            case 0x035Fu: return import.value_address==0x90100470u && import.thunk_address==0x9011D61Cu && target==0x817B3D10u;
            case 0x0361u: return import.value_address==0x90100450u && import.thunk_address==0x9011D59Cu && target==0x817BAB20u;
            case 0x0362u: return import.value_address==0x901006D0u && import.thunk_address==0x9011DF9Cu && target==0x817B8A68u;
            case 0x0363u: return import.value_address==0x90100720u && import.thunk_address==0x9011E0DCu && target==0x817C1240u;
            case 0x0364u: return import.value_address==0x90100710u && import.thunk_address==0x9011E09Cu && target==0x817DA200u;
            case 0x0373u: return import.value_address==0x901006E8u && import.thunk_address==0x9011DFFCu && target==0x817BCB40u;
            case 0x0377u: return import.value_address==0x90100724u && import.thunk_address==0x9011E0ECu && target==0x817B3FB0u;
            case 0x0379u: return import.value_address==0x9010072Cu && import.thunk_address==0x9011E10Cu && target==0x817A90F0u;
            case 0x037Au: return import.value_address==0x90100730u && import.thunk_address==0x9011E11Cu && target==0x817A9860u;
            case 0x037Bu: return import.value_address==0x90100734u && import.thunk_address==0x9011E12Cu && target==0x817A9310u;
            case 0x037Cu: return import.value_address==0x90100738u && import.thunk_address==0x9011E13Cu && target==0x817AED90u;
            case 0x037Eu: return import.value_address==0x90100704u && import.thunk_address==0x9011E06Cu && target==0x817BD450u;
            case 0x038Au: return import.value_address==0x901006F8u && import.thunk_address==0x9011E03Cu && target==0x817C0008u;
            case 0x0391u: return import.value_address==0x90100714u && import.thunk_address==0x9011E0ACu && target==0x817C0468u;
            case 0x0395u: return import.value_address==0x901006F4u && import.thunk_address==0x9011E02Cu && target==0x817BFF00u;
            case 0x0397u: return import.value_address==0x90100764u && import.thunk_address==0x9011E25Cu && target==0x817BE098u;
            case 0x039Eu: return import.value_address==0x90100610u && import.thunk_address==0x9011DC9Cu && target==0x817C0B70u;
            case 0x03BEu: return import.value_address==0x90100680u && import.thunk_address==0x9011DE5Cu && target==0x816C5078u;
            case 0x03C3u: return import.value_address==0x901004C0u && import.thunk_address==0x9011D75Cu && target==0x816D9828u;
            case 0x03C9u: return import.value_address==0x90100498u && import.thunk_address==0x9011D6BCu && target==0x81692440u;
            case 0x03E2u: return import.value_address==0x90100628u && import.thunk_address==0x9011DCFCu && target==0x817BFC10u;
            case 0x03EEu: return import.value_address==0x90100748u && import.thunk_address==0x9011E17Cu && target==0x81721AC0u;
            case 0x03EFu: return import.value_address==0x9010074Cu && import.thunk_address==0x9011E18Cu && target==0x81721A70u;
            case 0x0414u: return import.value_address==0x90100584u && import.thunk_address==0x9011DA6Cu && target==0x8171B9A8u;
            case 0x0419u: return import.value_address==0x90100750u && import.thunk_address==0x9011E19Cu && target==0x81722020u;
            case 0x041Bu: return import.value_address==0x90100758u && import.thunk_address==0x9011E1BCu && target==0x817221A8u;
            case 0x042Bu: return import.value_address==0x90100754u && import.thunk_address==0x9011E1ACu && target==0x8171D460u;
            case 0x0436u: return import.value_address==0x90100768u && import.thunk_address==0x9011E26Cu && target==0x81721C58u;
            case 0x0438u: return import.value_address==0x9010049Cu && import.thunk_address==0x9011D6CCu && target==0x81722A30u;
            case 0x043Au: return import.value_address==0x90100488u && import.thunk_address==0x9011D67Cu && target==0x81722390u;
            case 0x0440u: return import.value_address==0x90100778u && import.thunk_address==0x9011E2ACu && target==0x8171CA90u;
            case 0x0460u: return import.value_address==0x90100770u && import.thunk_address==0x9011E28Cu && target==0x81722F00u;
            case 0x0468u: return import.value_address==0x90100424u && import.thunk_address==0x9011D4ECu && target==0x81722738u;
            case 0x046Au: return import.value_address==0x90100438u && import.thunk_address==0x9011D53Cu && target==0x81693B28u;
            case 0x047Du: return import.value_address==0x901006A0u && import.thunk_address==0x9011DEDCu && target==0x816C6130u;
            case 0x0489u: return import.value_address==0x90100408u && import.thunk_address==0x9011D47Cu && target==0x816E69E0u;
            case 0x048Au: return import.value_address==0x9010040Cu && import.thunk_address==0x9011D48Cu && target==0x816E6AB0u;
            case 0x048Bu: return import.value_address==0x90100410u && import.thunk_address==0x9011D49Cu && target==0x816E6858u;
            case 0x0492u: return import.value_address==0x901004A4u && import.thunk_address==0x9011D6ECu && target==0x816D85C8u;
            case 0x04A8u: return import.value_address==0x9010055Cu && import.thunk_address==0x9011D9CCu && target==0x816B7BE0u;
            case 0x04AAu: return import.value_address==0x9010064Cu && import.thunk_address==0x9011DD8Cu && target==0x816BF3C8u;
            case 0x04ABu: return import.value_address==0x90100650u && import.thunk_address==0x9011DD9Cu && target==0x816BEDA8u;
            case 0x04ACu: return import.value_address==0x9010076Cu && import.thunk_address==0x9011E27Cu && target==0x816FC4B0u;
            case 0x04F0u: return import.value_address==0x901004CCu && import.thunk_address==0x9011D78Cu && target==0x816DCFC0u;
            case 0x04F7u: return import.value_address==0x90100518u && import.thunk_address==0x9011D8BCu && target==0x816B1F68u;
            case 0x04F8u: return import.value_address==0x9010051Cu && import.thunk_address==0x9011D8CCu && target==0x816B2018u;
            case 0x051Cu: return import.value_address==0x901005C8u && import.thunk_address==0x9011DB7Cu && target==0x816DF598u;
            case 0x051Du: return import.value_address==0x901005C4u && import.thunk_address==0x9011DB6Cu && target==0x816DF8B0u;
            case 0x0527u: return import.value_address==0x90100614u && import.thunk_address==0x9011DCACu && target==0x817C0AA0u;
            case 0x0532u: return import.value_address==0x90100784u && import.thunk_address==0x9011E2DCu && target==0x816FCBE8u;
            case 0x054Bu: return import.value_address==0x901005E4u && import.thunk_address==0x9011DBECu && target==0x816DEF20u;
            case 0x059Cu: return import.value_address==0x9010069Cu && import.thunk_address==0x9011DECCu && target==0x816C37D0u;
            case 0x061Du: return import.value_address==0x901004F0u && import.thunk_address==0x9011D81Cu && target==0x816D7760u;
            case 0x061Eu: return import.value_address==0x901004F4u && import.thunk_address==0x9011D82Cu && target==0x816D7778u;
            case 0x061Fu: return import.value_address==0x901004F8u && import.thunk_address==0x9011D83Cu && target==0x816D77A0u;
            case 0x0642u: return import.value_address==0x901006B8u && import.thunk_address==0x9011DF3Cu && target==0x816E8EC8u;
            case 0x0643u: return import.value_address==0x901006BCu && import.thunk_address==0x9011DF4Cu && target==0x8168C9D0u;
            case 0x0648u: return import.value_address==0x901006B4u && import.thunk_address==0x9011DF2Cu && target==0x816EA4A0u;
            case 0x06A4u: return import.value_address==0x9010068Cu && import.thunk_address==0x9011DE8Cu && target==0x816C45F8u;
            case 0x06A5u: return import.value_address==0x9010067Cu && import.thunk_address==0x9011DE4Cu && target==0x816C6240u;
            case 0x06A8u: return import.value_address==0x90100678u && import.thunk_address==0x9011DE3Cu && target==0x816C4FE8u;
            case 0x070Bu: return import.value_address==0x901004FCu && import.thunk_address==0x9011D84Cu && target==0x816DD1F0u;
            case 0x070Eu: return import.value_address==0x90100780u && import.thunk_address==0x9011E2CCu && target==0x8169A108u;
            case 0x070Fu: return import.value_address==0x90100500u && import.thunk_address==0x9011D85Cu && target==0x816D8978u;
            case 0x0710u: return import.value_address==0x90100504u && import.thunk_address==0x9011D86Cu && target==0x816D8988u;
            case 0x0711u: return import.value_address==0x90100508u && import.thunk_address==0x9011D87Cu && target==0x816D8A00u;
            case 0x0771u: return import.value_address==0x901005ECu && import.thunk_address==0x9011DC0Cu && target==0x816B2160u;
            case 0x07D9u: return import.value_address==0x90100570u && import.thunk_address==0x9011DA1Cu && target==0x816BA948u;
            case 0x07DBu: return import.value_address==0x90100690u && import.thunk_address==0x9011DE9Cu && target==0x816E2ED0u;
            case 0x0814u: return import.value_address==0x9010070Cu && import.thunk_address==0x9011E08Cu && target==0x817BDCE0u;
            case 0x082Au: return import.value_address==0x90100474u && import.thunk_address==0x9011D62Cu && target==0x817BCAA0u;
            case 0x083Au: return import.value_address==0x90100544u && import.thunk_address==0x9011D96Cu && target==0x816AC408u;
            case 0x083Bu: return import.value_address==0x901006C4u && import.thunk_address==0x9011DF6Cu && target==0x816A1238u;
            case 0x0848u: return import.value_address==0x901005E8u && import.thunk_address==0x9011DBFCu && target==0x816B1BC0u;
            case 0x085Au: return import.value_address==0x90100540u && import.thunk_address==0x9011D95Cu && target==0x8180E048u;
            case 0x0866u: return import.value_address==0x9010052Cu && import.thunk_address==0x9011D90Cu && target==0x816D8B90u;
            case 0x0867u: return import.value_address==0x90100530u && import.thunk_address==0x9011D91Cu && target==0x816D8C18u;
            case 0x0868u: return import.value_address==0x9010053Cu && import.thunk_address==0x9011D94Cu && target==0x816DAD28u;
            case 0x0869u: return import.value_address==0x90100534u && import.thunk_address==0x9011D92Cu && target==0x816DAE00u;
            case 0x086Au: return import.value_address==0x90100538u && import.thunk_address==0x9011D93Cu && target==0x816DADA8u;
            case 0x0872u: return import.value_address==0x90100548u && import.thunk_address==0x9011D97Cu && target==0x8180D970u;
            case 0x0878u: return import.value_address==0x901006FCu && import.thunk_address==0x9011E04Cu && target==0x816E1500u;
            case 0x087Du: return import.value_address==0x9010071Cu && import.thunk_address==0x9011E0CCu && target==0x816C7EB8u;
            case 0x0AEBu: return import.value_address==0x9010077Cu && import.thunk_address==0x9011E2BCu && target==0x816FC4D0u;
            case 0x0AECu: return import.value_address==0x901005E0u && import.thunk_address==0x9011DBDCu && target==0x816B1CF8u;
            case 0x0AF7u: return import.value_address==0x90100660u && import.thunk_address==0x9011DDDCu && target==0x816BAEC0u;
            case 0x0B22u: return import.value_address==0x9010056Cu && import.thunk_address==0x9011DA0Cu && target==0x816B8028u;
            case 0x0B24u: return import.value_address==0x90100574u && import.thunk_address==0x9011DA2Cu && target==0x816BA718u;
            case 0x0B2Au: return import.value_address==0x901006CCu && import.thunk_address==0x9011DF8Cu && target==0x8168B548u;
            case 0x0B34u: return import.value_address==0x90100774u && import.thunk_address==0x9011E29Cu && target==0x816E3F78u;
            case 0x0B44u: return import.value_address==0x9010065Cu && import.thunk_address==0x9011DDCCu && target==0x816E0CA0u;
            case 0x0B45u: return import.value_address==0x901006C8u && import.thunk_address==0x9011DF7Cu && target==0x816A1418u;
            case 0x0B46u: return import.value_address==0x90100490u && import.thunk_address==0x9011D69Cu && target==0x8168AF28u;
            case 0x0B48u: return import.value_address==0x901004C8u && import.thunk_address==0x9011D77Cu && target==0x816D85A0u;
            default: return false;
          }
        }
        if (metro_profile_name=="deviceselector.xex") {
          if (!(xex->GetBaseAddress()==0x916D0000u && xex->GetImageSize()==94208u && module.user.entry_point==0x916D7230u) || library.imports.size()!=87u) return false;
          switch (import.ordinal) {
            case 0x0193u: return import.value_address==0x916D04E0u && import.thunk_address==0x916D80B4u && target==0x816F4AB8u;
            case 0x0196u: return import.value_address==0x916D04A8u && import.thunk_address==0x916D7FD4u && target==0x816F2480u;
            case 0x0199u: return import.value_address==0x916D04B8u && import.thunk_address==0x916D8014u && target==0x816F4AE0u;
            case 0x01A5u: return import.value_address==0x916D0498u && import.thunk_address==0x916D7F94u && target==0x816A0D70u;
            case 0x01A6u: return import.value_address==0x916D049Cu && import.thunk_address==0x916D7FA4u && target==0x8169F4A8u;
            case 0x01CDu: return import.value_address==0x916D0540u && import.thunk_address==0x916D8234u && target==0x816E16E0u;
            case 0x01CFu: return import.value_address==0x916D0420u && import.thunk_address==0x916D7DB4u && target==0x816E03B8u;
            case 0x01E5u: return import.value_address==0x916D0458u && import.thunk_address==0x916D7E94u && target==0x816E09F8u;
            case 0x01E6u: return import.value_address==0x916D043Cu && import.thunk_address==0x916D7E24u && target==0x816E35A8u;
            case 0x01EAu: return import.value_address==0x916D0558u && import.thunk_address==0x916D8294u && target==0x816E67A0u;
            case 0x01EBu: return import.value_address==0x916D0554u && import.thunk_address==0x916D8284u && target==0x816E67E8u;
            case 0x01ECu: return import.value_address==0x916D054Cu && import.thunk_address==0x916D8264u && target==0x816E6AB0u;
            case 0x01EDu: return import.value_address==0x916D0550u && import.thunk_address==0x916D8274u && target==0x816E6858u;
            case 0x01F5u: return import.value_address==0x916D04ACu && import.thunk_address==0x916D7FE4u && target==0x816A2588u;
            case 0x01F8u: return import.value_address==0x916D0468u && import.thunk_address==0x916D7ED4u && target==0x816A26F8u;
            case 0x020Fu: return import.value_address==0x916D046Cu && import.thunk_address==0x916D7EE4u && target==0x816E0BF0u;
            case 0x0210u: return import.value_address==0x916D0518u && import.thunk_address==0x916D8194u && target==0x816DD118u;
            case 0x0245u: return import.value_address==0x916D04B0u && import.thunk_address==0x916D7FF4u && target==0x816C8890u;
            case 0x0246u: return import.value_address==0x916D052Cu && import.thunk_address==0x916D81E4u && target==0x816CAF08u;
            case 0x024Bu: return import.value_address==0x916D0548u && import.thunk_address==0x916D8254u && target==0x816BC9D0u;
            case 0x024Cu: return import.value_address==0x916D0544u && import.thunk_address==0x916D8244u && target==0x816BCAA8u;
            case 0x0250u: return import.value_address==0x916D0474u && import.thunk_address==0x916D7F04u && target==0x816F1070u;
            case 0x025Du: return import.value_address==0x916D0480u && import.thunk_address==0x916D7F34u && target==0x816EEE58u;
            case 0x028Au: return import.value_address==0x916D0488u && import.thunk_address==0x916D7F54u && target==0x816A9378u;
            case 0x028Bu: return import.value_address==0x916D048Cu && import.thunk_address==0x916D7F64u && target==0x816A8C00u;
            case 0x02E9u: return import.value_address==0x916D04A4u && import.thunk_address==0x916D7FC4u && target==0x816CB168u;
            case 0x0315u: return import.value_address==0x916D0444u && import.thunk_address==0x916D7E44u && target==0x816C8BF0u;
            case 0x031Bu: return import.value_address==0x916D0504u && import.thunk_address==0x916D8144u && target==0x816C8A48u;
            case 0x031Eu: return import.value_address==0x916D0440u && import.thunk_address==0x916D7E34u && target==0x816C8B00u;
            case 0x0320u: return import.value_address==0x916D04DCu && import.thunk_address==0x916D80A4u && target==0x817AB6D0u;
            case 0x0322u: return import.value_address==0x916D04ECu && import.thunk_address==0x916D80E4u && target==0x817B3D98u;
            case 0x0325u: return import.value_address==0x916D04FCu && import.thunk_address==0x916D8124u && target==0x817B8B58u;
            case 0x0326u: return import.value_address==0x916D04D8u && import.thunk_address==0x916D8094u && target==0x817B40D0u;
            case 0x032Au: return import.value_address==0x916D044Cu && import.thunk_address==0x916D7E64u && target==0x817BD708u;
            case 0x0331u: return import.value_address==0x916D0410u && import.thunk_address==0x916D7D74u && target==0x817BCC38u;
            case 0x0336u: return import.value_address==0x916D04F8u && import.thunk_address==0x916D8114u && target==0x817BD0D8u;
            case 0x033Bu: return import.value_address==0x916D04BCu && import.thunk_address==0x916D8024u && target==0x817BE048u;
            case 0x033Cu: return import.value_address==0x916D0470u && import.thunk_address==0x916D7EF4u && target==0x817AE900u;
            case 0x033Fu: return import.value_address==0x916D0404u && import.thunk_address==0x916D7D44u && target==0x817AF168u;
            case 0x0340u: return import.value_address==0x916D04C8u && import.thunk_address==0x916D8054u && target==0x817BC088u;
            case 0x0342u: return import.value_address==0x916D04C0u && import.thunk_address==0x916D8034u && target==0x817C18E0u;
            case 0x0346u: return import.value_address==0x916D0494u && import.thunk_address==0x916D7F84u && target==0x817AE868u;
            case 0x0349u: return import.value_address==0x916D04B4u && import.thunk_address==0x916D8004u && target==0x817BFD58u;
            case 0x034Au: return import.value_address==0x916D0514u && import.thunk_address==0x916D8184u && target==0x817B8A58u;
            case 0x034Bu: return import.value_address==0x916D04F4u && import.thunk_address==0x916D8104u && target==0x8177DA10u;
            case 0x034Cu: return import.value_address==0x916D04CCu && import.thunk_address==0x916D8064u && target==0x8177DAC8u;
            case 0x034Eu: return import.value_address==0x916D04C4u && import.thunk_address==0x916D8044u && target==0x8177DB78u;
            case 0x034Fu: return import.value_address==0x916D04E8u && import.thunk_address==0x916D80D4u && target==0x8177DA38u;
            case 0x0350u: return import.value_address==0x916D0500u && import.thunk_address==0x916D8134u && target==0x8177DA60u;
            case 0x0353u: return import.value_address==0x916D04E4u && import.thunk_address==0x916D80C4u && target==0x8177DAA0u;
            case 0x0355u: return import.value_address==0x916D04D0u && import.thunk_address==0x916D8074u && target==0x8177D978u;
            case 0x0357u: return import.value_address==0x916D0510u && import.thunk_address==0x916D8174u && target==0x817C4A58u;
            case 0x0358u: return import.value_address==0x916D0490u && import.thunk_address==0x916D7F74u && target==0x817C56E0u;
            case 0x0359u: return import.value_address==0x916D050Cu && import.thunk_address==0x916D8164u && target==0x817C5390u;
            case 0x035Au: return import.value_address==0x916D0524u && import.thunk_address==0x916D81C4u && target==0x817C54D0u;
            case 0x035Fu: return import.value_address==0x916D0400u && import.thunk_address==0x916D7D34u && target==0x817B3D10u;
            case 0x0361u: return import.value_address==0x916D04D4u && import.thunk_address==0x916D8084u && target==0x817BAB20u;
            case 0x0362u: return import.value_address==0x916D0508u && import.thunk_address==0x916D8154u && target==0x817B8A68u;
            case 0x0364u: return import.value_address==0x916D0484u && import.thunk_address==0x916D7F44u && target==0x817DA200u;
            case 0x0371u: return import.value_address==0x916D051Cu && import.thunk_address==0x916D81A4u && target==0x817DA2C8u;
            case 0x0372u: return import.value_address==0x916D0520u && import.thunk_address==0x916D81B4u && target==0x817C0D70u;
            case 0x0388u: return import.value_address==0x916D0448u && import.thunk_address==0x916D7E54u && target==0x817C1538u;
            case 0x038Au: return import.value_address==0x916D0450u && import.thunk_address==0x916D7E74u && target==0x817C0008u;
            case 0x0395u: return import.value_address==0x916D0454u && import.thunk_address==0x916D7E84u && target==0x817BFF00u;
            case 0x0397u: return import.value_address==0x916D040Cu && import.thunk_address==0x916D7D64u && target==0x817BE098u;
            case 0x03D2u: return import.value_address==0x916D0414u && import.thunk_address==0x916D7D84u && target==0x81699010u;
            case 0x0414u: return import.value_address==0x916D0464u && import.thunk_address==0x916D7EC4u && target==0x8171B9A8u;
            case 0x0438u: return import.value_address==0x916D04A0u && import.thunk_address==0x916D7FB4u && target==0x81722A30u;
            case 0x043Au: return import.value_address==0x916D0438u && import.thunk_address==0x916D7E14u && target==0x81722390u;
            case 0x04C1u: return import.value_address==0x916D0408u && import.thunk_address==0x916D7D54u && target==0x81698BF8u;
            case 0x050Du: return import.value_address==0x916D0418u && import.thunk_address==0x916D7D94u && target==0x816A1C20u;
            case 0x0618u: return import.value_address==0x916D0424u && import.thunk_address==0x916D7DC4u && target==0x816A6920u;
            case 0x0619u: return import.value_address==0x916D0478u && import.thunk_address==0x916D7F14u && target==0x816A4540u;
            case 0x0620u: return import.value_address==0x916D0534u && import.thunk_address==0x916D8204u && target==0x816A4A60u;
            case 0x0629u: return import.value_address==0x916D053Cu && import.thunk_address==0x916D8224u && target==0x816A46C0u;
            case 0x062Au: return import.value_address==0x916D0538u && import.thunk_address==0x916D8214u && target==0x816A4F18u;
            case 0x062Du: return import.value_address==0x916D0434u && import.thunk_address==0x916D7E04u && target==0x816A4588u;
            case 0x0631u: return import.value_address==0x916D042Cu && import.thunk_address==0x916D7DE4u && target==0x816A4910u;
            case 0x0632u: return import.value_address==0x916D0528u && import.thunk_address==0x916D81D4u && target==0x816A4C08u;
            case 0x0634u: return import.value_address==0x916D0428u && import.thunk_address==0x916D7DD4u && target==0x816A4B60u;
            case 0x0636u: return import.value_address==0x916D041Cu && import.thunk_address==0x916D7DA4u && target==0x816A49F8u;
            case 0x0638u: return import.value_address==0x916D0430u && import.thunk_address==0x916D7DF4u && target==0x816A4E70u;
            case 0x0639u: return import.value_address==0x916D0460u && import.thunk_address==0x916D7EB4u && target==0x816EF020u;
            case 0x0645u: return import.value_address==0x916D045Cu && import.thunk_address==0x916D7EA4u && target==0x816E8DF8u;
            case 0x06A5u: return import.value_address==0x916D0530u && import.thunk_address==0x916D81F4u && target==0x816C6240u;
            case 0x082Au: return import.value_address==0x916D04F0u && import.thunk_address==0x916D80F4u && target==0x817BCAA0u;
            case 0x0B46u: return import.value_address==0x916D047Cu && import.thunk_address==0x916D7F24u && target==0x8168AF28u;
            default: return false;
          }
        }
        if (metro_profile_name=="vk.xex") {
          if (!(xex->GetBaseAddress()==0x917D0000u && xex->GetImageSize()==114688u && module.user.entry_point==0x917DFBA8u) || library.imports.size()!=89u) return false;
          switch (import.ordinal) {
            case 0x0193u: return import.value_address==0x917D0540u && import.thunk_address==0x917E0998u && target==0x816F4AB8u;
            case 0x0196u: return import.value_address==0x917D050Cu && import.thunk_address==0x917E08C8u && target==0x816F2480u;
            case 0x019Bu: return import.value_address==0x917D04B0u && import.thunk_address==0x917E0758u && target==0x816F1D90u;
            case 0x019Cu: return import.value_address==0x917D04BCu && import.thunk_address==0x917E0788u && target==0x816F1C48u;
            case 0x019Du: return import.value_address==0x917D051Cu && import.thunk_address==0x917E0908u && target==0x816F4C78u;
            case 0x019Eu: return import.value_address==0x917D0440u && import.thunk_address==0x917E0598u && target==0x816F2A10u;
            case 0x01C0u: return import.value_address==0x917D04B4u && import.thunk_address==0x917E0768u && target==0x816F2ED0u;
            case 0x01C1u: return import.value_address==0x917D04E4u && import.thunk_address==0x917E0828u && target==0x816F1D48u;
            case 0x01CFu: return import.value_address==0x917D04ACu && import.thunk_address==0x917E0748u && target==0x816E03B8u;
            case 0x01EAu: return import.value_address==0x917D0478u && import.thunk_address==0x917E0678u && target==0x816E67A0u;
            case 0x01EBu: return import.value_address==0x917D0560u && import.thunk_address==0x917E0A18u && target==0x816E67E8u;
            case 0x01ECu: return import.value_address==0x917D0474u && import.thunk_address==0x917E0668u && target==0x816E6AB0u;
            case 0x01F4u: return import.value_address==0x917D0404u && import.thunk_address==0x917E04A8u && target==0x816A2F88u;
            case 0x01F5u: return import.value_address==0x917D0510u && import.thunk_address==0x917E08D8u && target==0x816A2588u;
            case 0x020Bu: return import.value_address==0x917D0520u && import.thunk_address==0x917E0918u && target==0x816D7D38u;
            case 0x0245u: return import.value_address==0x917D0514u && import.thunk_address==0x917E08E8u && target==0x816C8890u;
            case 0x024Bu: return import.value_address==0x917D0500u && import.thunk_address==0x917E0898u && target==0x816BC9D0u;
            case 0x024Cu: return import.value_address==0x917D04FCu && import.thunk_address==0x917E0888u && target==0x816BCAA8u;
            case 0x031Eu: return import.value_address==0x917D04ECu && import.thunk_address==0x917E0848u && target==0x816C8B00u;
            case 0x0320u: return import.value_address==0x917D053Cu && import.thunk_address==0x917E0988u && target==0x817AB6D0u;
            case 0x0322u: return import.value_address==0x917D054Cu && import.thunk_address==0x917E09C8u && target==0x817B3D98u;
            case 0x0325u: return import.value_address==0x917D0558u && import.thunk_address==0x917E09F8u && target==0x817B8B58u;
            case 0x0326u: return import.value_address==0x917D0538u && import.thunk_address==0x917E0978u && target==0x817B40D0u;
            case 0x0327u: return import.value_address==0x917D04C0u && import.thunk_address==0x917E0798u && target==0x817AEFE8u;
            case 0x0329u: return import.value_address==0x917D04A4u && import.thunk_address==0x917E0728u && target==0x817BDDE8u;
            case 0x032Au: return import.value_address==0x917D0420u && import.thunk_address==0x917E0518u && target==0x817BD708u;
            case 0x032Eu: return import.value_address==0x917D04A8u && import.thunk_address==0x917E0738u && target==0x817BD6A8u;
            case 0x0330u: return import.value_address==0x917D0488u && import.thunk_address==0x917E06B8u && target==0x817BCE00u;
            case 0x0331u: return import.value_address==0x917D0458u && import.thunk_address==0x917E05F8u && target==0x817BCC38u;
            case 0x0332u: return import.value_address==0x917D045Cu && import.thunk_address==0x917E0608u && target==0x817BC610u;
            case 0x0335u: return import.value_address==0x917D04A0u && import.thunk_address==0x917E0718u && target==0x817BDC78u;
            case 0x0336u: return import.value_address==0x917D0490u && import.thunk_address==0x917E06D8u && target==0x817BD0D8u;
            case 0x0338u: return import.value_address==0x917D0460u && import.thunk_address==0x917E0618u && target==0x817C47D0u;
            case 0x033Au: return import.value_address==0x917D04D0u && import.thunk_address==0x917E07D8u && target==0x817B3770u;
            case 0x033Bu: return import.value_address==0x917D044Cu && import.thunk_address==0x917E05C8u && target==0x817BE048u;
            case 0x033Cu: return import.value_address==0x917D0438u && import.thunk_address==0x917E0578u && target==0x817AE900u;
            case 0x033Fu: return import.value_address==0x917D041Cu && import.thunk_address==0x917E0508u && target==0x817AF168u;
            case 0x0340u: return import.value_address==0x917D0528u && import.thunk_address==0x917E0938u && target==0x817BC088u;
            case 0x0342u: return import.value_address==0x917D0450u && import.thunk_address==0x917E05D8u && target==0x817C18E0u;
            case 0x0344u: return import.value_address==0x917D0454u && import.thunk_address==0x917E05E8u && target==0x817BE0D8u;
            case 0x0346u: return import.value_address==0x917D0434u && import.thunk_address==0x917E0568u && target==0x817AE868u;
            case 0x0348u: return import.value_address==0x917D0430u && import.thunk_address==0x917E0558u && target==0x817AEAB8u;
            case 0x0349u: return import.value_address==0x917D0518u && import.thunk_address==0x917E08F8u && target==0x817BFD58u;
            case 0x034Au: return import.value_address==0x917D0508u && import.thunk_address==0x917E08B8u && target==0x817B8A58u;
            case 0x034Bu: return import.value_address==0x917D0554u && import.thunk_address==0x917E09E8u && target==0x8177DA10u;
            case 0x034Cu: return import.value_address==0x917D052Cu && import.thunk_address==0x917E0948u && target==0x8177DAC8u;
            case 0x034Eu: return import.value_address==0x917D0524u && import.thunk_address==0x917E0928u && target==0x8177DB78u;
            case 0x034Fu: return import.value_address==0x917D0548u && import.thunk_address==0x917E09B8u && target==0x8177DA38u;
            case 0x0350u: return import.value_address==0x917D055Cu && import.thunk_address==0x917E0A08u && target==0x8177DA60u;
            case 0x0353u: return import.value_address==0x917D0544u && import.thunk_address==0x917E09A8u && target==0x8177DAA0u;
            case 0x0355u: return import.value_address==0x917D0530u && import.thunk_address==0x917E0958u && target==0x8177D978u;
            case 0x0357u: return import.value_address==0x917D043Cu && import.thunk_address==0x917E0588u && target==0x817C4A58u;
            case 0x0358u: return import.value_address==0x917D0428u && import.thunk_address==0x917E0538u && target==0x817C56E0u;
            case 0x0359u: return import.value_address==0x917D0424u && import.thunk_address==0x917E0528u && target==0x817C5390u;
            case 0x035Fu: return import.value_address==0x917D0418u && import.thunk_address==0x917E04F8u && target==0x817B3D10u;
            case 0x0361u: return import.value_address==0x917D0534u && import.thunk_address==0x917E0968u && target==0x817BAB20u;
            case 0x0362u: return import.value_address==0x917D0504u && import.thunk_address==0x917E08A8u && target==0x817B8A68u;
            case 0x0364u: return import.value_address==0x917D04D8u && import.thunk_address==0x917E07F8u && target==0x817DA200u;
            case 0x0371u: return import.value_address==0x917D0444u && import.thunk_address==0x917E05A8u && target==0x817DA2C8u;
            case 0x0379u: return import.value_address==0x917D040Cu && import.thunk_address==0x917E04C8u && target==0x817A90F0u;
            case 0x037Au: return import.value_address==0x917D0410u && import.thunk_address==0x917E04D8u && target==0x817A9860u;
            case 0x037Bu: return import.value_address==0x917D0414u && import.thunk_address==0x917E04E8u && target==0x817A9310u;
            case 0x037Cu: return import.value_address==0x917D042Cu && import.thunk_address==0x917E0548u && target==0x817AED90u;
            case 0x037Fu: return import.value_address==0x917D04D4u && import.thunk_address==0x917E07E8u && target==0x817D6FD8u;
            case 0x0384u: return import.value_address==0x917D0484u && import.thunk_address==0x917E06A8u && target==0x817BCBE8u;
            case 0x0385u: return import.value_address==0x917D0480u && import.thunk_address==0x917E0698u && target==0x817BCF30u;
            case 0x038Cu: return import.value_address==0x917D04B8u && import.thunk_address==0x917E0778u && target==0x8177E0B8u;
            case 0x0396u: return import.value_address==0x917D049Cu && import.thunk_address==0x917E0708u && target==0x817C0560u;
            case 0x0399u: return import.value_address==0x917D046Cu && import.thunk_address==0x917E0648u && target==0x817BC668u;
            case 0x039Cu: return import.value_address==0x917D0470u && import.thunk_address==0x917E0658u && target==0x817D31A8u;
            case 0x039Du: return import.value_address==0x917D04DCu && import.thunk_address==0x917E0808u && target==0x8177DF20u;
            case 0x03A6u: return import.value_address==0x917D0448u && import.thunk_address==0x917E05B8u && target==0x817ACA80u;
            case 0x03B1u: return import.value_address==0x917D0494u && import.thunk_address==0x917E06E8u && target==0x817BD1B0u;
            case 0x03B4u: return import.value_address==0x917D0408u && import.thunk_address==0x917E04B8u && target==0x8177E228u;
            case 0x03D2u: return import.value_address==0x917D04E8u && import.thunk_address==0x917E0838u && target==0x81699010u;
            case 0x03DFu: return import.value_address==0x917D0498u && import.thunk_address==0x917E06F8u && target==0x817BD140u;
            case 0x0438u: return import.value_address==0x917D0400u && import.thunk_address==0x917E0498u && target==0x81722A30u;
            case 0x0460u: return import.value_address==0x917D04F0u && import.thunk_address==0x917E0858u && target==0x81722F00u;
            case 0x0464u: return import.value_address==0x917D0468u && import.thunk_address==0x917E0638u && target==0x81722F50u;
            case 0x0468u: return import.value_address==0x917D0464u && import.thunk_address==0x917E0628u && target==0x81722738u;
            case 0x050Du: return import.value_address==0x917D04E0u && import.thunk_address==0x917E0818u && target==0x816A1C20u;
            case 0x057Fu: return import.value_address==0x917D04F8u && import.thunk_address==0x917E0878u && target==0x818106A8u;
            case 0x0580u: return import.value_address==0x917D04CCu && import.thunk_address==0x917E07C8u && target==0x818106E8u;
            case 0x0581u: return import.value_address==0x917D04C8u && import.thunk_address==0x917E07B8u && target==0x81810678u;
            case 0x0582u: return import.value_address==0x917D047Cu && import.thunk_address==0x917E0688u && target==0x818106A0u;
            case 0x0583u: return import.value_address==0x917D048Cu && import.thunk_address==0x917E06C8u && target==0x818106F0u;
            case 0x05F9u: return import.value_address==0x917D04F4u && import.thunk_address==0x917E0868u && target==0x818106F8u;
            case 0x05FAu: return import.value_address==0x917D04C4u && import.thunk_address==0x917E07A8u && target==0x81810700u;
            case 0x082Au: return import.value_address==0x917D0550u && import.thunk_address==0x917E09D8u && target==0x817BCAA0u;
            default: return false;
          }
        }
        if (metro_profile_name=="gamerprofile.xex") {
          if (!(xex->GetBaseAddress()==0x90100000u && xex->GetImageSize()==319488u && module.user.entry_point==0x9011C6C0u) || library.imports.size()!=189u) return false;
          switch (import.ordinal) {
            case 0x0001u: return import.value_address==0x901006ECu && import.thunk_address==0x90126970u && target==0x81742490u;
            case 0x0002u: return import.value_address==0x901006F0u && import.thunk_address==0x90126980u && target==0x81742440u;
            case 0x0070u: return import.value_address==0x9010063Cu && import.thunk_address==0x90126990u && target==0x817415B0u;
            case 0x0135u: return import.value_address==0x90100628u && import.thunk_address==0x901265C0u && target==0x81735880u;
            case 0x0136u: return import.value_address==0x9010062Cu && import.thunk_address==0x901265D0u && target==0x81739668u;
            case 0x0193u: return import.value_address==0x90100548u && import.thunk_address==0x90126240u && target==0x816F4AB8u;
            case 0x0196u: return import.value_address==0x90100578u && import.thunk_address==0x90126300u && target==0x816F2480u;
            case 0x0199u: return import.value_address==0x90100584u && import.thunk_address==0x90126330u && target==0x816F4AE0u;
            case 0x01A5u: return import.value_address==0x9010048Cu && import.thunk_address==0x90125F50u && target==0x816A0D70u;
            case 0x01A6u: return import.value_address==0x90100490u && import.thunk_address==0x90125F60u && target==0x8169F4A8u;
            case 0x01C5u: return import.value_address==0x901006D8u && import.thunk_address==0x90126920u && target==0x816C8E70u;
            case 0x01CBu: return import.value_address==0x901005C0u && import.thunk_address==0x90126420u && target==0x816E2030u;
            case 0x01CDu: return import.value_address==0x901004F0u && import.thunk_address==0x901260E0u && target==0x816E16E0u;
            case 0x01CEu: return import.value_address==0x901004F4u && import.thunk_address==0x901260F0u && target==0x816E0C68u;
            case 0x01CFu: return import.value_address==0x901004D0u && import.thunk_address==0x90126060u && target==0x816E03B8u;
            case 0x01E5u: return import.value_address==0x901004D4u && import.thunk_address==0x90126070u && target==0x816E09F8u;
            case 0x01E8u: return import.value_address==0x90100464u && import.thunk_address==0x90125EB0u && target==0x816BED50u;
            case 0x01EAu: return import.value_address==0x901004C0u && import.thunk_address==0x90126020u && target==0x816E67A0u;
            case 0x01EBu: return import.value_address==0x90100610u && import.thunk_address==0x90126560u && target==0x816E67E8u;
            case 0x01ECu: return import.value_address==0x901004C8u && import.thunk_address==0x90126040u && target==0x816E6AB0u;
            case 0x01EDu: return import.value_address==0x9010060Cu && import.thunk_address==0x90126550u && target==0x816E6858u;
            case 0x01F4u: return import.value_address==0x90100618u && import.thunk_address==0x90126580u && target==0x816A2F88u;
            case 0x01F7u: return import.value_address==0x90100624u && import.thunk_address==0x901265B0u && target==0x816A2F80u;
            case 0x01F8u: return import.value_address==0x90100448u && import.thunk_address==0x90125E40u && target==0x816A26F8u;
            case 0x01FEu: return import.value_address==0x90100684u && import.thunk_address==0x901267D0u && target==0x816CAFD8u;
            case 0x01FFu: return import.value_address==0x90100668u && import.thunk_address==0x90126760u && target==0x816CB070u;
            case 0x0204u: return import.value_address==0x90100604u && import.thunk_address==0x90126530u && target==0x817C04B0u;
            case 0x020Au: return import.value_address==0x901004E8u && import.thunk_address==0x901260C0u && target==0x816D8590u;
            case 0x020Cu: return import.value_address==0x9010069Cu && import.thunk_address==0x90126830u && target==0x816D86A8u;
            case 0x020Fu: return import.value_address==0x90100474u && import.thunk_address==0x90125EF0u && target==0x816E0BF0u;
            case 0x0210u: return import.value_address==0x90100458u && import.thunk_address==0x90125E80u && target==0x816DD118u;
            case 0x0219u: return import.value_address==0x901004ECu && import.thunk_address==0x901260D0u && target==0x816B1F28u;
            case 0x021Au: return import.value_address==0x901004DCu && import.thunk_address==0x90126090u && target==0x816B1968u;
            case 0x021Eu: return import.value_address==0x90100594u && import.thunk_address==0x90126370u && target==0x816DAD00u;
            case 0x0221u: return import.value_address==0x901006B8u && import.thunk_address==0x901268A0u && target==0x816DAA60u;
            case 0x0222u: return import.value_address==0x901004FCu && import.thunk_address==0x90126110u && target==0x816DABE8u;
            case 0x0228u: return import.value_address==0x901004F8u && import.thunk_address==0x90126100u && target==0x816DE1F8u;
            case 0x022Au: return import.value_address==0x90100644u && import.thunk_address==0x901266D0u && target==0x816B16A8u;
            case 0x0231u: return import.value_address==0x901006B4u && import.thunk_address==0x90126890u && target==0x816DB860u;
            case 0x0232u: return import.value_address==0x901006B0u && import.thunk_address==0x90126880u && target==0x816D7860u;
            case 0x0236u: return import.value_address==0x901004E4u && import.thunk_address==0x901260B0u && target==0x816DE888u;
            case 0x0245u: return import.value_address==0x90100580u && import.thunk_address==0x90126320u && target==0x816C8890u;
            case 0x0246u: return import.value_address==0x9010057Cu && import.thunk_address==0x90126310u && target==0x816CAF08u;
            case 0x024Bu: return import.value_address==0x90100524u && import.thunk_address==0x901261B0u && target==0x816BC9D0u;
            case 0x024Cu: return import.value_address==0x90100520u && import.thunk_address==0x901261A0u && target==0x816BCAA8u;
            case 0x0250u: return import.value_address==0x90100640u && import.thunk_address==0x901266C0u && target==0x816F1070u;
            case 0x0255u: return import.value_address==0x901006A0u && import.thunk_address==0x90126840u && target==0x816997B8u;
            case 0x025Au: return import.value_address==0x901004A4u && import.thunk_address==0x90125FB0u && target==0x816EEB78u;
            case 0x0271u: return import.value_address==0x901004B4u && import.thunk_address==0x90125FF0u && target==0x816EE478u;
            case 0x0279u: return import.value_address==0x90100664u && import.thunk_address==0x90126750u && target==0x816EEDB8u;
            case 0x0282u: return import.value_address==0x901006DCu && import.thunk_address==0x90126930u && target==0x816E0250u;
            case 0x028Au: return import.value_address==0x90100478u && import.thunk_address==0x90125F00u && target==0x816A9378u;
            case 0x028Bu: return import.value_address==0x90100460u && import.thunk_address==0x90125EA0u && target==0x816A8C00u;
            case 0x0291u: return import.value_address==0x9010045Cu && import.thunk_address==0x90125E90u && target==0x816A8E50u;
            case 0x02B6u: return import.value_address==0x90100654u && import.thunk_address==0x90126710u && target==0x816A3D58u;
            case 0x02B9u: return import.value_address==0x90100650u && import.thunk_address==0x90126700u && target==0x81690800u;
            case 0x02C3u: return import.value_address==0x901004BCu && import.thunk_address==0x90126010u && target==0x816C2218u;
            case 0x02C7u: return import.value_address==0x901005D8u && import.thunk_address==0x90126480u && target==0x816C6D30u;
            case 0x02D1u: return import.value_address==0x901005D0u && import.thunk_address==0x90126460u && target==0x816C3628u;
            case 0x02D4u: return import.value_address==0x901005D4u && import.thunk_address==0x90126470u && target==0x816C24C8u;
            case 0x02E8u: return import.value_address==0x901004E0u && import.thunk_address==0x901260A0u && target==0x816C6168u;
            case 0x02E9u: return import.value_address==0x901004B8u && import.thunk_address==0x90126000u && target==0x816CB168u;
            case 0x02EEu: return import.value_address==0x90100648u && import.thunk_address==0x901266E0u && target==0x81670190u;
            case 0x02EFu: return import.value_address==0x901006BCu && import.thunk_address==0x901268B0u && target==0x81670B68u;
            case 0x02F0u: return import.value_address==0x90100498u && import.thunk_address==0x90125F80u && target==0x81670E08u;
            case 0x02F2u: return import.value_address==0x9010046Cu && import.thunk_address==0x90125ED0u && target==0x81691EE8u;
            case 0x02F3u: return import.value_address==0x90100660u && import.thunk_address==0x90126740u && target==0x81670460u;
            case 0x02F9u: return import.value_address==0x901005DCu && import.thunk_address==0x90126490u && target==0x816709C8u;
            case 0x02FBu: return import.value_address==0x90100494u && import.thunk_address==0x90125F70u && target==0x81670740u;
            case 0x02FCu: return import.value_address==0x90100658u && import.thunk_address==0x90126720u && target==0x81670C00u;
            case 0x030Au: return import.value_address==0x901006C4u && import.thunk_address==0x901268D0u && target==0x81670A50u;
            case 0x0315u: return import.value_address==0x901006C0u && import.thunk_address==0x901268C0u && target==0x816C8BF0u;
            case 0x031Bu: return import.value_address==0x9010056Cu && import.thunk_address==0x901262D0u && target==0x816C8A48u;
            case 0x031Eu: return import.value_address==0x90100568u && import.thunk_address==0x901262C0u && target==0x816C8B00u;
            case 0x0320u: return import.value_address==0x90100540u && import.thunk_address==0x90126220u && target==0x817AB6D0u;
            case 0x0322u: return import.value_address==0x90100554u && import.thunk_address==0x90126270u && target==0x817B3D98u;
            case 0x0325u: return import.value_address==0x90100560u && import.thunk_address==0x901262A0u && target==0x817B8B58u;
            case 0x0326u: return import.value_address==0x90100488u && import.thunk_address==0x90125F40u && target==0x817B40D0u;
            case 0x0327u: return import.value_address==0x901005F0u && import.thunk_address==0x901264E0u && target==0x817AEFE8u;
            case 0x0328u: return import.value_address==0x901005A4u && import.thunk_address==0x901263B0u && target==0x817BCB90u;
            case 0x0329u: return import.value_address==0x90100434u && import.thunk_address==0x90125DF0u && target==0x817BDDE8u;
            case 0x032Au: return import.value_address==0x90100410u && import.thunk_address==0x90125D60u && target==0x817BD708u;
            case 0x032Du: return import.value_address==0x901006E0u && import.thunk_address==0x90126940u && target==0x817BC6E8u;
            case 0x0331u: return import.value_address==0x901005F4u && import.thunk_address==0x901264F0u && target==0x817BCC38u;
            case 0x0332u: return import.value_address==0x90100590u && import.thunk_address==0x90126360u && target==0x817BC610u;
            case 0x0334u: return import.value_address==0x901005A0u && import.thunk_address==0x901263A0u && target==0x817C5290u;
            case 0x0335u: return import.value_address==0x90100430u && import.thunk_address==0x90125DE0u && target==0x817BDC78u;
            case 0x0336u: return import.value_address==0x9010042Cu && import.thunk_address==0x90125DD0u && target==0x817BD0D8u;
            case 0x0337u: return import.value_address==0x901004CCu && import.thunk_address==0x90126050u && target==0x817BC660u;
            case 0x0338u: return import.value_address==0x90100438u && import.thunk_address==0x90125E00u && target==0x817C47D0u;
            case 0x0339u: return import.value_address==0x901006E4u && import.thunk_address==0x90126950u && target==0x817BFCB0u;
            case 0x033Au: return import.value_address==0x901005F8u && import.thunk_address==0x90126500u && target==0x817B3770u;
            case 0x033Bu: return import.value_address==0x901006A4u && import.thunk_address==0x90126850u && target==0x817BE048u;
            case 0x033Cu: return import.value_address==0x90100454u && import.thunk_address==0x90125E70u && target==0x817AE900u;
            case 0x033Fu: return import.value_address==0x9010040Cu && import.thunk_address==0x90125D50u && target==0x817AF168u;
            case 0x0340u: return import.value_address==0x90100530u && import.thunk_address==0x901261E0u && target==0x817BC088u;
            case 0x0342u: return import.value_address==0x901006A8u && import.thunk_address==0x90126860u && target==0x817C18E0u;
            case 0x0346u: return import.value_address==0x90100450u && import.thunk_address==0x90125E60u && target==0x817AE868u;
            case 0x0348u: return import.value_address==0x90100444u && import.thunk_address==0x90125E30u && target==0x817AEAB8u;
            case 0x0349u: return import.value_address==0x90100544u && import.thunk_address==0x90126230u && target==0x817BFD58u;
            case 0x034Au: return import.value_address==0x901005B0u && import.thunk_address==0x901263E0u && target==0x817B8A58u;
            case 0x034Bu: return import.value_address==0x9010055Cu && import.thunk_address==0x90126290u && target==0x8177DA10u;
            case 0x034Cu: return import.value_address==0x90100534u && import.thunk_address==0x901261F0u && target==0x8177DAC8u;
            case 0x034Eu: return import.value_address==0x9010052Cu && import.thunk_address==0x901261D0u && target==0x8177DB78u;
            case 0x034Fu: return import.value_address==0x90100550u && import.thunk_address==0x90126260u && target==0x8177DA38u;
            case 0x0350u: return import.value_address==0x90100564u && import.thunk_address==0x901262B0u && target==0x8177DA60u;
            case 0x0353u: return import.value_address==0x9010054Cu && import.thunk_address==0x90126250u && target==0x8177DAA0u;
            case 0x0355u: return import.value_address==0x90100538u && import.thunk_address==0x90126200u && target==0x8177D978u;
            case 0x0357u: return import.value_address==0x90100574u && import.thunk_address==0x901262F0u && target==0x817C4A58u;
            case 0x0358u: return import.value_address==0x9010043Cu && import.thunk_address==0x90125E10u && target==0x817C56E0u;
            case 0x0359u: return import.value_address==0x90100570u && import.thunk_address==0x901262E0u && target==0x817C5390u;
            case 0x035Au: return import.value_address==0x901005E8u && import.thunk_address==0x901264C0u && target==0x817C54D0u;
            case 0x035Bu: return import.value_address==0x90100484u && import.thunk_address==0x90125F30u && target==0x817C4D90u;
            case 0x035Eu: return import.value_address==0x90100598u && import.thunk_address==0x90126380u && target==0x817C4E40u;
            case 0x035Fu: return import.value_address==0x90100408u && import.thunk_address==0x90125D40u && target==0x817B3D10u;
            case 0x0361u: return import.value_address==0x9010053Cu && import.thunk_address==0x90126210u && target==0x817BAB20u;
            case 0x0362u: return import.value_address==0x90100528u && import.thunk_address==0x901261C0u && target==0x817B8A68u;
            case 0x0364u: return import.value_address==0x90100428u && import.thunk_address==0x90125DC0u && target==0x817DA200u;
            case 0x0368u: return import.value_address==0x90100424u && import.thunk_address==0x90125DB0u && target==0x817AE9D8u;
            case 0x036Au: return import.value_address==0x901005B8u && import.thunk_address==0x90126400u && target==0x817AB8C0u;
            case 0x036Eu: return import.value_address==0x90100608u && import.thunk_address==0x90126540u && target==0x817ACA98u;
            case 0x0371u: return import.value_address==0x901005C8u && import.thunk_address==0x90126440u && target==0x817DA2C8u;
            case 0x0372u: return import.value_address==0x9010047Cu && import.thunk_address==0x90125F10u && target==0x817C0D70u;
            case 0x0379u: return import.value_address==0x90100418u && import.thunk_address==0x90125D80u && target==0x817A90F0u;
            case 0x037Au: return import.value_address==0x9010041Cu && import.thunk_address==0x90125D90u && target==0x817A9860u;
            case 0x037Bu: return import.value_address==0x90100420u && import.thunk_address==0x90125DA0u && target==0x817A9310u;
            case 0x037Cu: return import.value_address==0x90100440u && import.thunk_address==0x90125E20u && target==0x817AED90u;
            case 0x0384u: return import.value_address==0x9010059Cu && import.thunk_address==0x90126390u && target==0x817BCBE8u;
            case 0x038Cu: return import.value_address==0x901005B4u && import.thunk_address==0x901263F0u && target==0x8177E0B8u;
            case 0x0391u: return import.value_address==0x90100600u && import.thunk_address==0x90126520u && target==0x817C0468u;
            case 0x0392u: return import.value_address==0x901006CCu && import.thunk_address==0x901268F0u && target==0x817DB7A8u;
            case 0x0393u: return import.value_address==0x901005E4u && import.thunk_address==0x901264B0u && target==0x817C1348u;
            case 0x0395u: return import.value_address==0x901006E8u && import.thunk_address==0x90126960u && target==0x817BFF00u;
            case 0x0397u: return import.value_address==0x901006ACu && import.thunk_address==0x90126870u && target==0x817BE098u;
            case 0x039Du: return import.value_address==0x901005ECu && import.thunk_address==0x901264D0u && target==0x8177DF20u;
            case 0x039Eu: return import.value_address==0x90100480u && import.thunk_address==0x90125F20u && target==0x817C0B70u;
            case 0x03E4u: return import.value_address==0x901005BCu && import.thunk_address==0x90126410u && target==0x81725388u;
            case 0x03E5u: return import.value_address==0x901005A8u && import.thunk_address==0x901263C0u && target==0x817253D8u;
            case 0x03E6u: return import.value_address==0x901005C4u && import.thunk_address==0x90126430u && target==0x817253E0u;
            case 0x03E7u: return import.value_address==0x9010058Cu && import.thunk_address==0x90126350u && target==0x81725408u;
            case 0x03EEu: return import.value_address==0x9010061Cu && import.thunk_address==0x90126590u && target==0x81721AC0u;
            case 0x03EFu: return import.value_address==0x90100620u && import.thunk_address==0x901265A0u && target==0x81721A70u;
            case 0x0410u: return import.value_address==0x901006C8u && import.thunk_address==0x901268E0u && target==0x8171C598u;
            case 0x0414u: return import.value_address==0x9010044Cu && import.thunk_address==0x90125E50u && target==0x8171B9A8u;
            case 0x0415u: return import.value_address==0x90100588u && import.thunk_address==0x90126340u && target==0x8171CA98u;
            case 0x0419u: return import.value_address==0x90100614u && import.thunk_address==0x90126570u && target==0x81722020u;
            case 0x041Bu: return import.value_address==0x90100638u && import.thunk_address==0x90126600u && target==0x817221A8u;
            case 0x041Cu: return import.value_address==0x901004A8u && import.thunk_address==0x90125FC0u && target==0x8171D2C0u;
            case 0x0427u: return import.value_address==0x901004ACu && import.thunk_address==0x90125FD0u && target==0x8171C7C0u;
            case 0x042Bu: return import.value_address==0x90100634u && import.thunk_address==0x901265F0u && target==0x8171D460u;
            case 0x0438u: return import.value_address==0x90100500u && import.thunk_address==0x90126120u && target==0x81722A30u;
            case 0x043Au: return import.value_address==0x90100630u && import.thunk_address==0x901265E0u && target==0x81722390u;
            case 0x043Bu: return import.value_address==0x901004D8u && import.thunk_address==0x90126080u && target==0x817223B8u;
            case 0x0447u: return import.value_address==0x901004B0u && import.thunk_address==0x90125FE0u && target==0x8171BF40u;
            case 0x0449u: return import.value_address==0x901006D4u && import.thunk_address==0x90126910u && target==0x8171C470u;
            case 0x044Au: return import.value_address==0x901006D0u && import.thunk_address==0x90126900u && target==0x8171C500u;
            case 0x0467u: return import.value_address==0x90100468u && import.thunk_address==0x90125EC0u && target==0x8171C378u;
            case 0x0468u: return import.value_address==0x9010065Cu && import.thunk_address==0x90126730u && target==0x81722738u;
            case 0x0469u: return import.value_address==0x9010067Cu && import.thunk_address==0x901267B0u && target==0x817226B0u;
            case 0x04B9u: return import.value_address==0x901005CCu && import.thunk_address==0x90126450u && target==0x816C5C50u;
            case 0x04F3u: return import.value_address==0x90100680u && import.thunk_address==0x901267C0u && target==0x816CAF50u;
            case 0x0646u: return import.value_address==0x9010051Cu && import.thunk_address==0x90126190u && target==0x816E9AC0u;
            case 0x0647u: return import.value_address==0x90100508u && import.thunk_address==0x90126140u && target==0x816E8F28u;
            case 0x070Cu: return import.value_address==0x90100504u && import.thunk_address==0x90126130u && target==0x8169AD08u;
            case 0x070Du: return import.value_address==0x90100698u && import.thunk_address==0x90126820u && target==0x8169ADA8u;
            case 0x07DBu: return import.value_address==0x901005ACu && import.thunk_address==0x901263D0u && target==0x816E2ED0u;
            case 0x0802u: return import.value_address==0x9010064Cu && import.thunk_address==0x901266F0u && target==0x81670040u;
            case 0x0803u: return import.value_address==0x90100404u && import.thunk_address==0x90125D30u && target==0x81691DD0u;
            case 0x0804u: return import.value_address==0x90100414u && import.thunk_address==0x90125D70u && target==0x81691E90u;
            case 0x0805u: return import.value_address==0x90100400u && import.thunk_address==0x90125D20u && target==0x81691EC8u;
            case 0x0814u: return import.value_address==0x901005FCu && import.thunk_address==0x90126510u && target==0x817BDCE0u;
            case 0x082Au: return import.value_address==0x90100558u && import.thunk_address==0x90126280u && target==0x817BCAA0u;
            case 0x0834u: return import.value_address==0x9010049Cu && import.thunk_address==0x90125F90u && target==0x816B1238u;
            case 0x0835u: return import.value_address==0x901004A0u && import.thunk_address==0x90125FA0u && target==0x816B11C0u;
            case 0x083Au: return import.value_address==0x90100470u && import.thunk_address==0x90125EE0u && target==0x816AC408u;
            case 0x083Du: return import.value_address==0x9010068Cu && import.thunk_address==0x901267F0u && target==0x8177E100u;
            case 0x083Eu: return import.value_address==0x90100690u && import.thunk_address==0x90126800u && target==0x8177E008u;
            case 0x08A2u: return import.value_address==0x90100678u && import.thunk_address==0x901267A0u && target==0x81837A80u;
            case 0x08A3u: return import.value_address==0x90100688u && import.thunk_address==0x901267E0u && target==0x81839228u;
            case 0x08AAu: return import.value_address==0x90100670u && import.thunk_address==0x90126780u && target==0x81835D40u;
            case 0x08D0u: return import.value_address==0x90100674u && import.thunk_address==0x90126790u && target==0x817F7718u;
            case 0x08D2u: return import.value_address==0x9010066Cu && import.thunk_address==0x90126770u && target==0x81835048u;
            case 0x0AEAu: return import.value_address==0x901005E0u && import.thunk_address==0x901264A0u && target==0x816DAAC8u;
            case 0x0B2Cu: return import.value_address==0x90100518u && import.thunk_address==0x90126180u && target==0x816E46A0u;
            case 0x0B2Du: return import.value_address==0x90100514u && import.thunk_address==0x90126170u && target==0x816E3E68u;
            case 0x0B30u: return import.value_address==0x90100510u && import.thunk_address==0x90126160u && target==0x816E44D8u;
            case 0x0B31u: return import.value_address==0x9010050Cu && import.thunk_address==0x90126150u && target==0x816E3F10u;
            case 0x0B38u: return import.value_address==0x90100694u && import.thunk_address==0x90126810u && target==0x816C1AC0u;
            case 0x0B46u: return import.value_address==0x901004C4u && import.thunk_address==0x90126030u && target==0x8168AF28u;
            default: return false;
          }
        }
        if (metro_profile_name=="createprofile.xex") {
          if (!(xex->GetBaseAddress()==0x90100000u && xex->GetImageSize()==114688u && module.user.entry_point==0x901094A8u) || library.imports.size()!=113u) return false;
          switch (import.ordinal) {
            case 0x013Bu: return import.value_address==0x9010043Cu && import.thunk_address==0x9010C608u && target==0x817358E8u;
            case 0x0193u: return import.value_address==0x901004ECu && import.thunk_address==0x9010C8C8u && target==0x816F4AB8u;
            case 0x0196u: return import.value_address==0x901004A4u && import.thunk_address==0x9010C7A8u && target==0x816F2480u;
            case 0x0199u: return import.value_address==0x901004B4u && import.thunk_address==0x9010C7E8u && target==0x816F4AE0u;
            case 0x01A5u: return import.value_address==0x90100404u && import.thunk_address==0x9010C528u && target==0x816A0D70u;
            case 0x01A6u: return import.value_address==0x90100408u && import.thunk_address==0x9010C538u && target==0x8169F4A8u;
            case 0x01CEu: return import.value_address==0x9010047Cu && import.thunk_address==0x9010C708u && target==0x816E0C68u;
            case 0x01EAu: return import.value_address==0x901004C4u && import.thunk_address==0x9010C828u && target==0x816E67A0u;
            case 0x01EBu: return import.value_address==0x90100574u && import.thunk_address==0x9010CAE8u && target==0x816E67E8u;
            case 0x01ECu: return import.value_address==0x90100534u && import.thunk_address==0x9010C9E8u && target==0x816E6AB0u;
            case 0x01EDu: return import.value_address==0x90100570u && import.thunk_address==0x9010CAD8u && target==0x816E6858u;
            case 0x01F4u: return import.value_address==0x9010041Cu && import.thunk_address==0x9010C588u && target==0x816A2F88u;
            case 0x01F8u: return import.value_address==0x90100438u && import.thunk_address==0x9010C5F8u && target==0x816A26F8u;
            case 0x020Au: return import.value_address==0x90100410u && import.thunk_address==0x9010C558u && target==0x816D8590u;
            case 0x020Bu: return import.value_address==0x9010040Cu && import.thunk_address==0x9010C548u && target==0x816D7D38u;
            case 0x020Fu: return import.value_address==0x90100464u && import.thunk_address==0x9010C6A8u && target==0x816E0BF0u;
            case 0x0210u: return import.value_address==0x90100468u && import.thunk_address==0x9010C6B8u && target==0x816DD118u;
            case 0x0230u: return import.value_address==0x90100594u && import.thunk_address==0x9010CBD8u && target==0x816DC468u;
            case 0x0231u: return import.value_address==0x90100558u && import.thunk_address==0x9010CA78u && target==0x816DB860u;
            case 0x0232u: return import.value_address==0x90100554u && import.thunk_address==0x9010CA68u && target==0x816D7860u;
            case 0x0234u: return import.value_address==0x90100590u && import.thunk_address==0x9010CBC8u && target==0x816D78A0u;
            case 0x0235u: return import.value_address==0x9010052Cu && import.thunk_address==0x9010C9C8u && target==0x816DB950u;
            case 0x0244u: return import.value_address==0x90100458u && import.thunk_address==0x9010C678u && target==0x816CDD58u;
            case 0x0245u: return import.value_address==0x901004ACu && import.thunk_address==0x9010C7C8u && target==0x816C8890u;
            case 0x0246u: return import.value_address==0x901004A8u && import.thunk_address==0x9010C7B8u && target==0x816CAF08u;
            case 0x0248u: return import.value_address==0x901004C8u && import.thunk_address==0x9010C838u && target==0x816CAD70u;
            case 0x0249u: return import.value_address==0x90100454u && import.thunk_address==0x9010C668u && target==0x816C8780u;
            case 0x024Bu: return import.value_address==0x9010049Cu && import.thunk_address==0x9010C788u && target==0x816BC9D0u;
            case 0x024Cu: return import.value_address==0x90100498u && import.thunk_address==0x9010C778u && target==0x816BCAA8u;
            case 0x0250u: return import.value_address==0x90100474u && import.thunk_address==0x9010C6E8u && target==0x816F1070u;
            case 0x025Du: return import.value_address==0x90100478u && import.thunk_address==0x9010C6F8u && target==0x816EEE58u;
            case 0x025Eu: return import.value_address==0x90100530u && import.thunk_address==0x9010C9D8u && target==0x816EEF60u;
            case 0x0282u: return import.value_address==0x901005ACu && import.thunk_address==0x9010CC38u && target==0x816E0250u;
            case 0x028Au: return import.value_address==0x90100528u && import.thunk_address==0x9010C9B8u && target==0x816A9378u;
            case 0x028Bu: return import.value_address==0x901004B8u && import.thunk_address==0x9010C7F8u && target==0x816A8C00u;
            case 0x0299u: return import.value_address==0x9010045Cu && import.thunk_address==0x9010C688u && target==0x816CAC60u;
            case 0x02CBu: return import.value_address==0x901004C0u && import.thunk_address==0x9010C818u && target==0x816C5300u;
            case 0x02CFu: return import.value_address==0x901004CCu && import.thunk_address==0x9010C848u && target==0x816C5A78u;
            case 0x02E9u: return import.value_address==0x90100400u && import.thunk_address==0x9010C518u && target==0x816CB168u;
            case 0x02F0u: return import.value_address==0x901005A8u && import.thunk_address==0x9010CC28u && target==0x81670E08u;
            case 0x02F1u: return import.value_address==0x901005A4u && import.thunk_address==0x9010CC18u && target==0x816707F8u;
            case 0x02FBu: return import.value_address==0x901005A0u && import.thunk_address==0x9010CC08u && target==0x81670740u;
            case 0x02FCu: return import.value_address==0x90100598u && import.thunk_address==0x9010CBE8u && target==0x81670C00u;
            case 0x031Bu: return import.value_address==0x90100514u && import.thunk_address==0x9010C968u && target==0x816C8A48u;
            case 0x031Eu: return import.value_address==0x90100510u && import.thunk_address==0x9010C958u && target==0x816C8B00u;
            case 0x0320u: return import.value_address==0x901004E8u && import.thunk_address==0x9010C8B8u && target==0x817AB6D0u;
            case 0x0322u: return import.value_address==0x901004F8u && import.thunk_address==0x9010C8F8u && target==0x817B3D98u;
            case 0x0325u: return import.value_address==0x90100508u && import.thunk_address==0x9010C938u && target==0x817B8B58u;
            case 0x0326u: return import.value_address==0x90100480u && import.thunk_address==0x9010C718u && target==0x817B40D0u;
            case 0x0328u: return import.value_address==0x9010057Cu && import.thunk_address==0x9010CB78u && target==0x817BCB90u;
            case 0x0329u: return import.value_address==0x90100490u && import.thunk_address==0x9010C758u && target==0x817BDDE8u;
            case 0x032Au: return import.value_address==0x9010044Cu && import.thunk_address==0x9010C648u && target==0x817BD708u;
            case 0x032Du: return import.value_address==0x901005B8u && import.thunk_address==0x9010CC68u && target==0x817BC6E8u;
            case 0x0335u: return import.value_address==0x9010048Cu && import.thunk_address==0x9010C748u && target==0x817BDC78u;
            case 0x0336u: return import.value_address==0x90100504u && import.thunk_address==0x9010C928u && target==0x817BD0D8u;
            case 0x0338u: return import.value_address==0x90100484u && import.thunk_address==0x9010C728u && target==0x817C47D0u;
            case 0x0339u: return import.value_address==0x901005BCu && import.thunk_address==0x9010CC78u && target==0x817BFCB0u;
            case 0x033Au: return import.value_address==0x90100580u && import.thunk_address==0x9010CB88u && target==0x817B3770u;
            case 0x033Bu: return import.value_address==0x90100584u && import.thunk_address==0x9010CB98u && target==0x817BE048u;
            case 0x033Cu: return import.value_address==0x90100444u && import.thunk_address==0x9010C628u && target==0x817AE900u;
            case 0x033Fu: return import.value_address==0x90100418u && import.thunk_address==0x9010C578u && target==0x817AF168u;
            case 0x0340u: return import.value_address==0x90100518u && import.thunk_address==0x9010C978u && target==0x817BC088u;
            case 0x0342u: return import.value_address==0x90100588u && import.thunk_address==0x9010CBA8u && target==0x817C18E0u;
            case 0x0345u: return import.value_address==0x90100540u && import.thunk_address==0x9010CA18u && target==0x817C08C0u;
            case 0x0346u: return import.value_address==0x90100440u && import.thunk_address==0x9010C618u && target==0x817AE868u;
            case 0x0348u: return import.value_address==0x90100560u && import.thunk_address==0x9010CA98u && target==0x817AEAB8u;
            case 0x0349u: return import.value_address==0x901004B0u && import.thunk_address==0x9010C7D8u && target==0x817BFD58u;
            case 0x034Au: return import.value_address==0x901004A0u && import.thunk_address==0x9010C798u && target==0x817B8A58u;
            case 0x034Bu: return import.value_address==0x90100500u && import.thunk_address==0x9010C918u && target==0x8177DA10u;
            case 0x034Cu: return import.value_address==0x9010051Cu && import.thunk_address==0x9010C988u && target==0x8177DAC8u;
            case 0x034Eu: return import.value_address==0x901004E4u && import.thunk_address==0x9010C8A8u && target==0x8177DB78u;
            case 0x034Fu: return import.value_address==0x901004F4u && import.thunk_address==0x9010C8E8u && target==0x8177DA38u;
            case 0x0350u: return import.value_address==0x9010050Cu && import.thunk_address==0x9010C948u && target==0x8177DA60u;
            case 0x0353u: return import.value_address==0x901004F0u && import.thunk_address==0x9010C8D8u && target==0x8177DAA0u;
            case 0x0355u: return import.value_address==0x901004DCu && import.thunk_address==0x9010C888u && target==0x8177D978u;
            case 0x0357u: return import.value_address==0x90100524u && import.thunk_address==0x9010C9A8u && target==0x817C4A58u;
            case 0x0358u: return import.value_address==0x9010042Cu && import.thunk_address==0x9010C5C8u && target==0x817C56E0u;
            case 0x0359u: return import.value_address==0x90100520u && import.thunk_address==0x9010C998u && target==0x817C5390u;
            case 0x035Au: return import.value_address==0x90100578u && import.thunk_address==0x9010CB68u && target==0x817C54D0u;
            case 0x035Bu: return import.value_address==0x90100434u && import.thunk_address==0x9010C5E8u && target==0x817C4D90u;
            case 0x035Fu: return import.value_address==0x90100414u && import.thunk_address==0x9010C568u && target==0x817B3D10u;
            case 0x0361u: return import.value_address==0x901004E0u && import.thunk_address==0x9010C898u && target==0x817BAB20u;
            case 0x0362u: return import.value_address==0x90100494u && import.thunk_address==0x9010C768u && target==0x817B8A68u;
            case 0x0364u: return import.value_address==0x90100420u && import.thunk_address==0x9010C598u && target==0x817DA200u;
            case 0x0368u: return import.value_address==0x901005B4u && import.thunk_address==0x9010CC58u && target==0x817AE9D8u;
            case 0x036Au: return import.value_address==0x901005B0u && import.thunk_address==0x9010CC48u && target==0x817AB8C0u;
            case 0x036Eu: return import.value_address==0x901005C0u && import.thunk_address==0x9010CC88u && target==0x817ACA98u;
            case 0x0371u: return import.value_address==0x90100424u && import.thunk_address==0x9010C5A8u && target==0x817DA2C8u;
            case 0x0372u: return import.value_address==0x90100428u && import.thunk_address==0x9010C5B8u && target==0x817C0D70u;
            case 0x0379u: return import.value_address==0x90100544u && import.thunk_address==0x9010CA28u && target==0x817A90F0u;
            case 0x037Au: return import.value_address==0x90100548u && import.thunk_address==0x9010CA38u && target==0x817A9860u;
            case 0x037Cu: return import.value_address==0x9010055Cu && import.thunk_address==0x9010CA88u && target==0x817AED90u;
            case 0x0393u: return import.value_address==0x90100488u && import.thunk_address==0x9010C738u && target==0x817C1348u;
            case 0x0397u: return import.value_address==0x9010058Cu && import.thunk_address==0x9010CBB8u && target==0x817BE098u;
            case 0x039Au: return import.value_address==0x9010054Cu && import.thunk_address==0x9010CA48u && target==0x817A9238u;
            case 0x039Eu: return import.value_address==0x90100430u && import.thunk_address==0x9010C5D8u && target==0x817C0B70u;
            case 0x0414u: return import.value_address==0x90100470u && import.thunk_address==0x9010C6D8u && target==0x8171B9A8u;
            case 0x0415u: return import.value_address==0x901004BCu && import.thunk_address==0x9010C808u && target==0x8171CA98u;
            case 0x0435u: return import.value_address==0x90100550u && import.thunk_address==0x9010CA58u && target==0x81721B28u;
            case 0x0438u: return import.value_address==0x90100460u && import.thunk_address==0x9010C698u && target==0x81722A30u;
            case 0x043Au: return import.value_address==0x90100538u && import.thunk_address==0x9010C9F8u && target==0x81722390u;
            case 0x043Bu: return import.value_address==0x9010053Cu && import.thunk_address==0x9010CA08u && target==0x817223B8u;
            case 0x0468u: return import.value_address==0x9010059Cu && import.thunk_address==0x9010CBF8u && target==0x81722738u;
            case 0x04ACu: return import.value_address==0x9010056Cu && import.thunk_address==0x9010CAC8u && target==0x816FC4B0u;
            case 0x0648u: return import.value_address==0x901004D4u && import.thunk_address==0x9010C868u && target==0x816EA4A0u;
            case 0x0654u: return import.value_address==0x90100450u && import.thunk_address==0x9010C658u && target==0x817F6908u;
            case 0x0657u: return import.value_address==0x90100448u && import.thunk_address==0x9010C638u && target==0x817F5898u;
            case 0x0659u: return import.value_address==0x9010046Cu && import.thunk_address==0x9010C6C8u && target==0x817F59F8u;
            case 0x06A4u: return import.value_address==0x901004D0u && import.thunk_address==0x9010C858u && target==0x816C45F8u;
            case 0x070Eu: return import.value_address==0x90100568u && import.thunk_address==0x9010CAB8u && target==0x8169A108u;
            case 0x07DBu: return import.value_address==0x901004D8u && import.thunk_address==0x9010C878u && target==0x816E2ED0u;
            case 0x082Au: return import.value_address==0x901004FCu && import.thunk_address==0x9010C908u && target==0x817BCAA0u;
            case 0x0AEBu: return import.value_address==0x90100564u && import.thunk_address==0x9010CAA8u && target==0x816FC4D0u;
            default: return false;
          }
        }
          return false;
        }();
        if (!exact || !runtime_.FindFunction(target)) return X_STATUS_DRIVER_ORDINAL_NOT_FOUND;
        ++verified;
      }
      AcquireReference(*dep);
      module.user.dependencies.push_back(handle);
      for (const auto& import:library.imports)
        PatchImportSlot(import.value_address,import.thunk_address);
      REXSYS_INFO("METRO_PROFILE module={} retail_xam_bindings={}",metro_profile_name,verified);
      continue;
    }
    if (rex::kernel::ModuleFromName(library.name) || IsKernelModule(library.name)) {
      continue;
    }
    const Result<X_HANDLE> handle = FindImportLibrary(module, path, library, call_entry);
    if (!handle) {
      return ToXStatus(handle.error());
    }
    module.user.dependencies.push_back(*handle);
    auto dependency = table_.Get<ModuleObject>(*handle);
    if (!dependency) {
      return X_STATUS_DLL_NOT_FOUND;
    }
    for (const XEXModule::LibraryImport& import : library.imports) {
      const XEXModule* exporter = dependency->GetXEX();
      const u32 address =
          exporter ? exporter->GetExportAddress(static_cast<u16>(import.ordinal)) : 0;
      if (!address) {
        REXSYS_ERROR("Import of ordinal {} from '{}' by '{}' is not exported", import.ordinal,
                     library.file_name, module.name);
        return X_STATUS_DRIVER_ORDINAL_NOT_FOUND;
      }
      if (import.value_address) {
        PatchImportSlot(import.value_address, address);
      }
    }
  }
  return X_STATUS_SUCCESS;
}

std::vector<X_HANDLE> ModuleRegistry::ImportableModules() {
  // The title executable exports too (the 17559 dashboard's modules import dash.xex), but it
  // is not one of the dynamically loaded user modules.
  std::vector<X_HANDLE> modules = GetUserModules();
  if (auto executable = GetExecutable();
      executable && std::ranges::find(modules, *executable) == modules.end()) {
    modules.push_back(*executable);
  }
  return modules;
}

PPCFunc* ModuleRegistry::ResolveExport(std::string_view library, u16 ordinal) {
  for (X_HANDLE handle : ImportableModules()) {
    auto module = table_.Get<ModuleObject>(handle);
    if (module && rex::string::utf8_equal_case(
                      rex::string::utf8_find_base_name_from_guest_path(module->path), library)) {
      const XEXModule* xex = module->GetXEX();
      const u32 address = xex ? xex->GetExportAddress(ordinal) : 0;
      return address ? StateOf(runtime_).GetFunctionDispatcher()->GetFunction(address) : nullptr;
    }
  }
  return nullptr;
}

Result<X_HANDLE> ModuleRegistry::LoadUserModule(std::string_view raw_name, bool call_entry) {
  auto name = rex::string::utf8_find_name_from_guest_path(raw_name);
  std::string path(raw_name);
  const std::string_view metro_profile_name=[&]()->std::string_view {
    if (!StateOf(runtime_).retail_xam_hmodule) return {};
    if (rex::string::utf8_equal_case(raw_name,"signin.xex") || rex::string::utf8_equal_case(raw_name,"flash:\\signin.xex") || rex::string::utf8_equal_case(raw_name,"\\Device\\Flash\\signin.xex") || rex::string::utf8_equal_case(raw_name,"\\SystemRoot\\signin.xex")) return "signin.xex";
    if (rex::string::utf8_equal_case(raw_name,"deviceselector.xex") || rex::string::utf8_equal_case(raw_name,"flash:\\deviceselector.xex") || rex::string::utf8_equal_case(raw_name,"\\Device\\Flash\\deviceselector.xex") || rex::string::utf8_equal_case(raw_name,"\\SystemRoot\\deviceselector.xex")) return "deviceselector.xex";
    if (rex::string::utf8_equal_case(raw_name,"vk.xex") || rex::string::utf8_equal_case(raw_name,"flash:\\vk.xex") || rex::string::utf8_equal_case(raw_name,"\\Device\\Flash\\vk.xex") || rex::string::utf8_equal_case(raw_name,"\\SystemRoot\\vk.xex")) return "vk.xex";
    if (rex::string::utf8_equal_case(raw_name,"gamerprofile.xex") || rex::string::utf8_equal_case(raw_name,"flash:\\gamerprofile.xex") || rex::string::utf8_equal_case(raw_name,"\\Device\\Flash\\gamerprofile.xex") || rex::string::utf8_equal_case(raw_name,"\\SystemRoot\\gamerprofile.xex")) return "gamerprofile.xex";
    if (rex::string::utf8_equal_case(raw_name,"createprofile.xex") || rex::string::utf8_equal_case(raw_name,"flash:\\createprofile.xex") || rex::string::utf8_equal_case(raw_name,"\\Device\\Flash\\createprofile.xex") || rex::string::utf8_equal_case(raw_name,"\\SystemRoot\\createprofile.xex")) return "createprofile.xex";
    return {};
  }();
  if (!metro_profile_name.empty()) {
    path="flash:\\"+std::string(metro_profile_name);
    if (auto existing=GetModule(path,true)) {
      AcquireReference(*table_.Get<ModuleObject>(*existing));
      return *existing;
    }
    // Refuse raw XEX attach if the native DLL is absent. This also keeps
    // existing dashboard builds without the opt-in module set safe.
    if (!FindRecompiledModule(path))
      return Err<X_HANDLE>(StatusError(X_STATUS_DLL_NOT_FOUND));
  }
  const bool retail_hud=StateOf(runtime_).retail_xam_hmodule &&
      (rex::string::utf8_equal_case(raw_name,"hud.xex") ||
       rex::string::utf8_equal_case(raw_name,"flash:\\hud.xex") ||
       rex::string::utf8_equal_case(raw_name,"\\Device\\Flash\\hud.xex") ||
       rex::string::utf8_equal_case(raw_name,"\\SystemRoot\\hud.xex"));
  const bool retail_skin=StateOf(runtime_).retail_xam_hmodule &&
      (rex::string::utf8_equal_case(raw_name,"huduiskin.xex") ||
       rex::string::utf8_equal_case(raw_name,"flash:\\huduiskin.xex") ||
       rex::string::utf8_equal_case(raw_name,"\\Device\\Flash\\huduiskin.xex") ||
       rex::string::utf8_equal_case(raw_name,"\\SystemRoot\\huduiskin.xex"));
  if (retail_hud || retail_skin) {
    path=retail_skin ? "flash:\\huduiskin.xex" : "flash:\\hud.xex";
    if (auto existing=GetModule(path,true)) {
      AcquireReference(*table_.Get<ModuleObject>(*existing));
      return *existing;
    }
  } else if (metro_profile_name.empty() && name == raw_name) {
    auto executable_module = table_.Get<ModuleObject>(GetExecutable().value_or(0));
    REX_ASSERT(executable_module);
    path = rex::string::utf8_join_guest_paths(
        rex::string::utf8_find_base_guest_path(executable_module->path), name);
  }

  if (auto existing = FindUserModule(path)) {
    AcquireReference(*table_.Get<ModuleObject>(*existing));
    return *existing;
  }
  if (!BeginLoad(path)) {
    REXSYS_WARN("LoadUserModule: '{}' already being loaded by another thread", path);
    return Err<X_HANDLE>(StatusError(X_STATUS_UNSUCCESSFUL));
  }

  struct LoadingMarkerGuard {
    ModuleRegistry* registry;
    const std::string& key;
    ~LoadingMarkerGuard() { registry->EndLoad(key); }
  } loading_guard{this, path};

  if (auto existing = FindUserModule(path)) {
    AcquireReference(*table_.Get<ModuleObject>(*existing));
    return *existing;
  }

  const X_HANDLE created = ModuleObject::CreateUserModule(runtime_);
  if (!created) {
    return Err<X_HANDLE>(StatusError(X_STATUS_UNSUCCESSFUL));
  }
  auto module = table_.Get<ModuleObject>(created);
  X_STATUS status = module->LoadFromFile(runtime_, path);
  if (XFAILED(status)) {
    CloseOwned(table_, created);
    return Err<X_HANDLE>(StatusError(status));
  }

  if (const X_STATUS imports = ResolveImports(*module, path, call_entry); XFAILED(imports)) {
    ReleaseDependencies(*module, call_entry);
    CloseOwned(table_, created);
    return Err<X_HANDLE>(StatusError(imports));
  }

  auto recomp = FindRecompiledModule(path);
  if (!metro_profile_name.empty()) {
    const bool exact=recomp && module->GetXEX() && module->user.is_dll_module && [&]() {
      if (metro_profile_name=="signin.xex") {
        return module->GetXEX()->GetBaseAddress()==0x90100000u &&
               module->GetXEX()->GetImageSize()==274432u &&
               module->user.entry_point==0x901054E0u;
      }
      if (metro_profile_name=="deviceselector.xex") {
        return module->GetXEX()->GetBaseAddress()==0x916D0000u &&
               module->GetXEX()->GetImageSize()==94208u &&
               module->user.entry_point==0x916D7230u;
      }
      if (metro_profile_name=="vk.xex") {
        return module->GetXEX()->GetBaseAddress()==0x917D0000u &&
               module->GetXEX()->GetImageSize()==114688u &&
               module->user.entry_point==0x917DFBA8u;
      }
      if (metro_profile_name=="gamerprofile.xex") {
        return module->GetXEX()->GetBaseAddress()==0x90100000u &&
               module->GetXEX()->GetImageSize()==319488u &&
               module->user.entry_point==0x9011C6C0u;
      }
      if (metro_profile_name=="createprofile.xex") {
        return module->GetXEX()->GetBaseAddress()==0x90100000u &&
               module->GetXEX()->GetImageSize()==114688u &&
               module->user.entry_point==0x901094A8u;
      }
      return false;
    }();
    if (!exact) {
      ReleaseDependencies(*module,call_entry);
      CloseOwned(table_,created);
      return Err<X_HANDLE>(StatusError(X_STATUS_DLL_NOT_FOUND));
    }
  }

  if (retail_skin && (recomp || !module->GetXEX() ||
      module->GetXEX()->GetBaseAddress()!=0x90F90000 ||
      module->GetXEX()->GetImageSize()!=233472 ||
      module->user.entry_point!=0 || !module->GetXEX()->GetImportLibraries().empty())) {
    ReleaseDependencies(*module,call_entry);
    CloseOwned(table_,created);
    return Err<X_HANDLE>(StatusError(X_STATUS_DLL_NOT_FOUND));
  }
  if (retail_skin)
    REXSYS_INFO("METRO_HUD_SKIN registered original resource image");
  if (retail_hud && (!recomp || !module->GetXEX() ||
      module->GetXEX()->GetBaseAddress()!=0x913E0000 ||
      module->GetXEX()->GetImageSize()!=299008 ||
      module->user.entry_point!=0x913F8D00)) {
    ReleaseDependencies(*module,call_entry);
    CloseOwned(table_,created);
    return Err<X_HANDLE>(StatusError(X_STATUS_DLL_NOT_FOUND));
  }

  // A module the guest will run must have its code recompiled into this build. Attaching the raw
  // image of one that does not would hand the guest entry and export addresses with no function
  // behind them, so the load fails here, explicitly, as a missing module. Resource-only images
  // (no executable section) still load; tools that load a module only to read it pass
  // call_entry=false.
  if (!recomp && call_entry && module->GetXEX() &&
      std::ranges::any_of(module->GetXEX()->GetBinarySections(), [](const auto& section) {
        return section.executable && section.virtual_size != 0;
      })) {
    REXSYS_ERROR("LoadUserModule: '{}' has code that is not recompiled into this build; "
                 "refusing to attach its raw image", path);
    ReleaseDependencies(*module, call_entry);
    CloseOwned(table_, created);
    return Err<X_HANDLE>(StatusError(X_STATUS_DLL_NOT_FOUND));
  }

  if (recomp) {
    module->user.recompiled_key = recomp->guest_path;
  }
  bool wired_recomp = false;
  if (recomp && !recomp->shared_lib_name.empty()) {
    const std::string& lib_key = recomp->guest_path;

    bool inserted;
    {
      std::lock_guard lock(recompiled_mutex_);
      inserted = module_libraries_.emplace(lib_key, rex::platform::DynamicLibrary{}).second;
    }
    if (!inserted) {
      REXSYS_ERROR("Recompiled module '{}' already loaded, refusing duplicate load", lib_key);
      ReleaseDependencies(*module, call_entry);
      CloseOwned(table_, created);
      return Err<X_HANDLE>(StatusError(X_STATUS_UNSUCCESSFUL));
    }

    rex::platform::DynamicLibrary library_local;
    if (!library_local.LoadNamed(recomp->shared_lib_name,
                                 rex::platform::SymbolResolution::kImmediate)) {
      REXSYS_ERROR("Failed to load shared library for module '{}'", recomp->pe_name);
    } else {
      auto register_func = reinterpret_cast<kernel::FunctionDispatcher::RegisterFn>(
          library_local.GetRawSymbol("ReXRegisterModule"));
      using GetImageInfoFn = const rex::ppc::PPCImage* (*)();
      auto get_image_info =
          reinterpret_cast<GetImageInfoFn>(library_local.GetRawSymbol("ReXGetModuleImage"));
      if (!register_func) {
        REXSYS_ERROR("ReXRegisterModule not found in '{}'", recomp->shared_lib_name);
      } else if (!get_image_info) {
        REXSYS_ERROR("ReXGetModuleImage not found in '{}'", recomp->shared_lib_name);
      } else {
        auto* xex = module->GetXEX();
        const auto* image_info = get_image_info();
        if (!xex) {
          REXSYS_ERROR("Recompiled module '{}' is not an XEX", recomp->pe_name);
        } else if (!image_info) {
          REXSYS_ERROR("ReXGetModuleImage returned null for '{}'", recomp->shared_lib_name);
        } else if (image_info->image_base != xex->GetBaseAddress() ||
                   image_info->image_size != xex->GetImageSize()) {
          REXSYS_ERROR(
              "Recompiled module '{}' layout does not match loaded XEX "
              "(DLL image={:08X}-{:08X}, XEX image={:08X}-{:08X})",
              recomp->pe_name, image_info->image_base,
              image_info->image_base + image_info->image_size, xex->GetBaseAddress(),
              xex->GetBaseAddress() + xex->GetImageSize());
        } else if (!StateOf(runtime_).GetFunctionDispatcher()->InitializeFunctionTable(
                       image_info->code_base, image_info->code_size, image_info->image_base,
                       image_info->image_size)) {
          REXSYS_ERROR("InitializeFunctionTable failed for module '{}'", recomp->pe_name);
        } else {
          if (image_info->function_table) {
            *image_info->function_table =
                StateOf(runtime_).GetFunctionDispatcher()->GetFunctionTable(image_info->code_base);
          }
          StateOf(runtime_).GetFunctionDispatcher()->RegisterModule(
              lib_key, image_info->code_base, register_func,
              image_info->recompiled_code ? image_info->recompiled_code() : std::span<const u8>());
          std::lock_guard lock(recompiled_mutex_);
          auto lib_it = module_libraries_.find(lib_key);
          REX_ASSERT(lib_it != module_libraries_.end());
          lib_it->second = std::move(library_local);
          wired_recomp = true;
        }
      }
    }

    if (!wired_recomp) {
      {
        std::lock_guard lock(recompiled_mutex_);
        module_libraries_.erase(lib_key);
      }
      ReleaseDependencies(*module, call_entry);
      CloseOwned(table_, created);
      return Err<X_HANDLE>(StatusError(X_STATUS_UNSUCCESSFUL));
    }
  }

  if (!AddUser(created)) {
    ReleaseDependencies(*module, call_entry);
    CloseOwned(table_, created);
    if (auto existing = FindUserModule(path)) {
      AcquireReference(*table_.Get<ModuleObject>(*existing));
      return *existing;
    }
    return Err<X_HANDLE>(StatusError(X_STATUS_UNSUCCESSFUL));
  }
  const X_HANDLE loaded = FindUserModule(module->path).value_or(0);

  if (module->user.is_dll_module && module->user.entry_point && call_entry) {
    if (!KernelThread::IsInThread()) {
      REXSYS_WARN("DllMain(DLL_PROCESS_ATTACH) skipped for '{}', not on a kernel thread",
                  module->name);
    } else {
      auto* thread = KernelThread::GetCallingThread();
      u64 args[] = {module->hmodule_ptr, 1 /* DLL_PROCESS_ATTACH */, 0};
      u64 dllmain_ret = StateOf(runtime_).GetFunctionDispatcher()->Execute(
          thread->GetThreadState(), module->user.entry_point, args, 3);
      if (static_cast<u32>(dllmain_ret) == 0) {
        REXSYS_ERROR("DllMain(DLL_PROCESS_ATTACH) returned FALSE for '{}', rolling back load",
                     module->name);
        UnloadUserModule(loaded, /*call_entry=*/false);
        return Err<X_HANDLE>(StatusError(X_STATUS_UNSUCCESSFUL));
      }
    }
  }

  return loaded;
}

void ModuleRegistry::UnloadUserModule(X_HANDLE module_handle, bool call_entry) {
  auto module = table_.Get<ModuleObject>(module_handle);
  if (!module) {
    REXSYS_ERROR("UnloadUserModule: invalid module handle {:08X}", module_handle);
    return;
  }

  if (module->user.is_dll_module && module->user.entry_point && call_entry) {
    if (!KernelThread::IsInThread()) {
      REXSYS_WARN("DllMain(DLL_PROCESS_DETACH) skipped for '{}', not on a kernel thread",
                  module->name);
    } else {
      auto* thread = KernelThread::GetCallingThread();
      u64 args[] = {module->hmodule_ptr, 0 /* DLL_PROCESS_DETACH */, 0};
      StateOf(runtime_).GetFunctionDispatcher()->Execute(thread->GetThreadState(),
                                                         module->user.entry_point, args, 3);
    }
  }

  if (const std::string& key = module->user.recompiled_key; !key.empty()) {
    auto cleared_range = StateOf(runtime_).GetFunctionDispatcher()->UnregisterModule(key);
    if (cleared_range) {
      for (const std::vector<X_HANDLE>& handles : {GetKernelModules(), GetUserModules()}) {
        for (X_HANDLE listed : handles) {
          if (auto cached = table_.Get<ModuleObject>(listed)) {
            cached->InvalidateThunkCache(cleared_range->first, cleared_range->second);
          }
        }
      }
    }

    std::lock_guard lock(recompiled_mutex_);
    auto lib_it = module_libraries_.find(key);
    if (lib_it != module_libraries_.end()) {
      deferred_unload_libraries_.push_back(std::move(lib_it->second));
      module_libraries_.erase(lib_it);
    }
  }

  const bool found_module = RemoveUser(module_handle);
  if (found_module) {
    CloseOwned(table_,
               ModuleObject::HandleFromHModule(
                   StateOf(runtime_).GetAddressSpace()->TranslateVirtual(module->hmodule_ptr)));
  }
  ReleaseDependencies(*module, call_entry);

  if (!found_module) {
    REXSYS_ERROR("UnloadUserModule: module '{}' not found in the module registry", module->path);
  }
}

void ModuleRegistry::RegisterRecompiledModule(const char* pe_name, const char* guest_path,
                                              const char* shared_lib_name) {
  std::lock_guard lock(recompiled_mutex_);
  RecompiledModule info;
  info.pe_name = pe_name ? pe_name : "";
  info.guest_path = guest_path ? rex::string::NormalizeGuestPath(guest_path) : "";
  info.shared_lib_name = shared_lib_name ? shared_lib_name : "";

  for (const auto& existing : recompiled_modules_) {
    if (existing.guest_path == info.guest_path) {
      REXSYS_ERROR(
          "RegisterRecompiledModule: duplicate guest_path '{}' (existing pe='{}', new pe='{}')",
          info.guest_path, existing.pe_name, info.pe_name);
      return;
    }
  }

  REXSYS_DEBUG("Registered recompiled module: pe='{}' path='{}' lib='{}'", info.pe_name,
               info.guest_path, info.shared_lib_name);
  recompiled_modules_.push_back(std::move(info));
}

void ModuleRegistry::AddImportCandidate(std::string_view path) {
  std::lock_guard lock(mutex_);
  import_candidates_.emplace_back(path);
}

std::optional<ModuleRegistry::RecompiledModule> ModuleRegistry::FindRecompiledModule(
    std::string_view guest_path) {
  std::lock_guard lock(recompiled_mutex_);
  auto normalized = rex::string::NormalizeGuestPath(guest_path);
  for (const auto& info : recompiled_modules_) {
    if (info.guest_path == normalized) {
      return info;
    }
  }
  return std::nullopt;
}

}  // namespace rex::kernel
