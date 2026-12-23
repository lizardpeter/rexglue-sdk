#include <rex/kernel/title_runtime.h>
#include <rex/kernel/title_paths.h>
#include <rex/kernel/runtime_settings.h>
#include <rex/kernel/kernel_settings.h>
#include <rex/kernel/title_exit.h>

#include <format>
#include <atomic>
#include <chrono>
#include <cstring>
#include <rex/kernel/heap.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/object/object_table.h>
#include <rex/kernel/thread_registry.h>
#include <rex/kernel/types/thread.h>
#include <mutex>
#include <optional>

#include <rex/logging/log_category.h>
#include <rex/filesystem/file_system.h>
#include <rex/filesystem/xdbf.h>
#include "kernel/categories.h"
#include <rex/kernel/object/object.h>
#include <rex/kernel/object/module_object.h>
#include <rex/kernel/object/object_table.h>
#include <rex/kernel/module.h>
#include <rex/string/text.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/result.h>
#include <rex/setting.h>
#include <rex/ppc/recompiled_code.h>
#include <rex/utility.h>
#include "kernel/settings_access.h"
#include "kernel/rexkernel_module.h"
#include "kernel/title_state.h"
#include <rex/kernel/types/content.h>
#include <rex/xam/content_manager.h>
#include <rex/xam/achievement_manager.h>

namespace rex::kernel {

namespace {

[[maybe_unused]] const bool kTagNamed = (memory::SetTagName(kernel::kRuntime, "Runtime"), true);

}  // namespace

TitlePaths::TitlePaths() : SettingOwner("title") {}

RuntimeSettings::RuntimeSettings() : SettingOwner("runtime") {}

KernelSettings::KernelSettings() : SettingOwner("kernel") {}

TitlePaths& GetTitlePaths() {
  static TitlePaths paths;
  return paths;
}

RuntimeSettings& GetRuntimeSettings() {
  static RuntimeSettings settings;
  return settings;
}

TitleRuntime::TitleRuntime(const ppc::PPCImage& image)
    : state_(std::make_unique<kernel::TitleState>(*this, image)) {}

TitleRuntime::~TitleRuntime() {
  state_->Unload();
  state_.reset();
}

Result<void> TitleRuntime::Load() {
  return state_->Load();
}

TitleState& StateOf(const TitleRuntime& runtime) {
  return *runtime.state_;
}

Result<void> TitleRuntime::Launch() {
  return state_->Launch();
}

void TitleRuntime::Unload() {
  state_->Unload();
}

bool TitleRuntime::IsLoaded() const {
  return state_->IsLoaded();
}

bool TitleRuntime::IsRunning() const {
  return state_->IsRunning();
}

u32 TitleRuntime::GetTitleID() const {
  return state_->GetTitleID();
}

std::unique_ptr<rex::filesystem::IXDBFTitleData> TitleRuntime::GetTitleXDBF() const {
  return state_->GetTitleXDBF();
}

rex::kernel::XLanguage TitleRuntime::GetUserLanguage() const {
  return state_->GetUserLanguage();
}

void TitleRuntime::SetAudioPaused(bool paused) {
  state_->SetAudioPaused(paused);
}

bool TitleRuntime::IsAudioPaused() const {
  return state_->IsAudioPaused();
}

rex::ScopeGuard TitleRuntime::OnTitleExit(rex::MoveOnlyFunction<void(TitleExitReason)> callback) {
  return state_->OnTitleExit(std::move(callback));
}


Result<void> TitleRuntime::PrepareHostedXamHeapFlag() {
  // Retail XAM leaf 8168AF28 reads a halfword at 8E03860A and extracts
  // bit 2 before the heap descriptor path at 816E65BC. The original
  // console kernel is not mapped by this hosted runtime. POSIX's sparse
  // backing previously happened to allow the zero read, while Windows
  // correctly faults on the uncommitted page. Make the hosted default
  // explicit: ordinary heap configuration, not a console kernel dump.
  constexpr u32 page=0x8E030000u, bytes=0x10000u, field=0x8E03860Au;
  if (!IsLoaded() || IsRunning() || !FindFunction(0x8168AF28u))
    return Err(StatusError(X_STATUS_INVALID_PARAMETER));
  auto* heap=state_->GetAddressSpace()->LookupHeap(page);
  if (!heap || heap->GetPageSize()!=bytes || heap->GetHeapType()!=HeapType::kGuestXEX)
    return Err(StatusError(X_STATUS_INVALID_PARAMETER));
  HeapAllocation info{};
  if (!heap->QueryRegionInfo(page,&info) || info.state)
    return Err(StatusError(X_STATUS_INVALID_PARAMETER));
  if (!heap->AllocFixed(page,bytes,bytes,kMemoryAllocationReserve|kMemoryAllocationCommit,
                         kMemoryProtectRead|kMemoryProtectWrite))
    return Err(StatusError(X_STATUS_NO_MEMORY));
  auto& memory=GetGuestMemory();
  auto span=memory.GetWritableSpan(page,bytes);
  if (!span) {
    heap->Release(page);
    return Err(StatusError(X_STATUS_ACCESS_VIOLATION));
  }
  std::memset(span->data(),0,span->size());
  if (!heap->Protect(page,bytes,kMemoryProtectRead,nullptr)) {
    heap->Release(page);
    return Err(StatusError(X_STATUS_ACCESS_VIOLATION));
  }
  auto value=memory.Load<be_u16>(field);
  if (!value || static_cast<u16>(*value)!=0 || memory.GetWritableSpan(field,2)) {
    heap->Release(page);
    return Err(StatusError(X_STATUS_ACCESS_VIOLATION));
  }
  REXSYS_INFO("METRO_HOSTED_HEAP_FLAG address=8E03860A value=0 readonly=true diagnostic=true");
  return Ok();
}

Result<TitleRuntime::HostedSystemAttach> TitleRuntime::AttachHostedSystemModule(
    u32 address, u32 module_handle) {
  if (!IsLoaded() || !KernelThread::IsInThread() || !module_handle)
    return Err<HostedSystemAttach>(StatusError(X_STATUS_INVALID_PARAMETER));
  auto* caller = KernelThread::GetCallingThread();
  if (!caller || &caller->GetRuntime()!=this)
    return Err<HostedSystemAttach>(StatusError(X_STATUS_INVALID_PARAMETER));
  auto* dispatcher = state_->GetFunctionDispatcher();
  if (!dispatcher || !dispatcher->GetFunction(address))
    return Err<HostedSystemAttach>(StatusError(X_STATUS_INVALID_PARAMETER));
  const u32 system_process=state_->GetSystemProcess();
  if (!system_process)
    return Err<HostedSystemAttach>(StatusError(X_STATUS_UNSUCCESSFUL));
  struct Completion {
    HostedSystemAttach value{};
    std::atomic<bool> done{false};
  };
  // The worker owns its result even if the waiting title is stopped.
  auto completion=std::make_shared<Completion>();
  auto worker=std::make_unique<KernelThread>(*this,0,0,
    [this,dispatcher,completion,address,module_handle,system_process]() -> int {
      auto* current=KernelThread::GetCallingThread();
      auto* thread=current->GetGuestObject<X_KTHREAD>();
      if (!thread || static_cast<u32>(thread->process)!=system_process ||
          thread->process_type!=kXProcTypeSystem)
        return 1;
      REXSYS_INFO("METRO_SYSTEM_ATTACH process={:08X} type={} entry={:08X}",
                  system_process,static_cast<u32>(thread->process_type),address);
      u64 args[]={module_handle,1,0};
      completion->value.entry_result=dispatcher->Execute(current->GetThreadState(),address,args,3);
      if (static_cast<u32>(completion->value.entry_result)!=0 &&
          completion->value.entry_result!=0xDEADBABE)
        completion->value.bound_pads=AnnounceHostedPads();
      completion->done.store(true,std::memory_order_release);
      return 0;
    },system_process,true);
  auto launched=GetThreadRegistry().Launch(std::move(worker));
  if (!launched) return Err<HostedSystemAttach>(launched.error());
  const auto handle=*launched;
  struct OwnedHandle {
    IObjectTable& table;
    X_HANDLE handle;
    ~OwnedHandle() { CloseOwned(table,handle); }
  } owned{GetObjectTable(),handle};
  // No retry and no fallback to the title process. A stalled attach is a
  // boot failure; the runtime's ordinary stop path owns worker teardown.
  u64 timeout=static_cast<u64>(-30LL*10000000LL);
  const auto waited=GetThreadRegistry().GetObjectWaiter().WaitGuestObject(handle,0,0,0,&timeout);
  if (waited!=X_STATUS_SUCCESS) {
    if (auto thread=GetThreadRegistry().FindByHandle(handle)) thread->RequestStop();
    return Err<HostedSystemAttach>(StatusError(waited));
  }
  if (!completion->done.load(std::memory_order_acquire))
    return Err<HostedSystemAttach>(StatusError(X_STATUS_UNSUCCESSFUL));
  return completion->value;
}

void TitleRuntime::NotifyHostedXamUiInitialized() {
  if (auto& ready = state_->hosted_xam_ui_initialized) ready->Set();
}

Result<void> TitleRuntime::RunHostedXamLaunchHandshake() {
  constexpr u32 kTitleCallback = 0x816A0400;
  constexpr u32 kLoaderPeer = 0x8169CAB8;
  constexpr u32 kLoaderObjectSlot = 0x81A9F850;
  constexpr u32 kLoaderTitleLoaded = 0x8169ED78;
  auto* caller = KernelThread::GetCallingThread();
  auto* dispatcher = state_->GetFunctionDispatcher();
  if (!caller || &caller->GetRuntime() != this || !caller->IsMainThread() ||
      !dispatcher || !dispatcher->GetFunction(kTitleCallback) ||
      !dispatcher->GetFunction(kLoaderPeer))
    return Err(StatusError(X_STATUS_INVALID_PARAMETER));

  const auto* caller_body = caller->GetGuestObject<X_KTHREAD>();
  const u32 system_process = state_->GetSystemProcess();
  if (!caller_body || caller_body->process_type != kXProcTypeUser || !system_process)
    return Err(StatusError(X_STATUS_INVALID_PARAMETER));
  const u32 title_process = caller_body->process;
  if (!title_process || title_process == system_process)
    return Err(StatusError(X_STATUS_INVALID_PARAMETER));
  auto& threads = GetThreadRegistry();
  auto& ui_ready = state_->hosted_xam_ui_initialized;
  if (!ui_ready) return Err(StatusError(X_STATUS_UNSUCCESSFUL));
  const auto ui_wait = threads.GetObjectWaiter().WaitHostObject(
      ui_ready.get(), std::chrono::seconds(20));
  if (ui_wait != rex::platform::WaitResult::kSuccess) {
    REXSYS_WARN("METRO_GUIDE_LAUNCH original XAM UI completion was not observed");
    return Err(StatusError(ui_wait == rex::platform::WaitResult::kTimeout
                               ? X_STATUS_TIMEOUT : X_STATUS_UNSUCCESSFUL));
  }
  REXSYS_INFO("METRO_GUIDE_LAUNCH original XAM UI completion observed");
  auto& memory = GetGuestMemory();
  const auto object = memory.Load<be_u32>(kLoaderObjectSlot);
  if (!object || !static_cast<u32>(*object) ||
      u64{static_cast<u32>(*object)} + 0x350 > 0x100000000ull)
    return Err(StatusError(X_STATUS_INVALID_PARAMETER));
  const u32 loader = *object;
  // XAM's own constructor initializes both embedded synchronization events.
  // Verify the idle headers and leave signaling to the two guest routines.
  for (u32 offset : {0x330u, 0x340u}) {
    const u32 event = loader + offset;
    const auto type = memory.Load<u8>(event);
    const auto signal = memory.Load<be_u32>(event + 4);
    const auto next = memory.Load<be_u32>(event + 8);
    const auto prev = memory.Load<be_u32>(event + 12);
    constexpr u8 kSynchronizationEvent = 1;
    if (!type || *type != kSynchronizationEvent || !signal || *signal != 0 ||
        !next || *next != event + 8 || !prev || *prev != event + 8) {
      REXSYS_WARN("METRO_GUIDE_LAUNCH invalid event header offset={:03X} type={} signal={} self_linked={}",
                  offset, type ? static_cast<int>(*type) : -1,
                  signal ? static_cast<i64>(static_cast<u32>(*signal)) : -1,
                  next && *next == event + 8 && prev && *prev == event + 8);
      return Err(StatusError(X_STATUS_INVALID_PARAMETER));
    }
  }

  // The loader thread (816A0C90 -> 816A0980) loads the title image (8169EAB0), then runs the
  // post-load step 8169ED78, then starts it (816A0930 -> XexStartExecutable with 816A0400) and
  // runs the peer 8169CAB8. The hosted runtime has loaded the dashboard itself, so run XAM's own
  // post-load step for it here, in the system process: it records the running title
  // (CXamTitleLoader +0x28C) and its logon parameters (CTitleLogonParams::SetXexHeader from the
  // executable's XEX header), which the Live logon reads as the title it logs on for.
  if (!dispatcher->GetFunction(kLoaderTitleLoaded)) return Err(StatusError(X_STATUS_INVALID_PARAMETER));
  {
    auto block = memory.Allocate(0x1000, 0x1000, GuestProtect::kReadWrite, GuestHeap::kSystem);
    if (!block) return Err(block.error());
    struct OwnedBlock {
      GuestMemory& memory;
      u32 address;
      ~OwnedBlock() { (void)memory.Free(address); }
    } owned_block{memory, *block};
    const u32 status = *block, started = *block + 4;
    if (!memory.Store(status, be_u32{0}) || !memory.Store(started, be_u32{0}))
      return Err(StatusError(X_STATUS_ACCESS_VIOLATION));
    struct Completion {
      u64 result = 0;
      std::atomic<bool> done{false};
    };
    auto completion = std::make_shared<Completion>();
    auto worker = std::make_unique<KernelThread>(*this, 0, 0,
      [dispatcher, completion, loader, status, started, system_process]() -> int {
        auto* current = KernelThread::GetCallingThread();
        auto* thread = current->GetGuestObject<X_KTHREAD>();
        if (!thread || static_cast<u32>(thread->process) != system_process) return 1;
        u64 args[] = {loader, status, started};
        completion->result = dispatcher->Execute(current->GetThreadState(), kLoaderTitleLoaded, args, 3);
        completion->done.store(true, std::memory_order_release);
        return 0;
      }, system_process, true);
    auto launched = threads.Launch(std::move(worker));
    if (!launched) return Err(launched.error());
    struct OwnedHandle {
      IObjectTable& table;
      X_HANDLE handle;
      ~OwnedHandle() { CloseOwned(table, handle); }
    } owned{GetObjectTable(), *launched};
    u64 timeout = static_cast<u64>(-20LL * 10000000LL);
    const auto waited = threads.GetObjectWaiter().WaitGuestObject(*launched, 0, 0, 0, &timeout);
    if (waited != X_STATUS_SUCCESS) {
      if (auto thread = threads.FindByHandle(*launched)) thread->RequestStop();
      return Err(StatusError(waited));
    }
    const auto failure = memory.Load<be_u32>(status);
    const auto title = memory.Load<be_u32>(loader + 0x28C);
    REXSYS_INFO("METRO_GUIDE_LAUNCH original post-load step result={} status={:08X} title={:08X}",
                static_cast<u32>(completion->result), failure ? static_cast<u32>(*failure) : 0u,
                title ? static_cast<u32>(*title) : 0u);
    if (!completion->done.load(std::memory_order_acquire) ||
        static_cast<u32>(completion->result) == 0)
      return Err(StatusError(failure && static_cast<u32>(*failure) ? static_cast<X_STATUS>(static_cast<u32>(*failure))
                                                                   : X_STATUS_UNSUCCESSFUL));
  }

  struct Workers {
    TitleRuntime& runtime;
    X_HANDLE handles[2]{};
    bool finished = false;
    ~Workers() {
      for (auto handle : handles) {
        if (!handle) continue;
        if (!finished) {
          if (auto thread = runtime.GetThreadRegistry().FindByHandle(handle)) thread->RequestStop();
        }
        CloseOwned(runtime.GetObjectTable(), handle);
      }
    }
  } workers{*this};
  // The loader peer runs in the system process. The launch callback runs
  // with title process identity and the original zero argument. Keep the
  // host's main guest thread available to bound and cancel the handshake.
  auto peer = threads.Launch(std::make_unique<KernelThread>(
      *this, 0, 0, kLoaderPeer, loader, 0, true, false, system_process));
  if (!peer) return Err(peer.error());
  workers.handles[0] = *peer;
  auto callback = threads.Launch(std::make_unique<KernelThread>(
      *this, 0, 0, kTitleCallback, 0, 0, true, false, title_process));
  if (!callback) return Err(callback.error());
  workers.handles[1] = *callback;
  u64 timeout = static_cast<u64>(-20LL * 10000000LL);
  constexpr u32 kWaitAll = 0;
  const auto waited = threads.GetObjectWaiter().WaitGuestObjects(
      workers.handles, kWaitAll, 0, 0, 0, &timeout);
  if (waited != X_STATUS_SUCCESS) return Err(StatusError(waited));
  workers.finished = true;
  // Original callback publishes completion after the second wait returns.
  const auto completed = memory.Load<be_u32>(loader + 0x278);
  if (!completed || *completed != 1) return Err(StatusError(X_STATUS_UNSUCCESSFUL));
  return Ok();
}

GuestMemory& TitleRuntime::GetGuestMemory() const {
  return state_->GetGuestMemory();
}

kernel::IModuleRegistry& TitleRuntime::GetModuleRegistry() {
  return state_->GetModuleRegistry();
}

void TitleRuntime::AllowTitleLaunch(u32 title_id) {
  state_->launchable_titles.push_back(title_id);
}

bool TitleRuntime::SelectRetailXam(u32 handle) {
  if (!IsLoaded() || IsRunning() || !handle || state_->retail_xam_hmodule) return false;
  auto& registry = GetModuleRegistry();
  const auto user = registry.FindUserModule("xam.xex");
  const auto kernel = registry.FindKernelModule("xam");
  if (!user || *user != handle || !kernel || *kernel == handle) return false;
  auto object = GetObjectTable().Get<ModuleObject>(handle);
  if (!object || object->type != ModuleType::kUser || !object->GetXEX() ||
      !object->hmodule_ptr || !object->user.is_dll_module ||
      !FindFunction(object->user.entry_point)) return false;
  // The caller owns the original load reference; guest unload must not
  // consume it. SDK-internal registry lookups remain unchanged.
  state_->retail_xam_hmodule = object->hmodule_ptr;
  return true;
}

bool TitleRuntime::IsSelectedRetailXamName(std::string_view name) const {
  if (!state_->retail_xam_hmodule) return false;
  for (const auto alias : {"xam", "xam.xex", "game:\\xam.xex",
                           "flash:\\xam.xex", "\\Device\\Flash\\xam.xex",
                           "\\SystemRoot\\xam.xex"}) {
    if (rex::string::utf8_equal_case(name, alias)) return true;
  }
  return false;
}

u32 TitleRuntime::FindGuestModule(std::string_view name) {
  auto& registry = GetModuleRegistry();
  if (!IsSelectedRetailXamName(name)) return registry.GetModule(name).value_or(0);
  const auto handle = registry.FindUserModule("xam.xex");
  if (!handle) return 0;
  auto object = GetObjectTable().Get<ModuleObject>(*handle);
  return object && object->hmodule_ptr == state_->retail_xam_hmodule ? *handle : 0;
}


rex::xam::IContentManager& TitleRuntime::GetContentManager() {
  return state_->GetContentManager();
}

rex::xam::IAchievementManager& TitleRuntime::GetAchievementManager() {
  return state_->GetAchievementManager();
}

kernel::IObjectTable& TitleRuntime::GetObjectTable() {
  return state_->GetObjectTable();
}

kernel::IThreadRegistry& TitleRuntime::GetThreadRegistry() {
  return state_->GetThreadRegistry();
}

kernel::ITitleWorkspace& TitleRuntime::GetGuestWorkspace() {
  return state_->GetWorkspace();
}

kernel::ISystemHeap& TitleRuntime::GetGuestHeap() {
  return *state_->GetAddressSpace();
}

rex::memory::GuestMembase TitleRuntime::GetMembase() {
  return state_->GetAddressSpace()->GetMembase();
}

kernel::ITitleExit& TitleRuntime::GetTitleExit() {
  return *state_;
}

kernel::INotificationBroadcaster& TitleRuntime::GetNotificationBroadcaster() {
  return state_->GetNotificationBroadcaster();
}

filesystem::IFileSystem& TitleRuntime::GetFileSystem() {
  return *state_->GetFileSystem();
}

Result<::PPCFunc*> TitleRuntime::FindFunction(u32 address) const {
  kernel::FunctionDispatcher* dispatcher = state_->GetFunctionDispatcher();
  ::PPCFunc* func = dispatcher ? dispatcher->GetFunction(address) : nullptr;
  if (!func) {
    return Err<::PPCFunc*>(ErrorCategory::kNotFound, std::format("no function at {:08X}", address));
  }
  return func;
}

TitlePaths& TitleRuntime::GetTitlePaths() {
  return rex::kernel::GetTitlePaths();
}

RuntimeSettings& TitleRuntime::GetRuntimeSettings() {
  return rex::kernel::GetRuntimeSettings();
}

KernelSettings& TitleRuntime::GetKernelSettings() const {
  return StateOf(*this).GetKernelSettings();
}

TitleRuntime* GetProcessRuntime() {
  return kernel::TitleState::GetActive();
}

}  // namespace rex::kernel
