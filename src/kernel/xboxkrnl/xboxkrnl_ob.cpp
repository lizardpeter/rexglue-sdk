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

#include <utility>
#include <cstring>
#include <rex/kernel/function_dispatcher.h>
#include <variant>

#include <rex/assert.h>
#include <rex/filesystem/file_system_error.h>
#include <rex/string/path.h>
#include <rex/logging/log_category.h>
#include <rex/string/text.h>
#include "kernel/categories.h"
#include <rex/ppc/hook.h>
#include <rex/memory/mapped_ptr.h>
#include <rex/kernel/thread_registry.h>
#include <rex/types.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/types/io.h>
#include <rex/kernel/object/event_object.h>
#include <rex/kernel/object/object.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/types/status.h>
#include <rex/kernel/object/object_pin.h>
#include <rex/kernel/object/object_table.h>
#include "kernel/argument_check.h"
#include "kernel/title_state.h"
#include "kernel/kernel.h"

namespace rex::kernel::xboxkrnl {
using namespace rex::kernel;

namespace {
log::OncePerKey<16> bodyless_once;
log::OncePerKey<1> unregistered_once;
}  // namespace

/**
 * Opens a named object and returns a handle to it.
 *
 * @param obj_attributes_ptr The object attributes holding the name.
 * @param object_type_ptr ExEventObjectType, ExSemaphoreObjectType or ExTimerObjectType.
 * @param unk Unused.
 * @param handle_ptr Receives the handle.
 * @return The status.
 */
u32 ObOpenObjectByName_entry(MappedVoid obj_attributes_ptr,
                             [[maybe_unused]] MappedVoid object_type_ptr, [[maybe_unused]] u32 unk,
                             MappedU32 handle_ptr) {
  auto& runtime=kernel::GetCurrent();
  auto& memory=runtime.GetGuestMemory();
  const u32 output=handle_ptr.GetGuestAddress();
  if (!output || !memory.GetWritableSpan(output,sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;
  const u32 attributes=obj_attributes_ptr.GetGuestAddress();
  if (!attributes) return X_STATUS_INVALID_PARAMETER;
  const auto attrs=memory.Load<X_OBJECT_ATTRIBUTES>(attributes);
  if (!attrs) return X_STATUS_ACCESS_VIOLATION;
  if (!attrs->name_ptr) return X_STATUS_OBJECT_NAME_INVALID;
  const auto name=memory.Load<X_ANSI_STRING>(attrs->name_ptr);
  if (!name) return X_STATUS_ACCESS_VIOLATION;
  const u16 length=name->length;
  if (!length || length>static_cast<u16>(name->maximum_length))
    return X_STATUS_OBJECT_NAME_INVALID;
  if (!name->pointer) return X_STATUS_ACCESS_VIOLATION;
  const auto bytes=memory.GetReadOnlySpan(name->pointer,length);
  if (!bytes) return X_STATUS_ACCESS_VIOLATION;
  const std::string object_name(reinterpret_cast<const char*>(bytes->data()),bytes->size());
  if (object_name.find('\0')!=std::string::npos) return X_STATUS_OBJECT_NAME_INVALID;
  auto& table=runtime.GetObjectTable();
  auto opened=table.OpenByName(object_name);
  if (!opened) return ToXStatus(opened);
  const u32 type=object_type_ptr.GetGuestAddress();
  if (type) {
    auto object=table.Get(*opened);
    const u32 actual=object?(object.GetKernelObject().guest_object_type
        ? object.GetKernelObject().guest_object_type
        : kernel::GetCurrentState().GetObjectTypeAddress(object.GetType())):0;
    if (!actual || type!=actual) {
      (void)table.Close(*opened);
      return X_STATUS_OBJECT_TYPE_MISMATCH;
    }
  }
  if (!memory.Store(output,be_u32{*opened})) {
    (void)table.Close(*opened);
    return X_STATUS_ACCESS_VIOLATION;
  }
  return X_STATUS_SUCCESS;
}

u32 ObCreateObject_entry(u32 type_address, u32 attributes, u32 size, MappedU32 output) {
  auto& runtime = kernel::GetCurrent();
  auto& memory = runtime.GetGuestMemory();
  const u32 out = output.GetGuestAddress();
  if (!out || !memory.GetWritableSpan(out, sizeof(be_u32))) return X_STATUS_ACCESS_VIOLATION;
  if (attributes) return X_STATUS_NOT_SUPPORTED;
  if (!type_address || !size || size > 0xffffffffu - sizeof(X_OBJECT_HEADER))
    return X_STATUS_INVALID_PARAMETER;
  auto descriptor = memory.Load<X_OBJECT_TYPE>(type_address);
  if (!descriptor) return X_STATUS_ACCESS_VIOLATION;
  const u32 alloc = descriptor->constructor, release = descriptor->destructor;
  const u32 cleanup = descriptor->unk_0c, close = descriptor->unk_08;
  if (!alloc || !release || descriptor->unk_10)
    return X_STATUS_NOT_SUPPORTED;
  auto* current = KernelThread::GetCallingThread();
  auto* dispatcher = kernel::GetCurrentState().GetFunctionDispatcher();
  if (!current || !dispatcher || !dispatcher->GetFunction(alloc) ||
      !dispatcher->GetFunction(release) || (cleanup && !dispatcher->GetFunction(cleanup)) ||
      (close && !dispatcher->GetFunction(close)))
    return X_STATUS_PROCEDURE_NOT_FOUND;
  const u32 total = size + static_cast<u32>(sizeof(X_OBJECT_HEADER));
  u64 args[] = {total, static_cast<u32>(descriptor->pool_tag), 0};
  const u32 block = static_cast<u32>(dispatcher->Execute(current->GetThreadState(), alloc, args, 3));
  if (!block || block == 0xDEADBABEu) return X_STATUS_NO_MEMORY;
  auto free_block = [&] {
    u64 free_args[] = {block};
    dispatcher->Execute(current->GetThreadState(), release, free_args, 1);
  };
  auto bytes = memory.GetWritableSpan(block, total);
  if (!bytes || u64{block} + total > 0x100000000ull) {
    free_block();
    return X_STATUS_ACCESS_VIOLATION;
  }
  const u32 body = block + static_cast<u32>(sizeof(X_OBJECT_HEADER));
  if (runtime.GetObjectTable().GetByAddress(body)) return X_STATUS_OBJECT_NAME_COLLISION;
  std::memset(bytes->data(), 0, bytes->size());
  X_OBJECT_HEADER header{};
  header.pointer_count = 1;
  header.object_type_ptr = type_address;
  if (!memory.Store(block, header)) {
    free_block();
    return X_STATUS_ACCESS_VIOLATION;
  }
  // The original default-object word is an embedded dispatcher offset
  // or a shared high-address dispatcher. Check the embedded extent here;
  // the original constructor initializes the header after allocation.
  const u32 default_object = descriptor->unk_14;
  const bool embedded = default_object && !(default_object & 0x80000000u) &&
      default_object <= size && size - default_object >= sizeof(X_DISPATCH_HEADER);
  const u32 wait_address = embedded ? body + default_object :
      ((default_object & 0x80000000u) ? default_object : 0);
  auto object = std::make_unique<KernelObject>(std::in_place_type<XAMObject>,
                                               std::unique_ptr<IXAMObject>{});
  object->guest_object_type = type_address;
  object->guest_wait_address = wait_address;
  if (close) {
    object->guest_close = [owner=&runtime, body, close](u32 prior_count) {
      auto* caller = KernelThread::GetCallingThread();
      if (!caller || &caller->GetRuntime() != owner) {
        REXKRNL_WARN("Custom object {:08X} close outside guest context", body);
        return;
      }
      auto* dispatch = kernel::GetCurrentState().GetFunctionDispatcher();
      if (!dispatch || !dispatch->GetFunction(close)) {
        REXKRNL_WARN("Custom object {:08X} close callback unavailable", body);
        return;
      }
      u64 args[] = {body, prior_count};
      dispatch->Execute(caller->GetThreadState(), close, args, 2);
    };
  }
  object->guest_cleanup = [owner=&runtime, block, body, cleanup, release, embedded, wait_address](bool published) {
    auto* caller = KernelThread::GetCallingThread();
    if (!caller || &caller->GetRuntime() != owner) {
      REXKRNL_WARN("Custom object {:08X} retired outside guest context", body);
      return;
    }
    auto* dispatch = kernel::GetCurrentState().GetFunctionDispatcher();
    if (!dispatch || !dispatch->GetFunction(release)) return;
    if (published && cleanup) {
      if (!dispatch->GetFunction(cleanup)) return;
      u64 delete_args[] = {body};
      dispatch->Execute(caller->GetThreadState(), cleanup, delete_args, 1);
    }
    // The embedded event may have acquired a lazy dispatcher-table
    // identity. Remove it before the pool address can be reused.
    if (embedded) owner->GetObjectTable().ForgetAddress(wait_address);
    u64 release_args[] = {block};
    dispatch->Execute(caller->GetThreadState(), release, release_args, 1);
  };
  auto& table = runtime.GetObjectTable();
  auto added = table.AddGuestObject(std::move(object), body);
  if (!added) return ToXStatus(added);
  if (!memory.Store(out, be_u32{body})) {
    auto pin = table.GetByAddress(body);
    if (pin) (void)table.Dereference(pin);
    return X_STATUS_ACCESS_VIOLATION;
  }
  REXKRNL_TRACE("Custom object type={:08X} body={:08X} size={}", type_address, body, size);
  return X_STATUS_SUCCESS;
}

u32 ObInsertObject_entry(u32 body, u32 attributes, u32 bias, MappedU32 output) {
  auto& runtime = kernel::GetCurrent();
  const u32 out = output.GetGuestAddress();
  if (!out || !runtime.GetGuestMemory().GetWritableSpan(out, sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;
  if (attributes || bias) return X_STATUS_NOT_SUPPORTED;
  auto& table = runtime.GetObjectTable();
  auto object = table.GetByAddress(body);
  if (!object || !object.GetKernelObject().guest_object_type) return X_STATUS_INVALID_HANDLE;
  auto inserted = table.InsertGuestObject(object);
  if (!inserted) return ToXStatus(inserted);
  *output = *inserted;
  return X_STATUS_SUCCESS;
}

u32 ObGetWaitableObject_entry(u32 address) {
  // Retail XAM 816B796C/816B7970 passes an object body obtained from
  // ObReferenceObjectByHandle. The result is a dispatcher address, not
  // NTSTATUS, and is kept separately from the referenced object body.
  // Do not add a reference, create an object, or invent a signaled event.
  if (!address || (address & 3)) return 0;
  auto& runtime=kernel::GetCurrent();
  auto object=runtime.GetObjectTable().GetByAddress(address);
  if (!object) return 0;
  const auto& raw=object.GetKernelObject();
  const u32 target=raw.guest_object_type ? raw.guest_wait_address : address;
  if (!target || (target & 3)) return 0;
  const auto header=runtime.GetGuestMemory().Load<X_DISPATCH_HEADER>(target);
  if (!header) return 0;
  const auto kind=header->type;
  if (raw.guest_object_type)
    return kind==kDispatcherManualResetEvent || kind==kDispatcherAutoResetEvent ? target : 0;
  switch(object.GetType()) {
    case ObjectType::kEvent:
      return kind==kDispatcherManualResetEvent || kind==kDispatcherAutoResetEvent ? target : 0;
    case ObjectType::kMutant:
      return kind==kDispatcherMutant ? target : 0;
    case ObjectType::kSemaphore:
      return kind==kDispatcherSemaphore ? target : 0;
    case ObjectType::kTimer:
      return kind==kDispatcherManualResetTimer || kind==kDispatcherAutoResetTimer ? target : 0;
    case ObjectType::kThread:
      return kind==kDispatcherThread ? target : 0;
    default:
      // Other object families may have an embedded event, but their
      // dispatcher offsets are not yet verified in this implementation.
      return 0;
  }
}

u32 ObOpenObjectByPointer_entry(MappedVoid object_ptr, MappedU32 out_handle_ptr) {
  if (!out_handle_ptr.GetGuestAddress() || !kernel::GetCurrent().GetGuestMemory().GetWritableSpan(
        out_handle_ptr.GetGuestAddress(),sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;

  auto& table = kernel::GetCurrent().GetObjectTable();
  auto object = table.GetByAddress(object_ptr.GetGuestAddress());
  if (!object) {
    if (!object_ptr.GetGuestAddress() ||
        !kernel::GetCurrent().GetGuestMemory().GetReadOnlySpan(
            object_ptr.GetGuestAddress(), sizeof(X_DISPATCH_HEADER)))
      return X_STATUS_ACCESS_VIOLATION;
    object = table.ResolveObject(object_ptr.GetGuestAddress(), -1);
  }
  if (!object) {
    return X_STATUS_UNSUCCESSFUL;
  }

  auto opened = table.Open(object);
  if (!opened) {
    return ToXStatus(opened);
  }
  *out_handle_ptr = *opened;
  return X_STATUS_SUCCESS;
}

u32 ObLookupThreadByThreadId_entry(u32 thread_id, MappedU32 out_object_ptr) {
  if (!out_object_ptr.GetGuestAddress() || !kernel::GetCurrent().GetGuestMemory().GetWritableSpan(
        out_object_ptr.GetGuestAddress(),sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;

  auto thread = kernel::GetCurrent().GetThreadRegistry().Find(thread_id);
  if (!thread) {
    return X_STATUS_NOT_FOUND;
  }

  auto& table = kernel::GetCurrent().GetObjectTable();
  auto object = table.GetByAddress(thread->GetGuestObject());
  if (!object) {
    return X_STATUS_NOT_FOUND;
  }
  if (auto referenced = table.Reference(object); !referenced) {
    return ToXStatus(referenced);
  }
  *out_object_ptr = thread->GetGuestObject();
  return X_STATUS_SUCCESS;
}

u32 ObReferenceObjectByHandle_entry(u32 handle, u32 object_type_ptr, MappedU32 out_object_ptr) {
  if (out_object_ptr.GetGuestAddress() && !kernel::GetCurrent().GetGuestMemory().GetWritableSpan(
        out_object_ptr.GetGuestAddress(),sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;

  REXKRNL_TRACE(
      "ObReferenceObjectByHandle "
      "handle={:#x} type={:#x}",
      static_cast<u32>(handle), static_cast<u32>(object_type_ptr));

  auto object = kernel::GetCurrent().GetObjectTable().Get(handle);
  if (!object) {
    return X_STATUS_INVALID_HANDLE;
  }

  u32 native_ptr = object.GetGuestAddress();
  if (object.GetType() == ObjectType::kThread) {
    auto thread = kernel::GetCurrent().GetThreadRegistry().Find(
        std::get<ThreadRef>(object.GetData()).thread_id);
    native_ptr = thread ? thread->GetGuestObject() : 0;
  }

  if (object_type_ptr) {
    const u32 expected_type = object.GetKernelObject().guest_object_type
        ? object.GetKernelObject().guest_object_type
        : kernel::GetCurrentState().GetObjectTypeAddress(object.GetType());
    if (expected_type && object_type_ptr != expected_type) {
      return X_STATUS_OBJECT_TYPE_MISMATCH;
    }
  }

  if (native_ptr) {
    if (auto referenced = kernel::GetCurrent().GetObjectTable().Reference(object); !referenced) {
      return ToXStatus(referenced);
    }
  } else {
    REXKRNL_WARN_ONCE(bodyless_once, std::to_underlying(object.GetType()),
                      "ObReferenceObjectByHandle on object type {} has no guest body",
                      std::to_underlying(object.GetType()));
    return X_STATUS_NOT_SUPPORTED;
  }
  if (out_object_ptr.GetGuestAddress()) {
    *out_object_ptr = native_ptr;
  }
  REXKRNL_TRACE(
      "ObReferenceObjectByHandle -> "
      "0x0 obj={:#x}",
      native_ptr);
  return X_STATUS_SUCCESS;
}

u32 ObReferenceObjectByName_entry(GuestPtrT<X_ANSI_STRING> name, [[maybe_unused]] u32 attributes,
                                  u32 object_type_ptr, [[maybe_unused]] MappedVoid parse_context,
                                  MappedU32 out_object_ptr) {
  // Retail callers pass PANSI_STRING, not a NUL-terminated char pointer.
  auto& runtime = kernel::GetCurrent();
  auto& guest = runtime.GetGuestMemory();
  if (!out_object_ptr.GetGuestAddress() ||
      !guest.GetWritableSpan(out_object_ptr.GetGuestAddress(), sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;
  if (!name.GetGuestAddress()) return X_STATUS_INVALID_PARAMETER;
  auto descriptor = guest.Load<X_ANSI_STRING>(name.GetGuestAddress());
  if (!descriptor) return X_STATUS_ACCESS_VIOLATION;
  const u16 length = descriptor->length;
  if (!length || length > static_cast<u16>(descriptor->maximum_length))
    return X_STATUS_OBJECT_NAME_INVALID;
  if (!descriptor->pointer) return X_STATUS_ACCESS_VIOLATION;
  auto bytes = guest.GetReadOnlySpan(descriptor->pointer, length);
  if (!bytes) return X_STATUS_ACCESS_VIOLATION;
  std::string object_name(reinterpret_cast<const char*>(bytes->data()), bytes->size());
  if (object_name.find('\0') != std::string::npos) return X_STATUS_OBJECT_NAME_INVALID;
  auto& table = runtime.GetObjectTable();
  auto opened = table.OpenByName(object_name);
  if (!opened && ToXStatus(opened)==X_STATUS_OBJECT_NAME_NOT_FOUND) {
    auto& state = kernel::GetCurrentState();
    const u32 device_type = state.GetKernelGlobals() +
        offsetof(KernelGuestGlobals, IoDeviceObjectType);
    if (object_type_ptr == device_type && state.GetKernelGlobals()) {
      // A typed device reference is not an ordinary named object lookup.
      // Original XAM 816AD760 checks STATUS_NO_SUCH_DEVICE explicitly,
      // then conditionally releases the output even on this failure.
      if (!guest.Store(out_object_ptr.GetGuestAddress(), be_u32{0}))
        return X_STATUS_ACCESS_VIOLATION;
      auto volume = state.GetFileSystem()->GetVolume(object_name);
      if (!volume && filesystem::CodeOf(volume.error())==filesystem::FileSystemError::kNoMount)
        return X_STATUS_NO_SUCH_DEVICE;
      if (!volume) return ToXStatus(volume.error());
      // Existing hosted volumes are not native DEVICE_OBJECTs.
      return X_STATUS_NOT_SUPPORTED;
    }
  }
  if (!opened) {
    return ToXStatus(opened);
  }
  const u32 status = ObReferenceObjectByHandle_entry(*opened, object_type_ptr, out_object_ptr);
  kernel::CloseOwned(table, *opened);
  return status;
}

/**
 * Adds a pointer reference to the object at a guest address.
 *
 * @param object_ptr The guest address of the object body. An address with no registered object
 *        changes nothing.
 */
void ObReferenceObject_entry(u32 object_ptr) {
  auto& table = kernel::GetCurrent().GetObjectTable();
  auto object = table.GetByAddress(object_ptr);
  if (!object) {
    REXKRNL_WARN_ONCE(unregistered_once, 0, "ObReferenceObject: {:#x} is not a registered object",
                      object_ptr);
    return;
  }
  if (auto referenced = table.Reference(object); !referenced) {
    REXKRNL_WARN("ObReferenceObject: {:#x} not referenced, {}", object_ptr,
                 referenced.error().message);
  }
}

u32 ObDereferenceObject_entry(u32 native_ptr) {
  REXKRNL_TRACE(
      "ObDereferenceObject "
      "ptr={:#x}",
      static_cast<u32>(native_ptr));
  auto& table = kernel::GetCurrent().GetObjectTable();
  auto object = table.GetByAddress(native_ptr);
  if (!object) {
    static std::atomic_uint invalid_releases{0};
    const auto n=invalid_releases.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXKRNL_WARN("ObDereferenceObject: {:#x} is not a registered object (count={})", native_ptr,n);
    return 0;
  }
  if (auto released = table.Dereference(object); !released) {
    REXKRNL_WARN("ObDereferenceObject: {:#x} not released, {}", native_ptr,
                 released.error().message);
  }

  return 0;
}

u32 ObCreateSymbolicLink_entry(GuestPtrT<X_ANSI_STRING> path_ptr,
                               GuestPtrT<X_ANSI_STRING> target_ptr) {
  auto path = rex::string::utf8_canonicalize_guest_path(
      kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), path_ptr));
  auto target = rex::string::utf8_canonicalize_guest_path(
      kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), target_ptr));

  if (rex::string::utf8_starts_with(path, u8"\\??\\")) {
    path = path.substr(4);
  }

  auto linked = kernel::GetCurrentState().GetFileSystem()->Link(path, target);
  if (rex::string::utf8_starts_with_case(target, "\\Device\\Package_"))
    REXKRNL_INFO("METRO_STFS link {} -> {} {}", path, target,
                 linked ? std::string("ok") : linked.error().message);
  if (!linked && filesystem::CodeOf(linked.error()) != filesystem::FileSystemError::kExists) {
    return X_STATUS_UNSUCCESSFUL;
  }

  return X_STATUS_SUCCESS;
}

u32 ObDeleteSymbolicLink_entry(GuestPtrT<X_ANSI_STRING> path_ptr) {
  auto path = rex::string::utf8_canonicalize_guest_path(
      kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), path_ptr));
  if (rex::string::utf8_starts_with(path, u8"\\??\\")) {
    path = path.substr(4);
  }
  if (!kernel::GetCurrentState().GetFileSystem()->Unlink(path)) {
    return X_STATUS_UNSUCCESSFUL;
  }

  return X_STATUS_SUCCESS;
}

/**
 * Duplicates a handle. The handle -2 is the current thread pseudo handle.
 *
 * @param handle The source handle.
 * @param new_handle_ptr Receives the new handle.
 * @param options 1 closes the source handle.
 * @return The status.
 */
u32 NtDuplicateObject_entry(u32 handle, MappedU32 new_handle_ptr, u32 options) {
  auto& runtime=kernel::GetCurrent();
  auto& memory=runtime.GetGuestMemory();
  const u32 output=new_handle_ptr.GetGuestAddress();
  if (output && !memory.GetWritableSpan(output,sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;
  auto& table=runtime.GetObjectTable();
  // No destination means no new handle can be transferred. Preserve
  // close-source behavior without allocating an unreachable handle.
  if (!output)
    return options==1?ToXStatus(table.Close(handle)):X_STATUS_INVALID_PARAMETER;
  auto duplicated=table.Duplicate(handle);
  if (!memory.Store(output,be_u32{duplicated.value_or(kXInvalidHandleValue)})) {
    if (duplicated) (void)table.Close(*duplicated);
    return X_STATUS_ACCESS_VIOLATION;
  }
  // Retain the existing close-source behavior once the output is valid.
  if (options==1) {
    if (auto removed=table.Close(handle); !removed)
      REXKRNL_WARN("NtDuplicateObject: source handle {:08X} not closed, {}",handle,
                   removed.error().message);
  }
  return ToXStatus(duplicated);
}

u32 NtClose_entry(u32 handle) {
  REXKRNL_TRACE(
      "NtClose "
      "handle={:#x}",
      static_cast<u32>(handle));
  auto result = ToXStatus(kernel::GetCurrent().GetObjectTable().Close(handle));
  REXKRNL_TRACE(
      "NtClose -> "
      "{:#x}",
      result);
  return result;
}

u32 NtQueryEvent_entry(u32 handle, MappedU32 out_event_info_ptr) {
  X_STATUS result = X_STATUS_SUCCESS;

  auto ev = kernel::GetCurrent().GetObjectTable().Get<EventObject>(handle);
  if (ev) {
    u32 type_tmp, state_tmp;
    ev->Query(&type_tmp, &state_tmp);
    out_event_info_ptr[0] = type_tmp;
    out_event_info_ptr[1] = state_tmp;
  } else {
    result = X_STATUS_INVALID_HANDLE;
  }

  return result;
}

}  // namespace rex::kernel::xboxkrnl

REX_EXPORT(__imp__ObOpenObjectByName, rex::kernel::xboxkrnl::ObOpenObjectByName_entry)
REX_HOOK_RAW(__imp__ObOpenObjectByPointer) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::ObOpenObjectByPointer_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=ObOpenObjectByPointer lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_HOOK_RAW(__imp__ObLookupThreadByThreadId) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::ObLookupThreadByThreadId_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=ObLookupThreadByThreadId lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_HOOK_RAW(__imp__ObReferenceObjectByHandle) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::ObReferenceObjectByHandle_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=ObReferenceObjectByHandle lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_HOOK_RAW(__imp__ObReferenceObjectByName) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::ObReferenceObjectByName_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=ObReferenceObjectByName lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_EXPORT(__imp__ObReferenceObject, rex::kernel::xboxkrnl::ObReferenceObject_entry)
REX_HOOK_RAW(__imp__ObDereferenceObject) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::ObDereferenceObject_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=ObDereferenceObject lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_EXPORT(__imp__ObCreateSymbolicLink, rex::kernel::xboxkrnl::ObCreateSymbolicLink_entry)
REX_EXPORT(__imp__ObDeleteSymbolicLink, rex::kernel::xboxkrnl::ObDeleteSymbolicLink_entry)
REX_EXPORT(__imp__NtDuplicateObject, rex::kernel::xboxkrnl::NtDuplicateObject_entry)
REX_EXPORT(__imp__NtClose, rex::kernel::xboxkrnl::NtClose_entry)
REX_EXPORT(__imp__NtQueryEvent, rex::kernel::xboxkrnl::NtQueryEvent_entry)

REX_HOOK_RAW(__imp__ObCreateObject) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::ObCreateObject_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=ObCreateObject lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_EXPORT(__imp__ObGetWaitableObject, rex::kernel::xboxkrnl::ObGetWaitableObject_entry)
REX_HOOK_RAW(__imp__ObInsertObject) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::ObInsertObject_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=ObInsertObject lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_EXPORT_STUB(__imp__ObIsTitleObject);
REX_EXPORT_STUB(__imp__ObLookupAnyThreadByThreadId);
REX_EXPORT_STUB(__imp__ObMakeTemporaryObject);
REX_EXPORT_STUB(__imp__NtCreateDirectoryObject);
REX_EXPORT_STUB(__imp__NtCreateSymbolicLinkObject);
REX_EXPORT_STUB(__imp__NtMakeTemporaryObject);
REX_EXPORT_STUB(__imp__NtOpenDirectoryObject);
REX_EXPORT_STUB(__imp__NtQueryDirectoryObject);
REX_EXPORT_STUB(__imp__NtQueryIoCompletion);
REX_EXPORT_STUB(__imp__NtQueryMutant);
REX_EXPORT_STUB(__imp__NtQuerySemaphore);
REX_EXPORT_STUB(__imp__NtQueryTimer);
