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

#include <rex/string/path.h>
#include <rex/filesystem/file_system_error.h>
#include <rex/filesystem/file_stat.h>
#include <rex/filesystem/file_open.h>
#include <rex/filesystem/file.h>
#include <rex/filesystem/file_system.h>
#include <rex/logging/log_category.h>
#include "kernel/categories.h"
#include <rex/memory.h>
#include <rex/ppc/hook.h>
#include <rex/memory/mapped_ptr.h>
#include <rex/kernel/object/object_pin.h>
#include <rex/kernel/object/object_table.h>
#include <rex/types.h>
#include <rex/kernel/types/io.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <cstring>
#include <atomic>
#include <cstdlib>
#include <string_view>
#include <rex/kernel/object/event_object.h>
#include <rex/kernel/object/io_completion_object.h>
#include <rex/kernel/object/symbolic_link_object.h>
#include <rex/kernel/object/file_object.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/types/status.h>
#include "kernel/argument_check.h"
#include "kernel/object_lookup.h"
#include "kernel/path_check.h"
#include "kernel/stub_log.h"
#include "kernel/title_state.h"
#include "kernel/kernel.h"

namespace rex::kernel::xboxkrnl {
using namespace rex::kernel;

struct CreateOptions {
  static const u32 kFileDirectoryFile = 0x00000001;
  static const u32 kFileSequentialOnly = 0x00000004;
  static const u32 kFileNoIntermediateBuffering = 0x00000008;
  static const u32 kFileSynchronousIOAlert = 0x00000010;
  static const u32 kFileSynchronousIONonAlert = 0x00000020;
  static const u32 kFileNonDirectoryFile = 0x00000040;
  static const u32 kFileRandomAccess = 0x00000800;
};

static u8 FileObjectFlags(u32 create_options) {
  u8 flags = 0;
  if (create_options &
      (CreateOptions::kFileSynchronousIOAlert | CreateOptions::kFileSynchronousIONonAlert)) {
    flags |= 0x01;
  }
  if (create_options & CreateOptions::kFileNoIntermediateBuffering) {
    flags |= 0x04;
  }
  if (create_options & CreateOptions::kFileSequentialOnly) {
    flags |= 0x08;
  }
  if (create_options & CreateOptions::kFileRandomAccess) {
    flags |= 0x40;
  }
  return flags;
}

static void InitializeFileObject(u32 address, u32 create_options, u32 related_file) {
  auto* file = kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<XFileObject*>(address);
  file->flags = FileObjectFlags(create_options);
  file->related_file = related_file;
  file->unk_24 = 0xFFFFFFFF;
  file->unk_28 = 1;
  file->unk_58 = 2;
  file->unk_list_30.flink_ptr = address + offsetof(XFileObject, unk_list_30);
  file->unk_list_30.blink_ptr = file->unk_list_30.flink_ptr;
  file->event.type = kDispatcherManualResetEvent;
  file->event.signal_state = 1;
  file->event.wait_list_flink =
      address + offsetof(XFileObject, event) + offsetof(X_DISPATCH_HEADER, wait_list_flink);
  file->event.wait_list_blink = file->event.wait_list_flink;
}

static bool IsErrorStatus(X_STATUS status) {
  return (status & 0xC0000000) == 0xC0000000;
}

static bool QueueCompletionAPC(u32 apc_routine, u32 apc_context, u32 io_status_block,
                               X_STATUS result) {
  const u32 routine = apc_routine & ~3u;
  if (!routine || IsErrorStatus(result)) {
    return false;
  }
  KernelThread::GetCallingThread()->EnqueueAPC(routine, apc_context, io_status_block, 0);
  return true;
}

// Read a counted guest name without translating unchecked guest pointers.
static X_STATUS CheckedAnsiPath(u32 address, std::string& path) {
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  if (!address) return X_STATUS_INVALID_PARAMETER;
  auto name = guest.Load<X_ANSI_STRING>(address);
  if (!name) return X_STATUS_ACCESS_VIOLATION;
  const u16 length = name->length;
  if (length > static_cast<u16>(name->maximum_length))
    return X_STATUS_INVALID_PARAMETER;
  if (!length) return X_STATUS_OBJECT_NAME_INVALID;
  if (!name->pointer) return X_STATUS_ACCESS_VIOLATION;
  auto bytes = guest.GetReadOnlySpan(name->pointer, length);
  if (!bytes) return X_STATUS_ACCESS_VIOLATION;
  std::string copied(reinterpret_cast<const char*>(bytes->data()), bytes->size());
  if (copied.find('\0') != std::string::npos) return X_STATUS_OBJECT_NAME_INVALID;
  path = StripDosDevicePrefix(rex::string::TrimString(std::move(copied)));
  return X_STATUS_SUCCESS;
}

u32 NtCreateFile_entry(MappedU32 handle_out, u32 desired_access,
                       GuestPtrT<X_OBJECT_ATTRIBUTES> object_attrs,
                       GuestPtrT<X_IO_STATUS_BLOCK> io_status_block,
                       [[maybe_unused]] MappedU64 allocation_size_ptr, u32 file_attributes,
                       u32 share_access, u32 creation_disposition, u32 create_options) {
  const u32 attributes_address = object_attrs.GetGuestAddress();
  const u32 handle_address = handle_out.GetGuestAddress();
  const u32 status_address = io_status_block.GetGuestAddress();
  if (!attributes_address || !handle_address ||
      creation_disposition > std::to_underlying(filesystem::Disposition::kOverwriteIf))
    return X_STATUS_INVALID_PARAMETER;
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  if (!guest.GetWritableSpan(handle_address, sizeof(be_u32)) ||
      (status_address && !guest.GetWritableSpan(status_address, sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  if (status_address &&
      u64{handle_address} < u64{status_address} + sizeof(X_IO_STATUS_BLOCK) &&
      u64{status_address} < u64{handle_address} + sizeof(be_u32))
    return X_STATUS_INVALID_PARAMETER;
  const auto attributes = guest.Load<X_OBJECT_ATTRIBUTES>(attributes_address);
  if (!attributes) return X_STATUS_ACCESS_VIOLATION;
  std::string target_path;
  if (const auto status = CheckedAnsiPath(attributes->name_ptr, target_path);
      status != X_STATUS_SUCCESS) return status;
  REXKRNL_TRACE(
      "NtCreateFile "
      "path={} access={:#x} attrs={:#x} share={:#x} disp={:#x} options={:#x}",
      target_path, static_cast<u32>(desired_access), static_cast<u32>(file_attributes),
      static_cast<u32>(share_access), static_cast<u32>(creation_disposition),
      static_cast<u32>(create_options));

  if (!IsValidPath(target_path, PathUse::kExisting)) {
    return X_STATUS_OBJECT_NAME_INVALID;
  }

  Pinned<FileObject> root_file;
  // 0xFFFFFFFD is ObDosDevices.
  if (attributes->root_directory != 0xFFFFFFFD && attributes->root_directory != 0) {
    root_file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(attributes->root_directory);
    if (!root_file) {
      return X_STATUS_INVALID_HANDLE;
    }
  }

  filesystem::OpenOptions options;
  options.disposition = static_cast<filesystem::Disposition>(creation_disposition);
  options.access = static_cast<filesystem::Access>(desired_access);
  options.create_directory = (create_options & CreateOptions::kFileDirectoryFile) != 0;
  options.require_file = (create_options & CreateOptions::kFileNonDirectoryFile) != 0;
  auto opened = root_file ? kernel::GetCurrentState().GetFileSystem()->OpenRelative(
                                *root_file->file, target_path, options)
                          : kernel::GetCurrentState().GetFileSystem()->Open(target_path, options);
  X_STATUS result = X_STATUS_SUCCESS;
  std::string failure;
  filesystem::OpenAction file_action = filesystem::OpenAction::kDoesNotExist;
  if (opened) {
    file_action = opened->action;
  } else {
    result = ToXStatus(opened.error());
    failure = opened.error().message;
    if (filesystem::CodeOf(opened.error()) == filesystem::FileSystemError::kExists) {
      file_action = filesystem::OpenAction::kExists;
    }
  }
  X_HANDLE handle = kXInvalidHandleValue;
  if (XSUCCEEDED(result)) {
    // desired_access must carry the SYNCHRONIZE flag when synchronous.
    bool synchronous = (create_options & CreateOptions::kFileSynchronousIOAlert) ||
                       (create_options & CreateOptions::kFileSynchronousIONonAlert);
    auto added =
        kernel::GetCurrent().GetObjectTable().AddFile(std::move(opened->file), synchronous);
    if (added) {
      handle = *added;
      if (auto file = kernel::GetCurrent().GetObjectTable().Get(handle)) {
        InitializeFileObject(file.GetGuestAddress(), create_options,
                             root_file ? root_file.GetGuestAddress() : 0);
      }
    }
    result = ToXStatus(added);
  }

  if (std::getenv("X360_METRO_BOOT")) {
    const auto slash=target_path.find_last_of("/\\");
    const auto name=std::string_view(target_path).substr(slash==std::string::npos?0:slash+1);
    if(name.ends_with(".xtt") || name.ends_with(".XTT") ||
       name.ends_with(".xzp") || name.ends_with(".XZP") ||
       name.ends_with(".xur") || name.ends_with(".XUR")) {
      static std::atomic_uint count{0};
      const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
      if(n<=96 || (n&(n-1))==0)
        REXKRNL_INFO("METRO_UI_OPEN name={} status={:08X} handle={:08X} count={} share={:08X} options={:08X}",
                     name,static_cast<u32>(result),handle,n,share_access,create_options);
    }
  }
  if (status_address) {
    X_IO_STATUS_BLOCK block{};
    block.status = result;
    block.information = static_cast<u32>(file_action);
    if (!guest.Store(status_address, block)) return X_STATUS_ACCESS_VIOLATION;
  }
  if (!guest.Store(handle_address, be_u32{handle})) return X_STATUS_ACCESS_VIOLATION;
  if (XFAILED(result)) {
    REXKRNL_WARN(
        "NtCreateFile failed "
        "path='{}' -> {:#x} ({})",
        target_path, result, failure);
  } else {
    REXKRNL_TRACE(
        "NtCreateFile -> "
        "{:#x} handle={:#x}",
        result, handle);
  }
  return result;
}

u32 NtOpenFile_entry(MappedU32 handle_out, u32 desired_access,
                     GuestPtrT<X_OBJECT_ATTRIBUTES> object_attrs,
                     GuestPtrT<X_IO_STATUS_BLOCK> io_status_block, u32 share_access,
                     u32 open_options) {
  // Original PPC 922186D0: r7 is share access (1), r8 is open options (0x60).
  // Losing r8 turns a synchronous regular-file request into directory flags.
  return NtCreateFile_entry(handle_out, desired_access, object_attrs, io_status_block, nullptr, 0,
                            share_access, std::to_underlying(filesystem::Disposition::kOpen), open_options);
}

/**
 * Reads from a file, at the current position when byte_offset_ptr is null. Bit 0 of the APC
 * routine is masked off.
 *
 * @param event_handle The event to signal on completion, or 0.
 * @param apc_routine_ptr The APC routine to queue on completion.
 * @param io_status_block Receives the status and the bytes read.
 * @param buffer Receives the data.
 * @param buffer_length The buffer size in bytes.
 * @param byte_offset_ptr The file offset, or null.
 * @return The status.
 */
u32 NtReadFile_entry(u32 file_handle, u32 event_handle, MappedVoid apc_routine_ptr,
                     MappedVoid apc_context, GuestPtrT<X_IO_STATUS_BLOCK> io_status_block,
                     MappedVoid buffer, u32 buffer_length, MappedU64 byte_offset_ptr) {
  auto& guest_memory = kernel::GetCurrent().GetGuestMemory();
  u64 byte_offset = ~u64{0};
  if (const auto address = byte_offset_ptr.GetGuestAddress()) {
    auto value = guest_memory.Load<be_u64>(address);
    if (!value) return X_STATUS_ACCESS_VIOLATION;
    byte_offset = *value;
  }
  if (const auto address = io_status_block.GetGuestAddress();
      address && !guest_memory.GetWritableSpan(address, sizeof(X_IO_STATUS_BLOCK)))
    return X_STATUS_ACCESS_VIOLATION;
  const bool apc_requested = (static_cast<u32>(apc_routine_ptr) & ~1u) != 0;
  REXKRNL_TRACE(
      "NtReadFile "
      "handle={:#x} event={:#x} apc={:#x} apc_ctx={:#x} iosb={:#x} buf={:#x} len={:#x} offset={}",
      static_cast<u32>(file_handle), static_cast<u32>(event_handle),
      apc_routine_ptr.GetGuestAddress(), apc_context.GetGuestAddress(),
      io_status_block.GetGuestAddress(), buffer.GetGuestAddress(), static_cast<u32>(buffer_length),
      byte_offset_ptr ? static_cast<i64>(byte_offset) : -1);
  X_STATUS result = X_STATUS_SUCCESS;
  bool apc_queued = false;

  bool signal_event = false;
  auto ev = kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle);
  if (event_handle && !ev) {
    result = X_STATUS_INVALID_HANDLE;
  }

  auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle);
  if (!file) {
    result = X_STATUS_INVALID_HANDLE;
  }

  if (XSUCCEEDED(result)) {
    u32 bytes_read = 0;
    result = file->Read(kernel::GetCurrent(), buffer.GetGuestAddress(), buffer_length,
                        byte_offset, &bytes_read,
                        apc_context.GetGuestAddress());

    if (!IsErrorStatus(result)) {
      if (io_status_block) {
        io_status_block->status = result;
        io_status_block->information = bytes_read;
      }

      apc_queued =
          QueueCompletionAPC(static_cast<u32>(apc_routine_ptr), apc_context.GetGuestAddress(),
                             io_status_block.GetGuestAddress(), result);

      // Signal the event only after the info is written.
      signal_event = true;
    }
  }

  if (ev && signal_event) {
    ev->Set();
  }

  if (file) {
    REXKRNL_TRACE(
        "NtReadFile -> "
        "{:#x} (sync={}, iosb_status={:#x}, iosb_info={}, ev_signaled={}, apc_requested={}, "
        "apc_queued={})",
        result, file->is_synchronous,
        io_status_block ? static_cast<u32>(io_status_block->status) : 0xDEAD,
        io_status_block ? static_cast<u32>(io_status_block->information) : 0, ev && signal_event,
        apc_requested, apc_queued);
  } else {
    REXKRNL_TRACE(
        "NtReadFile -> "
        "{:#x} (apc_requested={}, apc_queued={})",
        result, apc_requested, apc_queued);
  }
  return result;
}

u32 NtReadFileScatter_entry(u32 file_handle, u32 event_handle, MappedVoid apc_routine_ptr,
                            MappedVoid apc_context, GuestPtrT<X_IO_STATUS_BLOCK> io_status_block,
                            MappedU32 segment_array, u32 length, MappedU64 byte_offset_ptr) {
  auto& guest_memory = kernel::GetCurrent().GetGuestMemory();
  u64 byte_offset = ~u64{0};
  if (const auto address = byte_offset_ptr.GetGuestAddress()) {
    auto value = guest_memory.Load<be_u64>(address);
    if (!value) return X_STATUS_ACCESS_VIOLATION;
    byte_offset = *value;
  }
  if (const auto address = io_status_block.GetGuestAddress();
      address && !guest_memory.GetWritableSpan(address, sizeof(X_IO_STATUS_BLOCK)))
    return X_STATUS_ACCESS_VIOLATION;
  X_STATUS result = X_STATUS_SUCCESS;

  bool signal_event = false;
  auto ev = kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle);
  if (event_handle && !ev) {
    result = X_STATUS_INVALID_HANDLE;
  }

  auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle);
  if (!file) {
    result = X_STATUS_INVALID_HANDLE;
  }

  if (XSUCCEEDED(result)) {
    u32 bytes_read = 0;
    result = file->ReadScatter(kernel::GetCurrent(), segment_array.GetGuestAddress(), length,
                               byte_offset,
                               &bytes_read, apc_context.GetGuestAddress());

    if (!IsErrorStatus(result)) {
      if (io_status_block) {
        io_status_block->status = result;
        io_status_block->information = bytes_read;
      }

      QueueCompletionAPC(static_cast<u32>(apc_routine_ptr), apc_context.GetGuestAddress(),
                         io_status_block.GetGuestAddress(), result);

      // Signal the event only after the info is written.
      signal_event = true;
    }
  }

  if (ev && signal_event) {
    ev->Set();
  }

  return result;
}

u32 NtWriteFile_entry(u32 file_handle, u32 event_handle, u32 apc_routine, MappedVoid apc_context,
                      GuestPtrT<X_IO_STATUS_BLOCK> io_status_block, MappedVoid buffer,
                      u32 buffer_length, MappedU64 byte_offset_ptr) {
  auto& guest_memory = kernel::GetCurrent().GetGuestMemory();
  u64 byte_offset = ~u64{0};
  if (const auto address = byte_offset_ptr.GetGuestAddress()) {
    auto value = guest_memory.Load<be_u64>(address);
    if (!value) return X_STATUS_ACCESS_VIOLATION;
    byte_offset = *value;
  }
  if (const auto address = io_status_block.GetGuestAddress();
      address && !guest_memory.GetWritableSpan(address, sizeof(X_IO_STATUS_BLOCK)))
    return X_STATUS_ACCESS_VIOLATION;
  if (buffer_length && (!buffer.GetGuestAddress() ||
      !guest_memory.GetReadOnlySpan(buffer.GetGuestAddress(), buffer_length)))
    return X_STATUS_ACCESS_VIOLATION;
  X_STATUS result = X_STATUS_SUCCESS;

  bool signal_event = false;
  auto ev = kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle);
  if (event_handle && !ev) {
    result = X_STATUS_INVALID_HANDLE;
  }

  auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle);
  if (!file) {
    result = X_STATUS_INVALID_HANDLE;
  }

  if (XSUCCEEDED(result)) {
    u32 bytes_written = 0;
    result = file->Write(kernel::GetCurrent(), buffer.GetGuestAddress(), buffer_length,
                         byte_offset, &bytes_written,
                         apc_context.GetGuestAddress());

    if (!IsErrorStatus(result)) {
      if (io_status_block) {
        io_status_block->status = result;
        io_status_block->information = bytes_written;
      }

      QueueCompletionAPC(apc_routine, apc_context.GetGuestAddress(),
                         io_status_block.GetGuestAddress(), result);

      // Signal the event only after the info is written.
      signal_event = true;
    }
  }

  if (ev && signal_event) {
    ev->Set();
  }

  return result;
}

u32 NtCreateIoCompletion_entry(MappedU32 handle_out, [[maybe_unused]] u32 desired_access,
                               [[maybe_unused]] MappedVoid object_attrs,
                               u32 num_concurrent_threads) {
  auto& memory=kernel::GetCurrent().GetGuestMemory();
  const u32 output=handle_out.GetGuestAddress();
  if (!output) return X_STATUS_INVALID_PARAMETER;
  if (!memory.GetWritableSpan(output,sizeof(be_u32))) return X_STATUS_ACCESS_VIOLATION;
  X_HANDLE handle = 0;
  auto& table = kernel::GetCurrent().GetObjectTable();
  ObjectBlock block = table.AllocateObjectBlock(kIOCompletionObjectSize, ObjectType::kIOCompletion,
                                                ObjectBlockHeap::kSystem);
  if (!block.address) {
    return X_STATUS_NO_MEMORY;
  }
  auto* queue =
      kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<XKQueue*>(block.address);
  queue->header.type = kDispatcherQueue;
  queue->header.signal_state = 0;
  queue->header.wait_list_flink = block.address + offsetof(X_DISPATCH_HEADER, wait_list_flink);
  queue->header.wait_list_blink = queue->header.wait_list_flink;
  queue->entry_list_head.flink_ptr = block.address + offsetof(XKQueue, entry_list_head);
  queue->entry_list_head.blink_ptr = queue->entry_list_head.flink_ptr;
  queue->thread_list_head.flink_ptr = block.address + offsetof(XKQueue, thread_list_head);
  queue->thread_list_head.blink_ptr = queue->thread_list_head.flink_ptr;
  queue->current_count = 0;
  queue->maximum_count = num_concurrent_threads ? num_concurrent_threads : 1;
  auto added = table.Emplace<IOCompletionObject>(AddOptions{{}, block});
  if (added) {
    handle = *added;
  }
  X_STATUS status = ToXStatus(added);
  if (XSUCCEEDED(status) && !memory.Store(output,be_u32{handle})) {
    (void)table.Close(handle);
    return X_STATUS_ACCESS_VIOLATION;
  }

  return status;
}

u32 NtSetIoCompletion_entry(u32 handle, u32 key_context, u32 apc_context, u32 completion_status,
                            u32 num_bytes) {
  REX_KERNEL_LOOKUP(port, IOCompletionObject, handle);

  IONotification notification;
  notification.key = key_context;
  notification.apc_context = apc_context;
  notification.num_bytes = num_bytes;
  notification.status = completion_status;

  return port->Queue(notification) ? X_STATUS_SUCCESS : X_STATUS_INSUFFICIENT_RESOURCES;
}

u32 NtRemoveIoCompletion_entry(u32 handle, MappedU32 key_context, MappedU32 apc_context,
                               GuestPtrT<X_IO_STATUS_BLOCK> io_status_block, MappedU64 timeout) {
  REX_KERNEL_LOOKUP(port, IOCompletionObject, handle);
  auto& memory=kernel::GetCurrent().GetGuestMemory();
  const u32 key=key_context.GetGuestAddress(), context=apc_context.GetGuestAddress();
  const u32 status=io_status_block.GetGuestAddress();
  // Validate before waiting: an invalid output must not consume a queued
  // notification, and timeout is an entire signed 64-bit guest interval.
  if ((key && !memory.GetWritableSpan(key,sizeof(be_u32))) ||
      (context && !memory.GetWritableSpan(context,sizeof(be_u32))) ||
      (status && !memory.GetWritableSpan(status,sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  u64 timeout_ticks=static_cast<u64>(std::numeric_limits<i64>::min());
  if (const u32 address=timeout.GetGuestAddress()) {
    auto value=memory.Load<be_u64>(address);
    if (!value) return X_STATUS_ACCESS_VIOLATION;
    timeout_ticks=*value;
  }
  IONotification notification{};
  if (!port->Wait(timeout_ticks,&notification)) return X_STATUS_TIMEOUT;
  // The guest owns the buffers for the duration of this call. Check again
  // at publication rather than blindly dereferencing a stale mapped view.
  if (key && !memory.Store(key,be_u32{notification.key}))
    return X_STATUS_ACCESS_VIOLATION;
  if (context && !memory.Store(context,be_u32{notification.apc_context}))
    return X_STATUS_ACCESS_VIOLATION;
  if (status) {
    X_IO_STATUS_BLOCK result{};
    result.status=notification.status;
    result.information=notification.num_bytes;
    if (!memory.Store(status,result)) return X_STATUS_ACCESS_VIOLATION;
  }
  return X_STATUS_SUCCESS;
}

static Result<filesystem::FileStat> StatRelative(filesystem::IFile& root, std::string_view path) {
  REX_TRY(filesystem::Opened opened, kernel::GetCurrentState().GetFileSystem()->OpenRelative(
                                         root, path, filesystem::OpenOptions{}));
  return opened.file->GetInfo();
}

u32 NtQueryFullAttributesFile_entry(GuestPtrT<X_OBJECT_ATTRIBUTES> object_attrs,
                                    GuestPtrT<X_FILE_NETWORK_OPEN_INFORMATION> file_info) {
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  const auto output = file_info.GetGuestAddress();
  if (!output || !guest.GetWritableSpan(output,sizeof(X_FILE_NETWORK_OPEN_INFORMATION)))
    return X_STATUS_ACCESS_VIOLATION;
  if (!object_attrs.GetGuestAddress()) return X_STATUS_INVALID_PARAMETER;
  const auto attributes = guest.Load<X_OBJECT_ATTRIBUTES>(object_attrs.GetGuestAddress());
  if (!attributes) return X_STATUS_ACCESS_VIOLATION;
  std::string target_path;
  if (const auto status=CheckedAnsiPath(attributes->name_ptr,target_path);
      status!=X_STATUS_SUCCESS) return status;
  Pinned<FileObject> root_file;
  if (attributes->root_directory!=0xFFFFFFFD && attributes->root_directory!=0) {
    root_file=kernel::GetCurrent().GetObjectTable().Get<FileObject>(attributes->root_directory);
    if (!root_file) return X_STATUS_INVALID_HANDLE;
  }

  if (!IsValidPath(target_path, PathUse::kExisting)) {
    return X_STATUS_OBJECT_NAME_INVALID;
  }

  auto entry = root_file ? StatRelative(*root_file->file, target_path)
                         : kernel::GetCurrentState().GetFileSystem()->Stat(target_path);
  if (entry) {
    file_info->creation_time = entry->create_time;
    file_info->last_access_time = entry->access_time;
    file_info->last_write_time = entry->write_time;
    file_info->change_time = entry->write_time;
    file_info->allocation_size = entry->allocation_size;
    file_info->end_of_file = entry->size;
    file_info->attributes = std::to_underlying(entry->attributes);

    REXKRNL_TRACE(
        "NtQueryFullAttributesFile -> "
        "0x0 size={}",
        entry->size);
    return X_STATUS_SUCCESS;
  }

  const X_STATUS status = ToXStatus(entry.error());
  REXKRNL_TRACE("NtQueryFullAttributesFile -> {:#x}", status);
  return status;
}

u32 NtQueryDirectoryFile_entry(u32 file_handle, u32 event_handle, u32 apc_routine,
                               MappedVoid apc_context, GuestPtrT<X_IO_STATUS_BLOCK> io_status_block,
                               GuestPtrT<X_FILE_DIRECTORY_INFORMATION> file_info_ptr, u32 length,
                               GuestPtrT<X_ANSI_STRING> file_name, u32 restart_scan) {
  if (length < 72) {
    return X_STATUS_INFO_LENGTH_MISMATCH;
  }

  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=file_info_ptr.GetGuestAddress();
  const u32 iosb=io_status_block.GetGuestAddress();
  if (!output || !guest.GetWritableSpan(output,length) ||
      (iosb && !guest.GetWritableSpan(iosb,sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  if (iosb && u64{output}<u64{iosb}+sizeof(X_IO_STATUS_BLOCK) &&
      u64{iosb}<u64{output}+length) return X_STATUS_INVALID_PARAMETER;
  auto event=kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle);
  if (event_handle && !event) return X_STATUS_INVALID_HANDLE;
  if ((apc_routine & ~3u) && !KernelThread::GetCallingThread())
    return X_STATUS_INVALID_PARAMETER;
  std::string name;
  if (const u32 address=file_name.GetGuestAddress()) {
    const auto desc=guest.Load<X_ANSI_STRING>(address);
    if (!desc) return X_STATUS_ACCESS_VIOLATION;
    const u16 count=desc->length;
    if (count>static_cast<u16>(desc->maximum_length)) return X_STATUS_INVALID_PARAMETER;
    if (count) {
      if (!desc->pointer) return X_STATUS_ACCESS_VIOLATION;
      auto bytes=guest.GetReadOnlySpan(desc->pointer,count);
      if (!bytes) return X_STATUS_ACCESS_VIOLATION;
      name.assign(reinterpret_cast<const char*>(bytes->data()),bytes->size());
    }
  }
  if (name.find('\0')!=std::string::npos || name.find_first_of("\\/")!=std::string::npos ||
      !IsValidPath(name,PathUse::kPattern)) return X_STATUS_INVALID_PARAMETER;
  X_STATUS result=X_STATUS_UNSUCCESSFUL;
  u32 info=0;
  auto file=kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle);

  if (file) {
    result =
        file->QueryDirectory(kernel::GetCurrent(), file_info_ptr, length, name, restart_scan != 0);
    if (XSUCCEEDED(result)) {
      info = offsetof(X_FILE_DIRECTORY_INFORMATION,file_name) +
             static_cast<u32>(file_info_ptr->file_name_length);
    }
  } else {
    result = X_STATUS_INVALID_HANDLE;
  }

  if (XFAILED(result)) {
    info = 0;
  }

  if (io_status_block) {
    io_status_block->status = result;
    io_status_block->information = info;
  }

  if (XSUCCEEDED(result)) {
    if (auto ev = kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle)) {
      ev->Set();
    }
    QueueCompletionAPC(apc_routine, apc_context.GetGuestAddress(),
                       io_status_block.GetGuestAddress(), result);
  }

  return result;
}

u32 NtFlushBuffersFile_entry(u32 file_handle, GuestPtrT<X_IO_STATUS_BLOCK> io_status_block) {
  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=io_status_block.GetGuestAddress();
  if (output && !guest.GetWritableSpan(output,sizeof(X_IO_STATUS_BLOCK)))
    return X_STATUS_ACCESS_VIOLATION;
  X_STATUS result = X_STATUS_INVALID_HANDLE;
  if (auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle)) {
    // Flush shares the same lock as writes, rename and truncate.
    std::lock_guard lock(file->file_lock);
    auto flushed = file->file->Flush();
    result = flushed ? X_STATUS_SUCCESS : ToXStatus(flushed.error());
  }

  if (io_status_block) {
    io_status_block->status = result;
    io_status_block->information = 0;
  }

  return result;
}

static X_STATUS LookupSymbolicLinkTarget(u32 attributes, std::string& path,
                                         std::string& resolved, bool translate_path = false) {
  if (!attributes) return X_STATUS_INVALID_PARAMETER;
  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const auto attrs=guest.Load<X_OBJECT_ATTRIBUTES>(attributes);
  if (!attrs) return X_STATUS_ACCESS_VIOLATION;
  if (const auto status=CheckedAnsiPath(attrs->name_ptr,path);
      status!=X_STATUS_SUCCESS) return status;
  if (!IsValidPath(path,PathUse::kExisting)) return X_STATUS_OBJECT_NAME_INVALID;
  auto& fs=*kernel::GetCurrentState().GetFileSystem();
  auto link=translate_path ? fs.TranslateLink(path) : fs.FindLink(path);
  if (!link && translate_path) {
    // Retail ObpTranslateSymbolicLink (8008AB08) walks the name from the root: links are
    // followed, and at the first object that is neither a directory nor a link (a device) the
    // rest of the name is appended. A name on a mounted device translates to itself.
    const auto canonical=string::utf8_canonicalize_guest_path(path);
    for (const auto& mount:fs.GetMounts()) {
      if (string::utf8_starts_with_case(canonical,mount.path) &&
          (canonical.size()==mount.path.size() || canonical[mount.path.size()]=='\\')) {
        link=canonical;
        break;
      }
    }
  }
  if (!link) return X_STATUS_OBJECT_NAME_NOT_FOUND;
  resolved=std::move(*link);
  return X_STATUS_SUCCESS;
}

u32 NtOpenSymbolicLinkObject_entry(MappedU32 handle_out,
                                   GuestPtrT<X_OBJECT_ATTRIBUTES> object_attrs) {
  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=handle_out.GetGuestAddress();
  const u32 attributes=object_attrs.GetGuestAddress();
  if (!attributes || !output) return X_STATUS_INVALID_PARAMETER;
  if (!guest.GetWritableSpan(output,sizeof(be_u32))) return X_STATUS_ACCESS_VIOLATION;
  std::string target_path,link_path;
  if (const auto status=LookupSymbolicLinkTarget(attributes,target_path,link_path);
      status!=X_STATUS_SUCCESS) return status;

  X_HANDLE handle = kXInvalidHandleValue;
  auto& table = kernel::GetCurrent().GetObjectTable();
  ObjectBlock block =
      table.AllocateObjectBlock(kSymbolicLinkObjectSize + static_cast<u32>(link_path.size()),
                                ObjectType::kSymbolicLink, ObjectBlockHeap::kSystem);
  if (!block.address) {
    return X_STATUS_NO_MEMORY;
  }
  auto added = table.Emplace<SymbolicLinkObject>(AddOptions{{}, block}, target_path, link_path);
  if (added) {
    handle = *added;
  }
  X_STATUS status = ToXStatus(added);
  if (XFAILED(status)) {
    return status;
  }

  if (!guest.Store(output,be_u32{handle})) {
    (void)table.Close(handle);
    return X_STATUS_ACCESS_VIOLATION;
  }

  return X_STATUS_SUCCESS;
}

static u32 CopySymbolicLinkTarget(u32 address, std::string_view target) {
  auto& guest=kernel::GetCurrent().GetGuestMemory();
  if (!address || !guest.GetWritableSpan(address,sizeof(X_ANSI_STRING)))
    return X_STATUS_ACCESS_VIOLATION;
  auto descriptor=guest.Load<X_ANSI_STRING>(address);
  if (!descriptor) return X_STATUS_ACCESS_VIOLATION;
  const size_t length=std::min(static_cast<size_t>(static_cast<u16>(descriptor->maximum_length)),
                               target.size());
  if (length) {
    const u32 buffer=descriptor->pointer;
    if (!buffer) return X_STATUS_ACCESS_VIOLATION;
    if (u64{buffer}<u64{address}+sizeof(X_ANSI_STRING) &&
        u64{address}<u64{buffer}+length) return X_STATUS_INVALID_PARAMETER;
    auto bytes=guest.GetWritableSpan(buffer,static_cast<u32>(length));
    if (!bytes) return X_STATUS_ACCESS_VIOLATION;
    std::memcpy(bytes->data(),target.data(),length);
  }
  descriptor->length=static_cast<u16>(length);
  if (!guest.Store(address,*descriptor)) return X_STATUS_ACCESS_VIOLATION;
  return X_STATUS_SUCCESS;
}

u32 NtQuerySymbolicLinkObject_entry(u32 handle, GuestPtrT<X_ANSI_STRING> target) {
  auto& table = kernel::GetCurrent().GetObjectTable();
  if (!table.Get(handle)) {
    return X_STATUS_INVALID_HANDLE;
  }
  auto symlink = table.Get<SymbolicLinkObject>(handle);
  if (!symlink) {
    return X_STATUS_OBJECT_TYPE_MISMATCH;
  }
  return CopySymbolicLinkTarget(target.GetGuestAddress(),symlink->target);
}

u32 ObTranslateSymbolicLink_entry(u32 attributes, u32 output) {
  // The original XAM caller at 8167FD34 passes object attributes and a
  // caller-owned ANSI_STRING, with no symbolic-link handle to close.
  std::string path,target;
  if (const auto status=LookupSymbolicLinkTarget(attributes,path,target,true);
      status!=X_STATUS_SUCCESS) return status;
  return CopySymbolicLinkTarget(output,target);
}

u32 FscGetCacheElementCount_entry([[maybe_unused]] u32 r3) {
  return 0;
}

/**
 * Ignores the element count, which is commonly 256.
 *
 * @param unk_0 Unused.
 * @param unk_1 Unused.
 * @return X_STATUS_SUCCESS.
 */
u32 FscSetCacheElementCount_entry([[maybe_unused]] u32 unk_0, [[maybe_unused]] u32 unk_1) {
  return X_STATUS_SUCCESS;
}

struct X_DISK_CACHE_GEOMETRY {
  be_u32 sector_count;
  be_u32 sector_size;
};
REX_STATIC_ASSERT_SIZE(X_DISK_CACHE_GEOMETRY, 8);

struct X_DISK_CACHE_PARTITION {
  be_u64 start_offset;
  be_u64 length;
};
REX_STATIC_ASSERT_SIZE(X_DISK_CACHE_PARTITION, 0x10);

/**
 * Answers only the disk geometry and partition requests of XMountUtilityDrive cache mounting, which
 * validates the returned values.
 *
 * @param handle The file handle.
 * @param event_handle The event to signal on completion, or 0.
 * @param apc_routine The APC routine to queue on completion.
 * @param io_status_block Guest address of the status block, or 0.
 * @param input_buffer Unused.
 * @param input_buffer_len Unused.
 * @param output_buffer Receives the geometry or partition data.
 * @param output_buffer_len The output buffer size in bytes.
 * @return The status.
 */
u32 NtDeviceIoControlFile_entry(u32 handle, u32 event_handle, u32 apc_routine, u32 apc_context,
                                u32 io_status_block, u32 io_control_code,
                                [[maybe_unused]] MappedVoid input_buffer,
                                [[maybe_unused]] u32 input_buffer_len, MappedVoid output_buffer,
                                u32 output_buffer_len) {
  const auto file = kernel::GetCurrent().GetObjectTable().Get(handle);
  if (!file) {
    return X_STATUS_INVALID_HANDLE;
  }
  if (file.GetType() != ObjectType::kFile) {
    return X_STATUS_OBJECT_TYPE_MISMATCH;
  }

  // An unavailable device endpoint is neither a disk nor an auth provider.
  // Never apply the utility-drive geometry success path to it.
  const auto endpoint_file=kernel::GetCurrent().GetObjectTable().Get<FileObject>(handle);
  if (!endpoint_file) return X_STATUS_INVALID_HANDLE;
  const auto device_info = endpoint_file->file->GetInfo();
  if (HasFlags(device_info.attributes, filesystem::FileAttributes::kDevice)) {
    // Retail 17559 queues 00474000 when the device-notification list is empty
    // (8015A320 -> 8015A1B0 -> 801593E8). A pending request has no output,
    // completion status, signal or APC until a notification is delivered.
    if (io_control_code == 0x00474000 &&
        device_info.absolute_path == R"(\Device\DeviceAuth)" &&
        !endpoint_file->is_synchronous && !event_handle && apc_routine) {
      if (input_buffer.GetGuestAddress() || input_buffer_len)
        return X_STATUS_INVALID_PARAMETER;
      if (output_buffer_len < sizeof(be_u32)) return X_STATUS_BUFFER_TOO_SMALL;
      auto* thread = KernelThread::GetCallingThread();
      if (!thread) return X_STATUS_INVALID_PARAMETER;
      auto& memory = kernel::GetCurrent().GetGuestMemory();
      const u32 output = output_buffer.GetGuestAddress();
      if (!output || !io_status_block || !memory.GetWritableSpan(output, sizeof(be_u32)) ||
          !memory.GetWritableSpan(io_status_block, sizeof(X_IO_STATUS_BLOCK)))
        return X_STATUS_ACCESS_VIOLATION;
      if (u64{output} < u64{io_status_block} + sizeof(X_IO_STATUS_BLOCK) &&
          u64{io_status_block} < u64{output} + sizeof(be_u32))
        return X_STATUS_INVALID_PARAMETER;
      {
        std::lock_guard lock(endpoint_file->file_lock);
        auto& pending = endpoint_file->pending_device_notifications;
        for (const auto& request : pending) {
          if (request.io_status_block == io_status_block) return X_STATUS_INVALID_PARAMETER;
        }
        // Bound allocations per open. The file owns the queue and retires it
        // at destruction. The offline endpoint has no notification producer.
        if (pending.size() >= 64) return X_STATUS_INSUFFICIENT_RESOURCES;
        pending.push_back({io_status_block, output, apc_routine, apc_context, thread->GetThreadID()});
      }
      REXKRNL_DEBUG("METRO_OFFLINE_DEVICE pending_ioctl=00474000");
      return X_STATUS_PENDING;
    }
    REXKRNL_WARN("METRO_OFFLINE_DEVICE unsupported_ioctl={:08X} input_bytes={} output_bytes={}",
                 io_control_code,input_buffer_len,output_buffer_len);
    return X_STATUS_NOT_SUPPORTED;
  }
  // Preserve the established utility-drive geometry contract. Other
  // hosted files do not expose a physical device control provider.
  constexpr u32 cache_size = 0xFF000;
  constexpr u32 kGeometry = 0x70000;
  constexpr u32 kPartition = 0x74004;
  if (io_control_code != kGeometry && io_control_code != kPartition) {
    // No physical command is forwarded, and no guest output or completion
    // is fabricated for a request that the hosted provider cannot perform.
    REXKRNL_WARN("METRO_IOCTL unsupported code=0x{:08X} input_bytes={} output_bytes={}",
                 io_control_code, input_buffer_len, output_buffer_len);
    return X_STATUS_NOT_SUPPORTED;
  }

  const u32 information = io_control_code == kGeometry
      ? sizeof(X_DISK_CACHE_GEOMETRY) : sizeof(X_DISK_CACHE_PARTITION);
  if (output_buffer_len < information) return X_STATUS_BUFFER_TOO_SMALL;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const u32 output_address = output_buffer.GetGuestAddress();
  if (!output_address || !memory.GetWritableSpan(output_address, information))
    return X_STATUS_ACCESS_VIOLATION;
  if (io_status_block) {
    if (!memory.GetWritableSpan(io_status_block, sizeof(X_IO_STATUS_BLOCK)))
      return X_STATUS_ACCESS_VIOLATION;
    if (u64{output_address} < u64{io_status_block} + sizeof(X_IO_STATUS_BLOCK) &&
        u64{io_status_block} < u64{output_address} + information)
      return X_STATUS_INVALID_PARAMETER;
  }
  auto event = kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle);
  if (event_handle && !event) return X_STATUS_INVALID_HANDLE;
  if ((apc_routine & ~3u) && !KernelThread::GetCallingThread())
    return X_STATUS_INVALID_PARAMETER;

  // Checked spans are resolved before mutation. Use a local, endian-aware
  // object rather than dereferencing an unvalidated mapped guest pointer.
  if (io_control_code == kGeometry) {
    X_DISK_CACHE_GEOMETRY geometry{};
    geometry.sector_count = cache_size / 512;
    geometry.sector_size = 512;
    if (!memory.Store(output_address, geometry)) return X_STATUS_ACCESS_VIOLATION;
  } else {
    X_DISK_CACHE_PARTITION partition{};
    partition.start_offset = 0;
    partition.length = cache_size;
    if (!memory.Store(output_address, partition)) return X_STATUS_ACCESS_VIOLATION;
  }
  if (io_status_block) {
    X_IO_STATUS_BLOCK status_block{};
    status_block.status = X_STATUS_SUCCESS;
    status_block.information = information;
    if (!memory.Store(io_status_block, status_block)) return X_STATUS_ACCESS_VIOLATION;
  }
  if (event) event->Set();
  QueueCompletionAPC(apc_routine, apc_context, io_status_block, X_STATUS_SUCCESS);
  return X_STATUS_SUCCESS;
}

/**
 * Allocates a device structure for the XMountUtilityDrive XAM task, with a 0x1000 byte buffer
 * pointed to at offset 0x18.
 *
 * @param device_struct Unused.
 * @param r4 Unused.
 * @param r5 Unused.
 * @param r6 Unused.
 * @param r7 Unused.
 * @param out_struct Receives the guest address of the device structure.
 * @return X_STATUS_SUCCESS.
 */
// Compatibility allocation for the utility-drive caller. Original XAM
// writes a DWORD at device+0x24 and reads the extension at +0x18.
// This is storage only, not a registered STFS or hardware device.
namespace {
void ReleaseStfsDevice(u32 device);
}  // namespace

u32 IoCreateDevice_entry([[maybe_unused]] u32 driver, u32 extension_bytes,
                         [[maybe_unused]] u32 name, [[maybe_unused]] u32 type,
                         [[maybe_unused]] u32 exclusive, u32 out_struct) {
  auto& state = kernel::GetCurrentState();
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  if (!out_struct || !guest.GetWritableSpan(out_struct, sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;
  constexpr u32 kDeviceBytes = 0x28;
  constexpr u32 kLegacyExtensionBytes = 0x1000;
  constexpr u32 kMaximumExtensionBytes = 0x100000;
  if (extension_bytes > kMaximumExtensionBytes)
    return X_STATUS_INVALID_PARAMETER;
  const u32 bytes = extension_bytes > kLegacyExtensionBytes
                        ? extension_bytes : kLegacyExtensionBytes;
  std::lock_guard lock(state.metro_utility_device_mutex);
  auto device = guest.Allocate(kDeviceBytes, 16, GuestProtect::kReadWrite, GuestHeap::kSystem);
  if (!device) return X_STATUS_NO_MEMORY;
  auto extension = guest.Allocate(bytes, 16, GuestProtect::kReadWrite, GuestHeap::kSystem);
  if (!extension) {
    (void)guest.Free(*device);
    return X_STATUS_NO_MEMORY;
  }
  auto header = guest.GetWritableSpan(*device, kDeviceBytes);
  auto payload = guest.GetWritableSpan(*extension, bytes);
  if (!header || !payload) {
    (void)guest.Free(*extension);
    (void)guest.Free(*device);
    return X_STATUS_ACCESS_VIOLATION;
  }
  std::memset(header->data(), 0, header->size());
  std::memset(payload->data(), 0, payload->size());
  const auto inserted = state.metro_utility_devices.emplace(*device, *extension).second;
  if (!inserted || !guest.Store(*device + 0x18, be_u32{*extension}) ||
      !guest.Store(out_struct, be_u32{*device})) {
    if (inserted) state.metro_utility_devices.erase(*device);
    (void)guest.Free(*extension);
    (void)guest.Free(*device);
    return X_STATUS_ACCESS_VIOLATION;
  }
  return X_STATUS_SUCCESS;
}

void IoDeleteDevice_entry(u32 device) {
  ReleaseStfsDevice(device);
  auto& state = kernel::GetCurrentState();
  std::lock_guard lock(state.metro_utility_device_mutex);
  const auto it = state.metro_utility_devices.find(device);
  if (it == state.metro_utility_devices.end()) return;
  // Do not trust the guest-writable extension pointer when freeing.
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  (void)guest.Free(it->second);
  (void)guest.Free(it->first);
  state.metro_utility_devices.erase(it);
}

u32 IoDismountVolumeByFileHandle_entry(u32 handle) {
  const auto file = kernel::GetCurrent().GetObjectTable().Get(handle);
  if (!file) return X_STATUS_INVALID_HANDLE;
  if (file.GetType() != ObjectType::kFile) return X_STATUS_OBJECT_TYPE_MISMATCH;
  // The host-backed mount is not a console volume object. The SDK does not
  // yet track exclusive volume ownership or dismount/reopen transitions.
  REXKRNL_WARN("METRO_DISMOUNT unsupported file handle={:#x}", handle);
  return X_STATUS_NOT_SUPPORTED;
}

u32 IoDismountVolumeByName_entry(GuestPtrT<X_ANSI_STRING> name) {
  std::string path;
  if (const auto status = CheckedAnsiPath(name.GetGuestAddress(), path);
      status != X_STATUS_SUCCESS) return status;
  if (!IsValidPath(path, PathUse::kExisting)) return X_STATUS_OBJECT_NAME_INVALID;
  // Do not unmount the host's active resource tree or pretend it happened.
  auto volume = kernel::GetCurrentState().GetFileSystem()->GetVolume(path);
  if (!volume) return ToXStatus(volume.error());
  REXKRNL_WARN("METRO_DISMOUNT unsupported volume={}", path);
  return X_STATUS_NOT_SUPPORTED;
}

u32 IoSynchronousDeviceIoControlRequest_entry(u32 ioctl, [[maybe_unused]] MappedVoid device_object,
                                              [[maybe_unused]] MappedVoid input_buffer,
                                              [[maybe_unused]] u32 input_length,
                                              [[maybe_unused]] MappedVoid output_buffer,
                                              [[maybe_unused]] u32 output_length,
                                              [[maybe_unused]] MappedU32 returned_length,
                                              [[maybe_unused]] u32 unk) {
  // A hosted file or dispatcher object is not an optical device provider.
  // Do not signal success or populate unspecified response data.
  REXKRNL_TRACE("Hosted device control without provider: {:#x}", ioctl);
  if (!device_object.GetGuestAddress() ||
      !kernel::GetCurrent().GetObjectTable().GetByAddress(device_object.GetGuestAddress()))
    return X_STATUS_INVALID_HANDLE;
  return X_STATUS_NOT_SUPPORTED;
}

namespace {

// The package file a volume lives in, reached through the file object of the handle XAM passed.
// The device keeps the object referenced until dismount; XAM closes its handle only after that
// (81680FC0), as the retail driver keeps using the handle (extension +0x28) until then.
class PackageFileBacking final : public filesystem::STFSBacking {
 public:
  explicit PackageFileBacking(Pinned<FileObject> file) : file_(std::move(file)) {}

  Result<void> ReadAt(u64 offset, std::span<u8> buffer) override {
    std::lock_guard lock(file_->file_lock);
    while (!buffer.empty()) {
      REX_TRY(const size_t count, file_->file->Read(buffer, offset));
      if (!count) return Err(filesystem::BuildError(filesystem::FileSystemError::kEndOfFile,
                                                    "STFS read past the package end"));
      buffer = buffer.subspan(count);
      offset += count;
    }
    return Ok();
  }
  Result<void> WriteAt(u64 offset, std::span<const u8> buffer) override {
    std::lock_guard lock(file_->file_lock);
    while (!buffer.empty()) {
      REX_TRY(const size_t count, file_->file->Write(buffer, offset));
      if (!count) return Err(filesystem::BuildError(filesystem::FileSystemError::kIO,
                                                    "STFS package write made no progress"));
      buffer = buffer.subspan(count);
      offset += count;
    }
    return Ok();
  }
  Result<u64> GetSize() override {
    std::lock_guard lock(file_->file_lock);
    file_->file->Refresh();
    return file_->file->GetInfo().size;
  }
  Result<void> Flush() override {
    std::lock_guard lock(file_->file_lock);
    return file_->file->Flush();
  }

 private:
  Pinned<FileObject> file_;
};

// Request layout (docs/stfs-driver.md, retail 800B04C8).
constexpr u32 kStfsRequestBytes = 0x58;
constexpr u32 kStfsMinimumCacheEntries = 5;
constexpr u32 kStfsExtensionBytes = 0xC8;  // Driver state before the cache entries.

std::shared_ptr<filesystem::ISTFSVolume> FindStfsVolume(u32 device) {
  auto& state = kernel::GetCurrentState();
  std::lock_guard lock(state.metro_utility_device_mutex);
  const auto it = state.stfs_devices.find(device);
  return it == state.stfs_devices.end() ? nullptr : it->second.volume;
}

// Unmounts the volume of a device; its open files fail from now on.
void ReleaseStfsDevice(u32 device) {
  auto& state = kernel::GetCurrentState();
  TitleState::StfsDevice released;
  {
    std::lock_guard lock(state.metro_utility_device_mutex);
    const auto it = state.stfs_devices.find(device);
    if (it == state.stfs_devices.end()) return;
    released = std::move(it->second);
    state.stfs_devices.erase(it);
  }
  if (auto unmounted = state.GetFileSystem()->Unmount(released.name); !unmounted)
    REXKRNL_WARN("METRO_STFS device {:08X} unmount of {} failed: {}", device, released.name,
                 unmounted.error().message);
}

}  // namespace

u32 StfsCreateDevice_entry(u32 request, u32 request_bytes) {
  if (!request || request_bytes != kStfsRequestBytes) return X_STATUS_INVALID_PARAMETER;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const auto input = memory.GetReadOnlySpan(request, request_bytes);
  if (!input || !memory.GetWritableSpan(request, request_bytes))
    return X_STATUS_ACCESS_VIOLATION;
  const auto* raw = reinterpret_cast<const u8*>(input->data());
  const u32 cache_entries = raw[0x50];
  if (cache_entries < kStfsMinimumCacheEntries) return X_STATUS_INVALID_PARAMETER;

  const u32 handle = memory::load_and_swap<u32>(raw + 0x18);
  auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(handle);
  if (!file) return X_STATUS_INVALID_HANDLE;
  std::string name;
  if (const auto status = CheckedAnsiPath(request, name); status != X_STATUS_SUCCESS)
    return status;

  filesystem::STFSVolumeOptions options;
  options.header_size = memory::load_and_swap<u64>(raw + 0x08);
  std::memcpy(&options.descriptor, raw + 0x1C, sizeof(options.descriptor));
  options.read_only = (raw[0x1C + 2] & 1) != 0;
  const u64 blocks = memory::load_and_swap<u64>(raw + 0x10) >> 12;
  options.block_limit = blocks > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<u32>(blocks);
  if (!options.block_limit) return X_STATUS_INVALID_PARAMETER;

  // The device: retail IoCreateDevice(driver 8004325C, 0xC8 + 8 x cache + private, name, 0x3D),
  // whose object lands in the request's output field.
  const u32 private_bytes = memory::load_and_swap<u32>(raw + 0x44);
  const u64 extension_bytes = u64{kStfsExtensionBytes} + 8ull * cache_entries + private_bytes;
  if (extension_bytes > 0x100000) return X_STATUS_INVALID_PARAMETER;
  if (const auto status = IoCreateDevice_entry(0, static_cast<u32>(extension_bytes), request,
                                               0x3D, 0, request + 0x48);
      status != X_STATUS_SUCCESS)
    return status;
  const u32 device = memory.Load<be_u32>(request + 0x48).value_or(be_u32{0});
  const u32 extension = memory.Load<be_u32>(device + 0x18).value_or(be_u32{0});

  auto mounted = kernel::GetCurrentState().GetFileSystem()->MountStfsVolume(
      name, std::make_shared<PackageFileBacking>(std::move(file)), options);
  if (!mounted) {
    REXKRNL_WARN("METRO_STFS create name={} failed: {}", name, mounted.error().message);
    IoDeleteDevice_entry(device);
    (void)memory.Store(request + 0x48, be_u32{0});
    return ToXStatus(mounted.error(), X_STATUS_NOT_SUPPORTED);
  }
  {
    auto& state = kernel::GetCurrentState();
    std::lock_guard lock(state.metro_utility_device_mutex);
    state.stfs_devices[device] = {name, std::move(*mounted)};
  }
  // Retail fields XAM may read back: the backing handle, request +0x40 and flag +0x53.
  (void)memory.Store(extension + 0x28, be_u32{handle});
  (void)memory.Store(extension + 0x34, be_u32{memory::load_and_swap<u32>(raw + 0x40)});
  (void)memory.Store(extension + 0x77, u8{raw[0x53]});
  // XAM's private area follows the driver state and the cache entries (retail 800B0854).
  (void)memory.Store(request + 0x4C,
                     be_u32{extension + kStfsExtensionBytes + 8 * cache_entries});
  REXKRNL_INFO("METRO_STFS create name={} device={:08X} data={:#x} blocks={} read_only={}", name, device,
               options.header_size, options.block_limit, options.read_only);
  return X_STATUS_SUCCESS;
}

namespace {
X_STATUS StfsControl(u32 device_object, u32 command, u32 argument);
}  // namespace

u32 StfsControlDevice_entry(u32 device_object, u32 command, u32 argument) {
  const X_STATUS status = StfsControl(device_object, command, argument);
  REXKRNL_INFO("METRO_STFS control device={:08X} command={} status={:08X}", device_object, command,
               status);
  return status;
}

namespace {
X_STATUS StfsControl(u32 device_object, u32 command, u32 argument) {
  if (command > 5) return X_STATUS_INVALID_DEVICE_REQUEST;
  auto volume = FindStfsVolume(device_object);
  if (!volume) return X_STATUS_INVALID_PARAMETER;
  switch (command) {
    case 0:  // Lock and unlock (80088FA0, 800890F8) bracket XAM's commit sequence. Each host
    case 1:  // volume operation is atomic under the mount's mutex, so the bracket adds nothing.
    case 5:
      return X_STATUS_SUCCESS;
    case 2:
      if (auto committed = volume->Commit(); !committed)
        return ToXStatus(committed.error(), X_STATUS_UNSUCCESSFUL);
      return X_STATUS_SUCCESS;
    case 3: {
      const auto descriptor = volume->GetDescriptor();
      auto out = kernel::GetCurrent().GetGuestMemory().GetWritableSpan(argument, sizeof(descriptor));
      if (!out) return X_STATUS_ACCESS_VIOLATION;
      std::memcpy(out->data(), &descriptor, sizeof(descriptor));
      return X_STATUS_SUCCESS;
    }
    case 4:  // XAM wrote the descriptor into the header (81680F64).
      volume->Acknowledge();
      return X_STATUS_SUCCESS;
  }
  return X_STATUS_INVALID_DEVICE_REQUEST;
}
}  // namespace

u32 IoDismountVolume_entry(u32 device) {
  if (!FindStfsVolume(device)) {
    REXKRNL_WARN("IoDismountVolume of a device without a hosted volume {:08X}", device);
    return X_STATUS_NOT_SUPPORTED;
  }
  ReleaseStfsDevice(device);
  REXKRNL_INFO("METRO_STFS dismount device={:08X}", device);
  return X_STATUS_SUCCESS;
}

}  // namespace rex::kernel::xboxkrnl

REX_HOOK_RAW(__imp__NtCreateFile) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::NtCreateFile_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=NtCreateFile lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_HOOK_RAW(__imp__NtOpenFile) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::NtOpenFile_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=NtOpenFile lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_EXPORT(__imp__NtReadFile, rex::kernel::xboxkrnl::NtReadFile_entry)
REX_EXPORT(__imp__NtReadFileScatter, rex::kernel::xboxkrnl::NtReadFileScatter_entry)
REX_EXPORT(__imp__NtWriteFile, rex::kernel::xboxkrnl::NtWriteFile_entry)
REX_EXPORT(__imp__NtCreateIoCompletion, rex::kernel::xboxkrnl::NtCreateIoCompletion_entry)
REX_EXPORT(__imp__NtSetIoCompletion, rex::kernel::xboxkrnl::NtSetIoCompletion_entry)
REX_EXPORT(__imp__NtRemoveIoCompletion, rex::kernel::xboxkrnl::NtRemoveIoCompletion_entry)
REX_HOOK_RAW(__imp__NtQueryFullAttributesFile) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::NtQueryFullAttributesFile_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=NtQueryFullAttributesFile lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_EXPORT(__imp__NtQueryDirectoryFile, rex::kernel::xboxkrnl::NtQueryDirectoryFile_entry)
REX_EXPORT(__imp__NtFlushBuffersFile, rex::kernel::xboxkrnl::NtFlushBuffersFile_entry)
REX_EXPORT(__imp__NtOpenSymbolicLinkObject, rex::kernel::xboxkrnl::NtOpenSymbolicLinkObject_entry)
REX_EXPORT(__imp__NtQuerySymbolicLinkObject, rex::kernel::xboxkrnl::NtQuerySymbolicLinkObject_entry)
REX_EXPORT(__imp__ObTranslateSymbolicLink, rex::kernel::xboxkrnl::ObTranslateSymbolicLink_entry)
REX_EXPORT(__imp__FscGetCacheElementCount, rex::kernel::xboxkrnl::FscGetCacheElementCount_entry)
REX_EXPORT(__imp__FscSetCacheElementCount, rex::kernel::xboxkrnl::FscSetCacheElementCount_entry)
REX_EXPORT(__imp__NtDeviceIoControlFile, rex::kernel::xboxkrnl::NtDeviceIoControlFile_entry)
REX_EXPORT(__imp__IoCreateDevice, rex::kernel::xboxkrnl::IoCreateDevice_entry)
REX_EXPORT(__imp__IoDismountVolumeByFileHandle,
           rex::kernel::xboxkrnl::IoDismountVolumeByFileHandle_entry)
REX_HOOK_RAW(__imp__IoDismountVolumeByName) {
  const auto lr=static_cast<::rex::u32>(ctx.lr);
  const auto r3=ctx.r3.u32, r4=ctx.r4.u32, r5=ctx.r5.u32, r6=ctx.r6.u32, r7=ctx.r7.u32;
  ::rex::ppc::GuestToHostThunk<rex::kernel::xboxkrnl::IoDismountVolumeByName_entry>(ctx,base);
  if ((lr>=0x815F0000u && lr<0x81C00000u) ||
      (lr>=0x92000000u && lr<0x93028000u)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if (n<=8 || (n & (n-1))==0)
      REXCPU_WARN("METRO_CONTRACT name=IoDismountVolumeByName lr=0x{:08X} args={:08X},{:08X},{:08X},{:08X},{:08X} result=0x{:08X} count={}",
                  lr,r3,r4,r5,r6,r7,ctx.r3.u32,n);
  }
}
REX_EXPORT(__imp__IoSynchronousDeviceIoControlRequest,
           rex::kernel::xboxkrnl::IoSynchronousDeviceIoControlRequest_entry)
REX_EXPORT(__imp__StfsCreateDevice, rex::kernel::xboxkrnl::StfsCreateDevice_entry)
REX_EXPORT(__imp__StfsControlDevice, rex::kernel::xboxkrnl::StfsControlDevice_entry)

REX_EXPORT_STUB(__imp__IoAcquireDeviceObjectLock);
REX_EXPORT_STUB(__imp__IoAllocateIrp);
REX_EXPORT_STUB(__imp__IoBuildAsynchronousFsdRequest);
REX_EXPORT_STUB(__imp__IoBuildDeviceIoControlRequest);
REX_EXPORT_STUB(__imp__IoBuildSynchronousFsdRequest);
REX_EXPORT_STUB(__imp__IoCallDriver);
REX_EXPORT_STUB(__imp__IoCheckShareAccess);
REX_EXPORT_STUB(__imp__IoCompleteRequest);
REX_EXPORT_STUB(__imp__IoCreateFile);
REX_EXPORT(__imp__IoDeleteDevice, rex::kernel::xboxkrnl::IoDeleteDevice_entry)
REX_EXPORT(__imp__IoDismountVolume, rex::kernel::xboxkrnl::IoDismountVolume_entry)
REX_EXPORT_STUB(__imp__IoFreeIrp);
REX_EXPORT_STUB(__imp__IoInitializeIrp);
REX_EXPORT_STUB(__imp__IoInvalidDeviceRequest);
REX_EXPORT_STUB(__imp__IoQueueThreadIrp);
REX_EXPORT_STUB(__imp__IoReleaseDeviceObjectLock);
REX_EXPORT_STUB(__imp__IoRemoveShareAccess);
REX_EXPORT_STUB(__imp__IoSetIoCompletion);
REX_EXPORT_STUB(__imp__IoSetShareAccess);
REX_EXPORT_STUB(__imp__IoStartNextPacket);
REX_EXPORT_STUB(__imp__IoStartNextPacketByKey);
REX_EXPORT_STUB(__imp__IoStartPacket);
REX_EXPORT_STUB(__imp__IoSynchronousFsdRequest);
REX_EXPORT_STUB(__imp__NtDeleteFile);
REX_EXPORT_STUB(__imp__NtSetSystemTime);
REX_EXPORT_STUB(__imp__NtWriteFileGather);
REX_EXPORT_STUB(__imp__IoAcquireCancelSpinLock);
REX_EXPORT_STUB(__imp__IoReleaseCancelSpinLock);
REX_EXPORT_STUB(__imp__NtCancelIoFile);
REX_EXPORT_STUB(__imp__NtCancelIoFileEx);
REX_EXPORT_STUB(__imp__SvodCreateDevice);

REX_EXPORT_STUB(__imp__SataCdRomRecordReset);
