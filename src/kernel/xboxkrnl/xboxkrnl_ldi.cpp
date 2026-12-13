/**
 * @file        kernel/xboxkrnl/xboxkrnl_ldi.cpp
 * @brief       LDICreateDecompression, LDIDecompress, LDIResetDecompression and
 *              LDIDestroyDecompression: the kernel's block-at-a-time LZX decompression.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include <map>
#include <memory>
#include <mutex>
#include <span>

#include <rex/memory/mapped_ptr.h>
#include <rex/ppc/hook.h>
#include <rex/types.h>

#include "kernel/xboxkrnl/ldi_stream.h"

namespace rex::kernel::xboxkrnl {

namespace {

// The LDI result codes.
constexpr u32 kLdiSuccess = 0;
constexpr u32 kLdiNoMemory = static_cast<u32>(-1);
constexpr u32 kLdiBadParameters = static_cast<u32>(-2);
constexpr u32 kLdiFailed = static_cast<u32>(-4);
constexpr u32 kLdiConfiguration = static_cast<u32>(-5);

// An LZX frame is 32 KB, and a block of compressed data is at most a frame and its overhead.
constexpr u32 kLdiBlockMax = 0x8000;
constexpr u32 kLdiSourceBufferMin = kLdiBlockMax + 6144;

struct LdiContexts {
  std::mutex mutex;
  u32 next_handle = 1;
  std::map<u32, std::unique_ptr<LdiStream>> streams;
};

LdiContexts& Contexts() {
  static LdiContexts contexts;
  return contexts;
}

}  // namespace

/**
 * Opens a decompression context.
 *
 * @param block_max_ptr In: the largest block the caller decompresses at once; out: the largest
 * the context accepts.
 * @param configuration_ptr The LZXDECOMPRESS configuration: the window size, then the CPU type.
 * @param scratch_ptr The caller's working memory; the host decoder keeps its own.
 * @param source_min_ptr Receives the smallest source buffer a block needs.
 * @param handle_ptr Receives the context handle.
 */
u32 LDICreateDecompression_entry(MappedU32 block_max_ptr, MappedU32 configuration_ptr,
                                 [[maybe_unused]] u32 alloc_function,
                                 [[maybe_unused]] u32 free_function,
                                 [[maybe_unused]] u32 scratch_ptr, MappedU32 source_min_ptr,
                                 MappedU32 handle_ptr) {
  if (!block_max_ptr || !configuration_ptr || !handle_ptr) {
    return kLdiBadParameters;
  }
  if (*block_max_ptr == 0 || *block_max_ptr > kLdiBlockMax) {
    *block_max_ptr = kLdiBlockMax;
  }
  auto stream = std::make_unique<LdiStream>(static_cast<u32>(*configuration_ptr));
  if (!stream->valid()) {
    return kLdiConfiguration;
  }
  if (source_min_ptr) {
    *source_min_ptr = kLdiSourceBufferMin;
  }
  auto& contexts = Contexts();
  std::lock_guard lock(contexts.mutex);
  const u32 handle = contexts.next_handle++;
  contexts.streams.emplace(handle, std::move(stream));
  *handle_ptr = handle;
  return kLdiSuccess;
}

/**
 * Decompresses the next block of the stream.
 *
 * @param size_ptr In: the block's decompressed size; out: the bytes written to the destination.
 */
u32 LDIDecompress_entry(u32 handle, MappedVoid source, u32 source_size, MappedVoid destination,
                        MappedU32 size_ptr) {
  if (!source || !destination || !size_ptr || *size_ptr == 0 || *size_ptr > kLdiBlockMax) {
    return kLdiBadParameters;
  }
  auto& contexts = Contexts();
  std::lock_guard lock(contexts.mutex);
  const auto stream = contexts.streams.find(handle);
  if (stream == contexts.streams.end()) {
    return kLdiBadParameters;
  }
  const u32 size = *size_ptr;
  const int result = stream->second->Decompress(
      std::span<const u8>(static_cast<const u8*>(source.GetHostPtr()), source_size),
      std::span<u8>(static_cast<u8*>(destination.GetHostPtr()), size));
  if (result != 0) {
    return result == 2 ? kLdiNoMemory : kLdiFailed;
  }
  *size_ptr = size;
  return kLdiSuccess;
}

/** Starts the context's stream over, as at the beginning of a new resource. */
u32 LDIResetDecompression_entry(u32 handle) {
  auto& contexts = Contexts();
  std::lock_guard lock(contexts.mutex);
  const auto stream = contexts.streams.find(handle);
  if (stream == contexts.streams.end()) {
    return kLdiBadParameters;
  }
  stream->second->Reset();
  return kLdiSuccess;
}

/** Closes a decompression context. */
u32 LDIDestroyDecompression_entry(u32 handle) {
  auto& contexts = Contexts();
  std::lock_guard lock(contexts.mutex);
  return contexts.streams.erase(handle) ? kLdiSuccess : kLdiBadParameters;
}

}  // namespace rex::kernel::xboxkrnl

REX_EXPORT(__imp__LDICreateDecompression, rex::kernel::xboxkrnl::LDICreateDecompression_entry)
REX_EXPORT(__imp__LDIDecompress, rex::kernel::xboxkrnl::LDIDecompress_entry)
REX_EXPORT(__imp__LDIResetDecompression, rex::kernel::xboxkrnl::LDIResetDecompression_entry)
REX_EXPORT(__imp__LDIDestroyDecompression, rex::kernel::xboxkrnl::LDIDestroyDecompression_entry)
