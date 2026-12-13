/**
 * @file        kernel/xboxkrnl/ldi_stream.cpp
 * @brief       The LZX stream behind the kernel's LDI decompression exports.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "kernel/xboxkrnl/ldi_stream.h"

#include <algorithm>
#include <bit>
#include <climits>
#include <cstdlib>
#include <cstring>

#include <lzx.h>
#include <mspack.h>

namespace rex::kernel::xboxkrnl {

namespace {

/** A memory buffer libmspack reads from or writes to. */
struct MemoryFile {
  u8* buffer;
  off_t size;
  off_t offset;
};

int ReadMemory(mspack_file* handle, void* buffer, int bytes) {
  auto* file = reinterpret_cast<MemoryFile*>(handle);
  const off_t total = std::min(static_cast<off_t>(bytes), file->size - file->offset);
  std::memcpy(buffer, file->buffer + file->offset, static_cast<size_t>(total));
  file->offset += total;
  return static_cast<int>(total);
}

int WriteMemory(mspack_file* handle, void* buffer, int bytes) {
  auto* file = reinterpret_cast<MemoryFile*>(handle);
  const off_t total = std::min(static_cast<off_t>(bytes), file->size - file->offset);
  std::memcpy(file->buffer + file->offset, buffer, static_cast<size_t>(total));
  file->offset += total;
  return static_cast<int>(total);
}

void* Allocate(mspack_system*, size_t bytes) {
  return std::calloc(bytes, 1);
}

void Free(void* pointer) {
  std::free(pointer);
}

void Copy(void* source, void* destination, size_t bytes) {
  std::memcpy(destination, source, bytes);
}

}  // namespace

bool LdiStream::valid() const {
  return std::has_single_bit(window_size_) && window_size_ >= (1u << 15) &&
         window_size_ <= (1u << 21);
}

int LdiStream::Decompress(std::span<const u8> block, std::span<u8> output) {
  if (!valid()) {
    return MSPACK_ERR_ARGS;
  }
  std::vector<u8> input = input_;
  input.insert(input.end(), block.begin(), block.end());
  const size_t total = output_size_ + output.size();
  if (input.size() >= INT_MAX || total >= INT_MAX) {
    return MSPACK_ERR_ARGS;
  }
  std::vector<u8> decoded(total);

  mspack_system system{};
  system.read = ReadMemory;
  system.write = WriteMemory;
  system.alloc = Allocate;
  system.free = Free;
  system.copy = Copy;
  MemoryFile source{input.data(), static_cast<off_t>(input.size()), 0};
  MemoryFile destination{decoded.data(), static_cast<off_t>(decoded.size()), 0};
  lzxd_stream* lzxd = lzxd_init(&system, reinterpret_cast<mspack_file*>(&source),
                                reinterpret_cast<mspack_file*>(&destination),
                                std::countr_zero(window_size_), 0, 0x8000,
                                static_cast<off_t>(total), 0);
  if (!lzxd) {
    return MSPACK_ERR_NOMEMORY;
  }
  const int result = lzxd_decompress(lzxd, static_cast<off_t>(total));
  lzxd_free(lzxd);
  if (result != MSPACK_ERR_OK) {
    return result;
  }
  std::memcpy(output.data(), decoded.data() + output_size_, output.size());
  input_ = std::move(input);
  output_size_ = total;
  return MSPACK_ERR_OK;
}

void LdiStream::Reset() {
  input_.clear();
  output_size_ = 0;
}

}  // namespace rex::kernel::xboxkrnl
