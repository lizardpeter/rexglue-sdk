/**
 * @file        kernel/xboxkrnl/ldi_stream.h
 * @brief       The LZX stream behind the kernel's LDI decompression exports.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <span>
#include <vector>

#include <rex/types.h>

namespace rex::kernel::xboxkrnl {

/**
 * One LDI decompression context: an LZX stream that a caller feeds one block at a time.
 *
 * Each block is the next part of one continuous LZX bitstream and decodes to the next frame of
 * output, and the window, Huffman tables and repeat offsets carry from block to block until a
 * reset. libmspack's decoder reads past the end of a frame to realign the bitstream, so it cannot
 * stop between blocks while the next block has not arrived yet. The stream therefore keeps the
 * blocks it has been given and decodes them again from the start for each new block; LDI callers
 * decompress small resources, so the repeated work stays small.
 */
class LdiStream {
 public:
  /** @param window_size The LZX window in bytes, a power of 2 from 32 KB to 2 MB. */
  explicit LdiStream(u32 window_size) : window_size_(window_size) {}

  /** @return Whether the window size is one LZX supports. */
  bool valid() const;

  /**
   * Decodes the next block.
   *
   * @param block The block's compressed bytes.
   * @param output Receives exactly output.size() bytes, the block's decompressed data.
   * @return 0 on success, otherwise the libmspack error code. A failed block leaves the stream
   * as it was.
   */
  int Decompress(std::span<const u8> block, std::span<u8> output);

  /** Starts a new stream: the next block is decoded with an empty window. */
  void Reset();

 private:
  u32 window_size_;
  std::vector<u8> input_;
  size_t output_size_ = 0;
};

}  // namespace rex::kernel::xboxkrnl
