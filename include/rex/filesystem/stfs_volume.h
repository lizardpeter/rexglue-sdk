/**
 * @file        filesystem/stfs_volume.h
 * @brief       A writable STFS volume mounted over a package file
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 *
 * @remarks     The volume the retail 17559 kernel's StfsCreateDevice creates inside a package
 *              and StfsControlDevice commits, discards and describes.
 */

#pragma once

#include <span>

#include <rex/filesystem/stfs.h>
#include <rex/result.h>
#include <rex/types.h>

namespace rex::filesystem {

/** Random access to the package file holding a volume. */
class STFSBacking {
 public:
  virtual ~STFSBacking() = default;
  /** Reads exactly buffer.size() bytes; reading past the end is an error. */
  [[nodiscard]] virtual Result<void> ReadAt(u64 offset, std::span<u8> buffer) = 0;
  /** Writes buffer at offset, extending the file when needed. */
  [[nodiscard]] virtual Result<void> WriteAt(u64 offset, std::span<const u8> buffer) = 0;
  [[nodiscard]] virtual Result<u64> GetSize() = 0;
  [[nodiscard]] virtual Result<void> Flush() = 0;
};

/** How a volume is laid out in its package. */
struct STFSVolumeOptions {
  u64 header_size = 0;              /**< Package header size; data blocks start after it. */
  STFSVolumeDescriptor descriptor{}; /**< All zero for a package being created. */
  bool read_only = false;           /**< Read-only format: one copy of each hash table. */
  u32 block_limit = 0;              /**< Most blocks the volume may grow to, 0 for no limit. */
};

/** Transaction control of a mounted volume, as StfsControlDevice commands 2 to 4 use it. */
class ISTFSVolume {
 public:
  virtual ~ISTFSVolume() = default;
  /** Writes every change and makes it the committed state. */
  [[nodiscard]] virtual Result<void> Commit() = 0;
  /**
   * Records that the package header now holds the committed descriptor (command 4); the
   * previous state's blocks become reusable.
   */
  virtual void Acknowledge() = 0;
  /** The descriptor of the committed state. */
  [[nodiscard]] virtual STFSVolumeDescriptor GetDescriptor() const = 0;
};

}  // namespace rex::filesystem
