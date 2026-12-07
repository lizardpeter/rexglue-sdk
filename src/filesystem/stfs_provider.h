/**
 * @file        filesystem/stfs_provider.h
 * @brief       Mount of a writable STFS volume
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <memory>
#include <string>

#include <rex/filesystem/stfs_volume.h>

#include "filesystem/provider.h"
#include "filesystem/stfs_volume.h"

namespace rex::filesystem {

/**
 * Serves the files of an STFSVolume. Every change goes to the volume's working state, which the
 * kernel commits or discards through ISTFSVolume, as retail StfsControlDevice does.
 */
class STFSVolumeProvider final : public Provider, public ISTFSVolume {
  struct Key {};

 public:
  STFSVolumeProvider(Key, MountEntry entry, std::unique_ptr<detail::STFSVolume> volume);

  /**
   * Opens the volume in a package file and builds the tree.
   *
   * @param entry The mount; kWritable is set unless the volume is the read-only format.
   */
  [[nodiscard]] static Result<std::shared_ptr<STFSVolumeProvider>> Create(
      std::string path, std::shared_ptr<STFSBacking> backing, const STFSVolumeOptions& options);

  [[nodiscard]] VolumeStat GetVolume() const override;

  [[nodiscard]] Result<void> Commit() override;
  [[nodiscard]] Result<void> Discard() override;
  [[nodiscard]] STFSVolumeDescriptor GetDescriptor() const override;

  /** The volume; callers hold the provider mutex. */
  [[nodiscard]] detail::STFSVolume& GetVolumeState() const { return *volume_; }

  /** Counts tree rebuilds; a node from an older tree no longer names a volume entry. */
  [[nodiscard]] u64 GetGeneration() const { return generation_; }

 private:
  void Build();

  std::unique_ptr<detail::STFSVolume> volume_;
  u64 generation_ = 0;
};

}  // namespace rex::filesystem
