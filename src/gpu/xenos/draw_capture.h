/**
 * @file        gpu/xenos/draw_capture.h
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 *
 * @remarks     Scene capture diagnostic: records what each guest draw submits so the scene can be
 *              rebuilt offline (x360-decomp tools/scene_capture). Off unless
 *              X360_DRAW_CAPTURE_DIR is set; it only reads guest state.
 */

#pragma once

#include <cstdio>
#include <filesystem>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <rex/types.h>
#include <rex/xenos/register.h>
#include <rex/xenos/state.h>

#include "gpu/xenos/physical_memory.h"

namespace rex::gpu {

class Shader;
class ShaderInterpreter;

/**
 * Writes, for each captured guest draw:
 * - draws.jsonl: one line per draw with the primitive, shaders, vertex and index ranges,
 *   vertex fetch buffers and texture fetches, and one line per presented frame;
 * - regs.bin: the registers that changed since the previous captured draw, as (index, value)
 *   pairs, so any draw's full register state can be replayed;
 * - verts.bin: the vertex shader's exports for every vertex the draw references, run on the CPU
 *   with the SDK's shader interpreter: position, 16 interpolators and the misc export, as 18
 *   float4 per vertex;
 * - idx.bin: the draw's vertex indices as u32 after reset index removal, indexing verts.bin;
 * - vtx.bin: for each verts.bin vertex, the guest vertex index it was run for, as u32, so
 *   the vertex buffers can be read for the same vertices;
 * - blobs/: guest memory referenced by the draw (vertex buffers, texture levels), deduplicated
 *   by content hash;
 * - shaders/: guest shader microcode and its disassembly.
 */
class DrawCapture {
 public:
  DrawCapture(const xenos::RegisterFile& register_file, IPhysicalMemory& memory);
  ~DrawCapture();

  /** True when capture is configured, whether or not the current frame is captured. */
  bool IsEnabled() const { return enabled_; }

  /** Records a draw after the backend issued it. Ignored outside the captured frames. */
  void OnDraw(xenos::PrimitiveType prim_type, u32 index_count, bool indexed, u32 index_base,
              xenos::IndexFormat index_format, xenos::Endian index_endian, Shader* vertex_shader,
              Shader* pixel_shader);

  /** Records a resolve (EDRAM copy) after the backend issued it. */
  void OnCopy();

  /** Ends the current frame. Returns the guest time step in microseconds, 0 when not stepped. */
  u64 OnSwap(u32 frontbuffer_width, u32 frontbuffer_height);

 private:
  bool InFrame() const;
  std::string Blob(const void* data, size_t size);
  std::string TextureJson(u32 fetch_slot);
  void DumpShader(Shader* shader);

  const xenos::RegisterFile& register_file_;
  IPhysicalMemory& physical_memory_;
  bool enabled_ = false;
  std::filesystem::path dir_;
  u32 first_frame_ = 0;
  u32 last_frame_ = UINT32_MAX;
  u32 every_ = 1;
  u64 step_us_ = 0;

  u32 frame_ = 0;
  u32 draw_in_frame_ = 0;
  u64 draw_seq_ = 0;
  std::FILE* draws_ = nullptr;
  std::FILE* regs_ = nullptr;
  std::FILE* verts_ = nullptr;
  std::FILE* idx_ = nullptr;
  std::FILE* vtx_ = nullptr;
  u64 vtx_offset_ = 0;
  u64 verts_offset_ = 0;
  u64 idx_offset_ = 0;
  u64 regs_offset_ = 0;
  std::vector<u32> previous_regs_;
  std::set<std::string> blobs_;
  std::set<u64> shaders_;
  std::unique_ptr<ShaderInterpreter> interpreter_;
};

}  // namespace rex::gpu
