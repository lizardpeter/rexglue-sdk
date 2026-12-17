/**
 * @file        gpu/xenos/draw_capture.cpp
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "gpu/xenos/draw_capture.h"

#include <array>
#include <cstdlib>
#include <cstring>
#include <format>
#include <span>
#include <unordered_map>

#include <rex/hash.h>
#include <rex/xenos/fetch.h>
#include <rex/xenos/texture.h>
#include <rex/xenos/ucode.h>

#include "gpu/xenos/pipeline/shader/interpreter.h"
#include "gpu/xenos/pipeline/shader/shader.h"

namespace rex::gpu {

namespace {

constexpr u32 kExportSlots = 18;  // Position, 16 interpolators, misc.

class CaptureExportSink : public ShaderInterpreter::ExportSink {
 public:
  void Reset() { values_.fill(0.0f); }
  void Export(xenos::ucode::ExportRegister reg, const f32* value, u32 mask) override {
    u32 slot;
    const auto r = static_cast<u32>(reg);
    if (reg == xenos::ucode::ExportRegister::kVSPosition) {
      slot = 0;
    } else if (r <= 15) {
      slot = 1 + r;
    } else if (reg == xenos::ucode::ExportRegister::kVSPointSizeEdgeFlagKillVertex) {
      slot = 17;
    } else {
      return;
    }
    for (u32 c = 0; c < 4; ++c) {
      if (mask & (1u << c)) {
        values_[slot * 4 + c] = value[c];
      }
    }
    written_ |= 1u << slot;
  }
  const f32* Values() const { return values_.data(); }
  u32 written_ = 0;

 private:
  std::array<f32, kExportSlots * 4> values_{};
};

std::string Hex(u64 v) { return std::format("{:016X}", v); }

u32 SwapIndex(u32 value, xenos::Endian endian, bool is_16) {
  if (is_16) {
    u16 v = static_cast<u16>(value);
    if (endian == xenos::Endian::k8in16 || endian == xenos::Endian::k8in32) {
      v = static_cast<u16>((v >> 8) | (v << 8));
    }
    return v;
  }
  return xenos::GPUSwap(value, endian);
}

}  // namespace

DrawCapture::DrawCapture(const xenos::RegisterFile& register_file, IPhysicalMemory& memory)
    : register_file_(register_file), physical_memory_(memory) {
  const char* dir = std::getenv("X360_DRAW_CAPTURE_DIR");
  if (const char* step = std::getenv("X360_GUEST_CLOCK_STEP_US"); step && std::atoi(step) > 0) {
    step_us_ = static_cast<u64>(std::atoll(step));
  }
  if (!dir || !dir[0]) {
    return;
  }
  dir_ = dir;
  if (const char* frames = std::getenv("X360_DRAW_CAPTURE_FRAMES")) {
    // first:last, inclusive.
    unsigned a = 0, b = UINT32_MAX;
    if (std::sscanf(frames, "%u:%u", &a, &b) >= 1) {
      first_frame_ = a;
      last_frame_ = b;
    }
  }
  if (const char* every = std::getenv("X360_DRAW_CAPTURE_EVERY"); every && std::atoi(every) > 0) {
    every_ = static_cast<u32>(std::atoi(every));
  }
  std::error_code ec;
  std::filesystem::create_directories(dir_ / "blobs", ec);
  std::filesystem::create_directories(dir_ / "shaders", ec);
  draws_ = std::fopen((dir_ / "draws.jsonl").string().c_str(), "wb");
  regs_ = std::fopen((dir_ / "regs.bin").string().c_str(), "wb");
  verts_ = std::fopen((dir_ / "verts.bin").string().c_str(), "wb");
  idx_ = std::fopen((dir_ / "idx.bin").string().c_str(), "wb");
  vtx_ = std::fopen((dir_ / "vtx.bin").string().c_str(), "wb");
  if (!draws_ || !regs_ || !verts_ || !idx_ || !vtx_) {
    std::fprintf(stderr, "DRAW_CAPTURE cannot open output in %s\n", dir);
    return;
  }
  previous_regs_.assign(xenos::RegisterFile::kRegisterCount, 0);
  interpreter_ = std::make_unique<ShaderInterpreter>(register_file_, physical_memory_);
  enabled_ = true;
  std::fprintf(draws_,
               "{\"t\":\"capture\",\"version\":2,\"export_slots\":%u,\"first\":%u,\"last\":%u,"
               "\"every\":%u,\"step_us\":%llu}\n",
               kExportSlots, first_frame_, last_frame_, every_,
               static_cast<unsigned long long>(step_us_));
}

DrawCapture::~DrawCapture() {
  for (std::FILE* f : {draws_, regs_, verts_, idx_, vtx_}) {
    if (f) {
      std::fclose(f);
    }
  }
}

bool DrawCapture::InFrame() const {
  return enabled_ && frame_ >= first_frame_ && frame_ <= last_frame_ &&
         (frame_ - first_frame_) % every_ == 0;
}

std::string DrawCapture::Blob(const void* data, size_t size) {
  const u64 hash = HashXXH3(std::span<const u8>(static_cast<const u8*>(data), size));
  std::string name = std::format("{}-{:x}", Hex(hash), size);
  if (blobs_.insert(name).second) {
    if (std::FILE* f = std::fopen((dir_ / "blobs" / (name + ".bin")).string().c_str(), "wb")) {
      std::fwrite(data, 1, size, f);
      std::fclose(f);
    }
  }
  return name;
}

void DrawCapture::DumpShader(Shader* shader) {
  if (!shader || !shader->IsUcodeAnalyzed()) {
    return;
  }
  if (shaders_.insert(shader->GetUcodeDataHash()).second) {
    shader->DumpUcode(dir_ / "shaders");
  }
}

std::string DrawCapture::TextureJson(u32 slot) {
  const xenos::TextureFetch fetch = register_file_.GetTextureFetch(slot);
  std::string out = std::format("{{\"slot\":{},\"fetch\":[{},{},{},{},{},{}]", slot, fetch.dword_0,
                                fetch.dword_1, fetch.dword_2, fetch.dword_3, fetch.dword_4,
                                fetch.dword_5);
  u32 w1 = 0, h1 = 0, d1 = 0, base_page = 0, mip_page = 0, mip_min = 0, mip_max = 0;
  xenos::GetSubresourcesFromFetchConstant(fetch, &w1, &h1, &d1, &base_page, &mip_page, &mip_min,
                                          &mip_max);
  const xenos::GuestTextureLayout layout = xenos::GetGuestTextureLayout(
      fetch.dimension, fetch.pitch, w1 + 1, h1 + 1, d1 + 1, fetch.tiled != 0, fetch.format,
      fetch.packed_mips != 0, base_page != 0, mip_max);
  out += std::format(",\"width\":{},\"height\":{},\"depth\":{},\"mip_max\":{}", w1 + 1, h1 + 1,
                     d1 + 1, mip_max);
  auto level = [&](const char* key, u32 page, u32 size) {
    if (!page || !size) {
      return;
    }
    const u8* data = GetPhysicalForRead(physical_memory_, page << 12, size);
    if (data) {
      out += std::format(",\"{}\":\"{}\"", key, Blob(data, size));
    }
  };
  level("base", base_page, layout.base.level_data_extent_bytes);
  level("mips", mip_page, layout.mips_total_extent_bytes);
  out += "}";
  return out;
}

void DrawCapture::OnDraw(xenos::PrimitiveType prim_type, u32 index_count, bool indexed,
                         u32 index_base, xenos::IndexFormat index_format,
                         xenos::Endian index_endian, Shader* vertex_shader,
                         Shader* pixel_shader) {
  const u32 draw = draw_in_frame_++;
  if (!InFrame() || !vertex_shader || !vertex_shader->IsUcodeAnalyzed()) {
    return;
  }
  DumpShader(vertex_shader);
  DumpShader(pixel_shader);

  // Register changes since the previous captured draw.
  const u32* values = register_file_.values;
  u32 changed = 0;
  for (u32 i = 0; i < xenos::RegisterFile::kRegisterCount; ++i) {
    if (values[i] != previous_regs_[i] || draw_seq_ == 0) {
      const u32 pair[2] = {i, values[i]};
      std::fwrite(pair, sizeof(u32), 2, regs_);
      previous_regs_[i] = values[i];
      ++changed;
    }
  }
  const u64 regs_offset = regs_offset_;
  regs_offset_ += u64(changed) * 8;

  // Vertex indices as the hardware reads them.
  const auto& regs = register_file_;
  const bool is_16 = index_format == xenos::IndexFormat::kInt16;
  const u8* index_data = nullptr;
  if (indexed) {
    index_data = GetPhysicalToEndForRead(physical_memory_, index_base);
  }
  auto pa_su_sc_mode_cntl = regs.Get<xenos::reg::PA_SU_SC_MODE_CNTL>();
  const u32 reset_index = regs.Get<xenos::reg::VGT_MULTI_PRIM_IB_RESET_INDX>().reset_indx;
  const u32 index_offset = regs.Get<xenos::reg::VGT_INDX_OFFSET>().indx_offset;
  const u32 min_index = regs.Get<xenos::reg::VGT_MIN_VTX_INDX>().min_indx;
  const u32 max_index = regs.Get<xenos::reg::VGT_MAX_VTX_INDX>().max_indx;
  std::vector<u32> local_indices;
  local_indices.reserve(index_count);
  std::unordered_map<u32, u32> local_of;
  std::vector<u32> unique_vertices;
  u32 restarts = 0;
  for (u32 i = 0; i < index_count; ++i) {
    u32 vertex_index = i;
    if (indexed) {
      if (!index_data) {
        break;
      }
      const u32 raw = is_16 ? u32(reinterpret_cast<const u16*>(index_data)[i])
                            : reinterpret_cast<const u32*>(index_data)[i];
      vertex_index = SwapIndex(raw, index_endian, is_16) & 0xFFFFFF;
      if (pa_su_sc_mode_cntl.multi_prim_ib_ena && vertex_index == reset_index) {
        local_indices.push_back(UINT32_MAX);
        ++restarts;
        continue;
      }
    }
    vertex_index = std::min(max_index, std::max(min_index, (vertex_index + index_offset) & 0xFFFFFF));
    auto [it, inserted] = local_of.try_emplace(vertex_index, u32(unique_vertices.size()));
    if (inserted) {
      unique_vertices.push_back(vertex_index);
    }
    local_indices.push_back(it->second);
  }

  // The guest vertex shader run on the CPU for each referenced vertex.
  bool interpreted = false;
  u32 written = 0;
  const u64 verts_offset = verts_offset_;
  if (ShaderInterpreter::CanInterpretShader(*vertex_shader)) {
    interpreted = true;
    CaptureExportSink sink;
    interpreter_->SetShader(*vertex_shader);
    interpreter_->SetExportSink(&sink);
    for (u32 vertex_index : unique_vertices) {
      sink.Reset();
      interpreter_->GetTempRegisters()[0] = static_cast<f32>(vertex_index);
      interpreter_->Execute();
      std::fwrite(sink.Values(), sizeof(f32), kExportSlots * 4, verts_);
    }
    interpreter_->SetExportSink(nullptr);
    written = sink.written_;
    verts_offset_ += u64(unique_vertices.size()) * kExportSlots * 4 * sizeof(f32);
  }
  const u64 vtx_offset = vtx_offset_;
  std::fwrite(unique_vertices.data(), sizeof(u32), unique_vertices.size(), vtx_);
  vtx_offset_ += u64(unique_vertices.size()) * sizeof(u32);
  const u64 idx_offset = idx_offset_;
  std::fwrite(local_indices.data(), sizeof(u32), local_indices.size(), idx_);
  idx_offset_ += u64(local_indices.size()) * sizeof(u32);

  // Vertex buffers the shader fetches from.
  std::string vbufs;
  const auto& map = vertex_shader->GetConstantRegisterMap();
  for (u32 slot = 0; slot < 96; ++slot) {
    if (!(map.vertex_fetch_bitmap[slot / 32] & (1u << (slot % 32)))) {
      continue;
    }
    const xenos::VertexFetch fetch = regs.GetVertexFetch(slot);
    const u32 address = fetch.address << 2;
    const u32 size = fetch.size << 2;
    const u8* data = size ? GetPhysicalForRead(physical_memory_, address, size) : nullptr;
    if (!vbufs.empty()) {
      vbufs += ",";
    }
    vbufs += std::format("{{\"slot\":{},\"address\":{},\"size\":{},\"endian\":{},\"blob\":\"{}\"}}",
                         slot, address, size, static_cast<u32>(fetch.endian),
                         data ? Blob(data, size) : std::string());
  }

  // Textures both shaders sample.
  std::string textures;
  std::set<u32> texture_slots;
  for (Shader* shader : {vertex_shader, pixel_shader}) {
    if (!shader || !shader->IsUcodeAnalyzed()) {
      continue;
    }
    for (const auto& binding : shader->GetTextureBindings()) {
      texture_slots.insert(binding.fetch_constant);
    }
  }
  for (u32 slot : texture_slots) {
    if (!textures.empty()) {
      textures += ",";
    }
    textures += TextureJson(slot);
  }

  std::fprintf(
      draws_,
      "{\"t\":\"draw\",\"frame\":%u,\"draw\":%u,\"seq\":%llu,\"prim\":%u,\"index_count\":%u,"
      "\"indexed\":%s,\"restarts\":%u,\"vs\":\"%s\",\"ps\":\"%s\",\"regs\":[%llu,%u],"
      "\"verts\":[%llu,%zu],\"interpreted\":%s,\"exports\":%u,\"idx\":[%llu,%zu],"
      "\"vtx\":[%llu,%zu],\"vbufs\":[%s],\"textures\":[%s]}\n",
      frame_, draw, static_cast<unsigned long long>(draw_seq_), static_cast<u32>(prim_type),
      index_count, indexed ? "true" : "false", restarts,
      Hex(vertex_shader->GetUcodeDataHash()).c_str(),
      pixel_shader ? Hex(pixel_shader->GetUcodeDataHash()).c_str() : "",
      static_cast<unsigned long long>(regs_offset), changed,
      static_cast<unsigned long long>(verts_offset), interpreted ? unique_vertices.size() : 0,
      interpreted ? "true" : "false", written, static_cast<unsigned long long>(idx_offset),
      local_indices.size(), static_cast<unsigned long long>(vtx_offset), unique_vertices.size(),
      vbufs.c_str(), textures.c_str());
  ++draw_seq_;
}

void DrawCapture::OnCopy() {
  if (InFrame()) {
    std::fprintf(draws_, "{\"t\":\"copy\",\"frame\":%u,\"draw\":%u}\n", frame_, draw_in_frame_);
  }
}

u64 DrawCapture::OnSwap(u32 width, u32 height) {
  if (enabled_) {
    if (InFrame()) {
      std::fprintf(draws_, "{\"t\":\"frame\",\"frame\":%u,\"draws\":%u,\"width\":%u,\"height\":%u}\n",
                   frame_, draw_in_frame_, width, height);
      for (std::FILE* f : {draws_, regs_, verts_, idx_, vtx_}) {
        std::fflush(f);
      }
    }
  }
  ++frame_;
  draw_in_frame_ = 0;
  return step_us_;
}

}  // namespace rex::gpu
