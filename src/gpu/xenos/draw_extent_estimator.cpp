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

#include <algorithm>
#include <bit>
#include <cfloat>
#include <cmath>
#include <cstdint>

#include <rex/bit.h>
#include <rex/assert.h>
#include <rex/platform/perf.h>
#include <rex/xenos/ucode.h>
#include <rex/xenos/register.h>
#include "gpu/xenos/draw_extent_estimator.h"
#include "gpu/xenos/draw_state.h"
#include "gpu/xenos/physical_memory.h"
#include <rex/xenos/fetch.h>
#include <rex/xenos/format.h>
#include <rex/xenos/state.h>
#include <rex/memory.h>
#include "gpu/xenos/host/fixed_point.h"

namespace rex::gpu {

void DrawExtentEstimator::PositionExportSink::Export(xenos::ucode::ExportRegister export_register,
                                                     const f32* value, u32 value_mask) {
  if (export_register == xenos::ucode::ExportRegister::kVSPosition) {
    if (value_mask & 0b0001) {
      position_x_ = value[0];
    }
    if (value_mask & 0b0010) {
      position_y_ = value[1];
    }
    if (value_mask & 0b0100) {
      position_z_ = value[2];
    }
    if (value_mask & 0b1000) {
      position_w_ = value[3];
    }
  } else if (export_register == xenos::ucode::ExportRegister::kVSPointSizeEdgeFlagKillVertex) {
    if (value_mask & 0b0001) {
      point_size_ = value[0];
    }
    if (value_mask & 0b0100) {
      vertex_kill_ = std::bit_cast<u32>(value[2]);
    }
  }
}

bool DrawExtentEstimator::ProcessVertices(
    const Shader& vertex_shader, const std::function<void(const PositionExportSink&)>& on_vertex) {
  REX_PROFILE_SCOPE("gpu");

  const xenos::RegisterFile& regs = register_file_;

  auto vgt_draw_initiator = regs.Get<xenos::reg::VGT_DRAW_INITIATOR>();
  if (!vgt_draw_initiator.num_indices) {
    return true;
  }
  if (vgt_draw_initiator.source_select != xenos::SourceSelect::kDMA &&
      vgt_draw_initiator.source_select != xenos::SourceSelect::kAutoIndex) {
    return false;
  }

  if (xenos::IsMajorModeExplicit(vgt_draw_initiator.major_mode, vgt_draw_initiator.prim_type) &&
      regs.Get<xenos::reg::VGT_OUTPUT_PATH_CNTL>().path_select ==
          xenos::VGTOutputPath::kTessellationEnable) {
    return false;
  }

  REX_ASSERT(vertex_shader.GetType() == xenos::ShaderType::kVertex);
  REX_ASSERT(vertex_shader.IsUcodeAnalyzed());
  if (!ShaderInterpreter::CanInterpretShader(vertex_shader)) {
    return false;
  }

  auto vgt_dma_size = regs.Get<xenos::reg::VGT_DMA_SIZE>();
  union {
    const void* index_buffer;
    const u16* index_buffer_16;
    const u32* index_buffer_32;
  };
  xenos::Endian index_endian = vgt_dma_size.swap_mode;
  if (vgt_draw_initiator.source_select == xenos::SourceSelect::kDMA) {
    xenos::IndexFormat index_format = vgt_draw_initiator.index_size;
    u32 index_buffer_base = regs[std::to_underlying(xenos::Register::VGT_DMA_BASE)];
    if (index_format == xenos::IndexFormat::kInt16) {
      // Index endianness is handled as in the PrimitiveProcessor.
      if (index_endian == xenos::Endian::k8in32) {
        index_endian = xenos::Endian::k8in16;
      } else if (index_endian == xenos::Endian::k16in32) {
        index_endian = xenos::Endian::kNone;
      }
      index_buffer_base &= ~static_cast<u32>(sizeof(u16) - 1);
    } else {
      REX_ASSERT(index_format == xenos::IndexFormat::kInt32);
      index_buffer_base &= ~static_cast<u32>(sizeof(u32) - 1);
    }
    index_buffer = GetPhysicalToEndForRead(physical_memory_, index_buffer_base);
    if (!index_buffer) {
      return false;
    }
  }
  auto pa_su_sc_mode_cntl = regs.Get<xenos::reg::PA_SU_SC_MODE_CNTL>();
  u32 reset_index = regs.Get<xenos::reg::VGT_MULTI_PRIM_IB_RESET_INDX>().reset_indx;
  u32 index_offset = regs.Get<xenos::reg::VGT_INDX_OFFSET>().indx_offset;
  u32 min_index = regs.Get<xenos::reg::VGT_MIN_VTX_INDX>().min_indx;
  u32 max_index = regs.Get<xenos::reg::VGT_MAX_VTX_INDX>().max_indx;

  shader_interpreter_.SetShader(vertex_shader);

  PositionExportSink export_sink;
  shader_interpreter_.SetExportSink(&export_sink);
  for (u32 i = 0; i < vgt_draw_initiator.num_indices; ++i) {
    u32 vertex_index;
    if (vgt_draw_initiator.source_select == xenos::SourceSelect::kDMA) {
      if (i < vgt_dma_size.num_words) {
        if (vgt_draw_initiator.index_size == xenos::IndexFormat::kInt16) {
          vertex_index = index_buffer_16[i];
        } else {
          vertex_index = index_buffer_32[i];
        }
        // The Xenos uses 24 bits of the index, as reset_indx is 24 bit.
        vertex_index = xenos::GPUSwap(vertex_index, index_endian) & 0xFFFFFF;
      } else {
        vertex_index = 0;
      }
      if (pa_su_sc_mode_cntl.multi_prim_ib_ena && vertex_index == reset_index) {
        continue;
      }
    } else {
      REX_ASSERT(vgt_draw_initiator.source_select == xenos::SourceSelect::kAutoIndex);
      vertex_index = i;
    }
    vertex_index =
        std::min(max_index, std::max(min_index, (vertex_index + index_offset) & 0xFFFFFF));

    export_sink.Reset();

    shader_interpreter_.GetTempRegisters()[0] = static_cast<f32>(vertex_index);
    shader_interpreter_.Execute();

    if (export_sink.GetVertexKill().has_value() &&
        (export_sink.GetVertexKill().value() & ~(UINT32_C(1) << 31))) {
      continue;
    }
    on_vertex(export_sink);
  }
  shader_interpreter_.SetExportSink(nullptr);
  return true;
}

u32 DrawExtentEstimator::EstimateVertexMaxY(const Shader& vertex_shader) {
  REX_PROFILE_SCOPE("gpu");

  const xenos::RegisterFile& regs = register_file_;

  auto vgt_draw_initiator = regs.Get<xenos::reg::VGT_DRAW_INITIATOR>();
  if (!vgt_draw_initiator.num_indices) {
    return 0;
  }
  auto pa_su_sc_mode_cntl = regs.Get<xenos::reg::PA_SU_SC_MODE_CNTL>();
  auto pa_cl_vte_cntl = regs.Get<xenos::reg::PA_CL_VTE_CNTL>();
  f32 viewport_y_scale =
      pa_cl_vte_cntl.vport_y_scale_ena ? regs.Get<f32>(xenos::Register::PA_CL_VPORT_YSCALE) : 1.0f;
  f32 viewport_y_offset = pa_cl_vte_cntl.vport_y_offset_ena
                              ? regs.Get<f32>(xenos::Register::PA_CL_VPORT_YOFFSET)
                              : 0.0f;

  i32 point_vertex_min_diameter_float = 0;
  i32 point_vertex_max_diameter_float = 0;
  f32 point_constant_radius_y = 0.0f;
  if (vgt_draw_initiator.prim_type == xenos::PrimitiveType::kPointList) {
    auto pa_su_point_minmax = regs.Get<xenos::reg::PA_SU_POINT_MINMAX>();
    point_vertex_min_diameter_float =
        std::bit_cast<i32>(static_cast<f32>(pa_su_point_minmax.min_size) * (2.0f / 16.0f));
    point_vertex_max_diameter_float =
        std::bit_cast<i32>(static_cast<f32>(pa_su_point_minmax.max_size) * (2.0f / 16.0f));
    point_constant_radius_y =
        static_cast<f32>(regs.Get<xenos::reg::PA_SU_POINT_SIZE>().height) * (1.0f / 16.0f);
  }

  f32 max_y = -FLT_MAX;

  bool processed = ProcessVertices(vertex_shader, [&](const PositionExportSink& export_sink) {
    if (!export_sink.GetPositionY().has_value()) {
      return;
    }
    f32 vertex_y = export_sink.GetPositionY().value();
    if (!pa_cl_vte_cntl.vtx_xy_fmt) {
      if (!export_sink.GetPositionW().has_value()) {
        return;
      }
      vertex_y /= export_sink.GetPositionW().value();
    }

    vertex_y = vertex_y * viewport_y_scale + viewport_y_offset;

    if (vgt_draw_initiator.prim_type == xenos::PrimitiveType::kPointList) {
      f32 point_radius_y;
      if (export_sink.GetPointSize().has_value()) {
        point_radius_y =
            0.5f * std::bit_cast<f32>(
                       std::min(point_vertex_max_diameter_float,
                                std::max(point_vertex_min_diameter_float,
                                         std::bit_cast<i32>(export_sink.GetPointSize().value()))));
      } else {
        point_radius_y = point_constant_radius_y;
      }
      vertex_y += point_radius_y;
    }

    max_y = std::max(max_y, vertex_y);
  });
  if (!processed) {
    return xenos::kTexture2DCubeMaxWidthHeight;
  }

  i32 max_y_24p8 = gpu::FloatToD3D11Fixed16p8(max_y);
  if (regs.Get<xenos::reg::PA_SU_VTX_CNTL>().pix_center == xenos::PixelCenter::kD3DZero) {
    max_y_24p8 += 128;
  }
  if (pa_su_sc_mode_cntl.vtx_window_offset_enable) {
    max_y_24p8 += regs.Get<xenos::reg::PA_SC_WINDOW_OFFSET>().window_y_offset * 256;
  }
  // Top left rule, so the 0.5 sample is exclusive without MSAA and the 1.0 sample with MSAA.
  auto rb_surface_info = regs.Get<xenos::reg::RB_SURFACE_INFO>();
  return (static_cast<u32>(std::max(static_cast<i32>(0), max_y_24p8)) +
          ((rb_surface_info.msaa_samples == xenos::MSAASamples::k1X) ? 127 : 255)) >>
         8;
}

u32 DrawExtentEstimator::EstimateMaxY(bool try_to_estimate_vertex_max_y,
                                      const Shader& vertex_shader) {
  REX_PROFILE_SCOPE("gpu");

  const xenos::RegisterFile& regs = register_file_;

  auto pa_sc_window_offset = regs.Get<xenos::reg::PA_SC_WINDOW_OFFSET>();
  i32 window_y_offset = pa_sc_window_offset.window_y_offset;

  auto pa_sc_window_scissor_br = regs.Get<xenos::reg::PA_SC_WINDOW_SCISSOR_BR>();
  i32 scissor_bottom = static_cast<i32>(pa_sc_window_scissor_br.br_y);
  bool scissor_window_offset =
      !regs.Get<xenos::reg::PA_SC_WINDOW_SCISSOR_TL>().window_offset_disable;
  if (scissor_window_offset) {
    scissor_bottom += window_y_offset;
  }
  auto pa_sc_screen_scissor_br = regs.Get<xenos::reg::PA_SC_SCREEN_SCISSOR_BR>();
  scissor_bottom = std::min(scissor_bottom, static_cast<i32>(pa_sc_screen_scissor_br.br_y));
  u32 max_y = static_cast<u32>(std::max(scissor_bottom, static_cast<i32>(0)));

  if (regs.Get<xenos::reg::PA_CL_CLIP_CNTL>().clip_disable) {
    if (try_to_estimate_vertex_max_y && settings_.execute_unclipped_draw_vs_on_cpu.Get()) {
      bool estimate_vertex_max_y;
      if (settings_.execute_unclipped_draw_vs_on_cpu_with_scissor.Get()) {
        estimate_vertex_max_y = true;
      } else {
        estimate_vertex_max_y = false;
        if (scissor_bottom >= static_cast<i32>(xenos::kTexture2DCubeMaxWidthHeight)) {
          i32 scissor_right = static_cast<i32>(pa_sc_window_scissor_br.br_x);
          if (scissor_window_offset) {
            scissor_right += pa_sc_window_offset.window_x_offset;
          }
          scissor_right = std::min(scissor_right, static_cast<i32>(pa_sc_screen_scissor_br.br_x));
          if (scissor_right >= static_cast<i32>(xenos::kTexture2DCubeMaxWidthHeight)) {
            estimate_vertex_max_y = true;
          }
        }
      }
      if (estimate_vertex_max_y) {
        max_y = std::min(max_y, EstimateVertexMaxY(vertex_shader));
      }
    }
  } else {
    auto pa_cl_vte_cntl = regs.Get<xenos::reg::PA_CL_VTE_CNTL>();
    f32 viewport_bottom = 0.0f;
    if (regs.Get<xenos::reg::PA_SU_SC_MODE_CNTL>().vtx_window_offset_enable) {
      viewport_bottom += static_cast<f32>(window_y_offset);
    }
    if (regs.Get<xenos::reg::PA_SU_VTX_CNTL>().pix_center == xenos::PixelCenter::kD3DZero) {
      viewport_bottom += 0.5f;
    }
    if (pa_cl_vte_cntl.vport_y_offset_ena) {
      viewport_bottom += regs.Get<f32>(xenos::Register::PA_CL_VPORT_YOFFSET);
    }
    viewport_bottom += pa_cl_vte_cntl.vport_y_scale_ena
                           ? std::abs(regs.Get<f32>(xenos::Register::PA_CL_VPORT_YSCALE))
                           : 1.0f;
    max_y = static_cast<u32>(std::min(static_cast<f32>(max_y), std::max(0.0f, viewport_bottom)));
  }

  return max_y;
}

std::optional<DrawExtentEstimator::Rectangle> DrawExtentEstimator::GetPixelsInside(
    std::span<const f32, 3> x, std::span<const f32, 3> y) {
  // Three different corners of the bounding box make the rectangle equal to it.
  f32 left = std::min({x[0], x[1], x[2]}), right = std::max({x[0], x[1], x[2]});
  f32 top = std::min({y[0], y[1], y[2]}), bottom = std::max({y[0], y[1], y[2]});
  if (left == right || top == bottom) {
    return std::nullopt;
  }
  u32 corners = 0;
  for (u32 i = 0; i < 3; ++i) {
    if ((x[i] != left && x[i] != right) || (y[i] != top && y[i] != bottom)) {
      return std::nullopt;
    }
    corners |= u32(1) << (u32(x[i] == right) | (u32(y[i] == bottom) << 1));
  }
  if (std::popcount(corners) != 3) {
    return std::nullopt;
  }

  auto clamp = [](f32 value) { return static_cast<u32>(std::max(value, 0.0f)); };
  Rectangle rectangle;
  rectangle.left = clamp(std::ceil(left));
  rectangle.top = clamp(std::ceil(top));
  rectangle.right = clamp(std::floor(right));
  rectangle.bottom = clamp(std::floor(bottom));
  if (rectangle.left >= rectangle.right || rectangle.top >= rectangle.bottom) {
    return std::nullopt;
  }
  return rectangle;
}

std::optional<DrawExtentEstimator::Rectangle> DrawExtentEstimator::GetCoveredRectangle(
    const Shader& vertex_shader) {
  const xenos::RegisterFile& regs = register_file_;

  auto vgt_draw_initiator = regs.Get<xenos::reg::VGT_DRAW_INITIATOR>();
  auto pa_su_sc_mode_cntl = regs.Get<xenos::reg::PA_SU_SC_MODE_CNTL>();
  // Rectangles are not polygonal, so neither culling nor the polygon mode applies.
  if (vgt_draw_initiator.prim_type != xenos::PrimitiveType::kRectangleList ||
      vgt_draw_initiator.num_indices != 3 ||
      !regs.Get<xenos::reg::PA_CL_CLIP_CNTL>().clip_disable ||
      (regs[xenos::Register::PA_SC_AA_MASK] & 0xFFFF) != 0xFFFF) {
    return std::nullopt;
  }

  auto pa_cl_vte_cntl = regs.Get<xenos::reg::PA_CL_VTE_CNTL>();
  auto viewport = [&](u32 enabled, xenos::Register reg, f32 disabled_value) {
    return enabled ? regs.Get<f32>(reg) : disabled_value;
  };
  f32 scale[] = {
      viewport(pa_cl_vte_cntl.vport_x_scale_ena, xenos::Register::PA_CL_VPORT_XSCALE, 1.0f),
      viewport(pa_cl_vte_cntl.vport_y_scale_ena, xenos::Register::PA_CL_VPORT_YSCALE, 1.0f),
      viewport(pa_cl_vte_cntl.vport_z_scale_ena, xenos::Register::PA_CL_VPORT_ZSCALE, 1.0f),
  };
  f32 offset[] = {
      viewport(pa_cl_vte_cntl.vport_x_offset_ena, xenos::Register::PA_CL_VPORT_XOFFSET, 0.0f),
      viewport(pa_cl_vte_cntl.vport_y_offset_ena, xenos::Register::PA_CL_VPORT_YOFFSET, 0.0f),
      viewport(pa_cl_vte_cntl.vport_z_offset_ena, xenos::Register::PA_CL_VPORT_ZOFFSET, 0.0f),
  };
  // The host places pixel centers the way the guest does only with the half pixel offset setting.
  if (settings_.half_pixel_offset.Get() &&
      regs.Get<xenos::reg::PA_SU_VTX_CNTL>().pix_center == xenos::PixelCenter::kD3DZero) {
    offset[0] += 0.5f;
    offset[1] += 0.5f;
  }
  if (pa_su_sc_mode_cntl.vtx_window_offset_enable) {
    auto pa_sc_window_offset = regs.Get<xenos::reg::PA_SC_WINDOW_OFFSET>();
    offset[0] += static_cast<f32>(pa_sc_window_offset.window_x_offset);
    offset[1] += static_cast<f32>(pa_sc_window_offset.window_y_offset);
  }

  f32 x[3], y[3];
  u32 vertex_count = 0;
  bool usable = true;
  bool processed = ProcessVertices(vertex_shader, [&](const PositionExportSink& export_sink) {
    if (vertex_count >= 3 || !export_sink.GetPositionX() || !export_sink.GetPositionY() ||
        !export_sink.GetPositionZ() || export_sink.GetPositionW() != 1.0f) {
      usable = false;
      return;
    }
    // The host may clip Z even though the guest does not.
    f32 z = *export_sink.GetPositionZ() * scale[2] + offset[2];
    x[vertex_count] = *export_sink.GetPositionX() * scale[0] + offset[0];
    y[vertex_count] = *export_sink.GetPositionY() * scale[1] + offset[1];
    // Written so that a NaN fails too.
    if (!(z >= 0.0f && z <= 1.0f) || !(std::abs(x[vertex_count]) <= 32768.0f) ||
        !(std::abs(y[vertex_count]) <= 32768.0f)) {
      usable = false;
      return;
    }
    ++vertex_count;
  });
  if (!processed || !usable || vertex_count != 3) {
    return std::nullopt;
  }

  std::optional<Rectangle> rectangle = GetPixelsInside(x, y);
  if (!rectangle) {
    return std::nullopt;
  }
  draw_state::Scissor scissor;
  draw_state::GetScissor(regs, scissor);
  rectangle->left = std::max(rectangle->left, scissor.offset[0]);
  rectangle->top = std::max(rectangle->top, scissor.offset[1]);
  rectangle->right = std::min(rectangle->right, scissor.offset[0] + scissor.extent[0]);
  rectangle->bottom = std::min(rectangle->bottom, scissor.offset[1] + scissor.extent[1]);
  if (rectangle->left >= rectangle->right || rectangle->top >= rectangle->bottom) {
    return std::nullopt;
  }
  return rectangle;
}

}  // namespace rex::gpu
