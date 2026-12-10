/**
 * @file        tests/unit/codegen/barrier_test.cpp
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "rex_test.h"
#include "temp_folder.h"
#include "ppc_words.h"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "codegen/codegen_context.h"
#include "codegen/codegen_writer.h"
#include "codegen/module_stub.h"

namespace fs = std::filesystem;
using namespace rex::codegen;

namespace {

using rex::test::Encode;

constexpr u32 kBase = 0x82000000;
constexpr u32 kSync = 0x7C0004AC;
constexpr u32 kLwsync = 0x7C2004AC;
constexpr u32 kEieio = 0x7C0006AC;
constexpr u32 kBlr = 0x4E800020;

std::string EmitFunction(std::string_view name, u32 barrier) {
  const rex::test::TempFolder folder(std::string("rexglue_barrier_") + std::string(name) + "_");
  const fs::path& root = folder.path;
  const std::vector<u8> data = Encode({barrier, kBlr});
  StubModule module;
  module.Load(kBase, data.data(), data.size());

  RecompilerConfig config;
  config.project_name = "testproj";
  config.out_directory_path = "generated";
  CodegenContext ctx = CodegenContext::Create(BinaryView::FromModule(module), std::move(config));
  ctx.SetConfigDir(root);
  ctx.GetAnalysisState().format = "xex";
  ctx.GetAnalysisState().load_address = kBase;
  ctx.GetAnalysisState().entry_point = kBase;
  ctx.GetAnalysisState().image_size = static_cast<u32>(data.size());
  auto* node = ctx.graph.AddFunction(kBase, 8, FunctionAuthority::kDiscovered, true);
  REQUIRE(node != nullptr);
  node->Discover({{kBase, 8}}, {}, {});
  node->Seal();

  CodegenWriter writer(ctx);
  REQUIRE(writer.Write(false));
  std::ifstream in(root / "generated" / "testproj_recomp.0.cpp", std::ios::binary);
  std::string code{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  rex::test::RemoveTree(root);
  return code;
}

bool Contains(const std::string& text, std::string_view needle) {
  return text.find(needle) != std::string::npos;
}

}  // namespace

REX_TEST_CASE("sync emits a sequentially consistent fence", "[codegen][barrier]") {
  CHECK(Contains(EmitFunction("sync", kSync),
                 "std::atomic_thread_fence(std::memory_order_seq_cst);"));
}

REX_TEST_CASE("lwsync emits an acquire release fence", "[codegen][barrier]") {
  CHECK(Contains(EmitFunction("lwsync", kLwsync),
                 "std::atomic_thread_fence(std::memory_order_acq_rel);"));
}

REX_TEST_CASE("eieio emits a sequentially consistent fence", "[codegen][barrier]") {
  CHECK(Contains(EmitFunction("eieio", kEieio),
                 "std::atomic_thread_fence(std::memory_order_seq_cst);"));
}

REX_TEST_CASE("cctpl gives up the host time slice", "[codegen][barrier]") {
  // or 1,1,1: the original busy waits lower the hardware thread's priority.
  CHECK(Contains(EmitFunction("cctpl", 0x7C210B78), "rex::ppc::LowerPriorityHint();"));
}

REX_TEST_CASE("db16cyc emits a host pause hint", "[codegen][barrier]") {
  // or 31,31,31: a 16 cycle delay inside the original busy waits.
  CHECK(Contains(EmitFunction("db16cyc", 0x7FFFFB78), "rex::ppc::DelayHint();"));
}

REX_TEST_CASE("cctpm and cctph emit nothing", "[codegen][barrier]") {
  for (u32 hint : {0x7C421378u, 0x7C631B78u}) {
    const std::string code = EmitFunction("cctpm", hint);
    CHECK_FALSE(Contains(code, "Hint();"));
  }
}

// The simplified condition register forms, as the disassembler names them (cr1 bit 2 from cr0
// bit 2): crmove = cror 6,2,2, crnot = crnor 6,2,2, crclr = crxor 6,6,6, crset = creqv 6,6,6.
REX_TEST_CASE("simplified condition register forms are translated", "[codegen][cr]") {
  const std::string move = EmitFunction("crmove", 0x4CC21382);
  CHECK_FALSE(Contains(move, "Unimplemented"));
  CHECK(Contains(move, "cr1.eq = ctx.cr0.eq;"));
  const std::string inverted = EmitFunction("crnot", 0x4CC21042);
  CHECK(Contains(inverted, "cr1.eq = !(ctx.cr0.eq);"));
  CHECK(Contains(EmitFunction("crclr", 0x4CC63182), "cr1.eq = 0;"));
  CHECK(Contains(EmitFunction("crset", 0x4CC63242), "cr1.eq = 1;"));
}
