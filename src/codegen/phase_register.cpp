/**
 * @file        codegen/phase_register.cpp
 * @brief       Register phase for imports, helpers, PDATA and config functions
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#include "ppc/disasm.h"
#include "ppc/instruction.h"
#include "ppc/opcode.h"

#include "pipeline.h"
#include "known_function.h"

#include <algorithm>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <rex/assert.h>
#include "config.h"
#include <rex/logging/log_category.h>
#include "codegen_categories.h"

#include <rex/memory/endian.h>
#include <rex/filesystem/xex.h>
#include <rex/ppc/image.h>
#include <rex/kernel/export.h>
#include <rex/types.h>

#include <ppc.h>

using rex::codegen::detail::DecodeInstruction;
using rex::codegen::detail::Disassemble;
using rex::codegen::detail::LookupID;
using rex::codegen::detail::Opcode;

namespace rex::codegen {

namespace {

struct RuntimeFunctionWords {
  be_u32 begin;
  be_u32 word;
};
REX_STATIC_ASSERT_SIZE(RuntimeFunctionWords, 8);

struct SEHHeader {
  be_u32 handler_thunk;
  be_u32 table_addr;
};
REX_STATIC_ASSERT_SIZE(SEHHeader, 8);

struct SEHScopeEntry {
  be_u32 try_start;
  be_u32 try_end;
  be_u32 filter;
  be_u32 handler;
};
REX_STATIC_ASSERT_SIZE(SEHScopeEntry, 16);

struct ParsedException {
  ExceptionInfo info;
  u32 max_address;
  std::vector<u32> discovered_funcs;
};

/** Frame size and calls read from a function prologue for SEH unwinding. */
struct Prolog {
  u32 frame_size = 0;            /**< Frame size from addi r31, r1, -N. */
  std::vector<u32> call_targets; /**< Targets of the calls in the prologue, in order. */
  bool valid = false;
};

/**
 * Scans the prologue of a function with handler data for its frame size and calls. valid may be
 * false for handler functions that receive the frame in r12.
 *
 * @param prolog_length Prolog length in instructions from PDATA.
 * @return The prologue info.
 */
Prolog ScanProlog(const BinaryView& binary, u32 func_addr, u32 prolog_length) {
  Prolog info;

  auto* section = binary.FindSection(func_addr);
  if (!section || !section->data) {
    return info;
  }

  u32 offset = func_addr - section->base_address;
  if (offset + prolog_length * 4 > section->size) {
    return info;
  }

  const u8* code = section->data + offset;

  if (prolog_length == 0) {
    REXCG_WARN("SEH function 0x{:08X}: PrologLength=0, cannot determine frame size", func_addr);
    return info;
  }

  for (u32 i = 0; i < prolog_length; i++) {
    u32 raw = memory::load<be_u32>(code + size_t{i} * 4);
    u32 addr = func_addr + i * 4;
    auto decoded = DecodeInstruction(addr, raw);

    if (decoded.opcode == Opcode::addi && decoded.D.RT == 31 && decoded.D.RA == 1) {
      i32 simm = decoded.D.SIMM();
      if (simm < 0) {
        info.frame_size = static_cast<u32>(-simm);
        info.valid = true;
      }
    }

    if (decoded.IsCall() && decoded.branch_target.has_value()) {
      info.call_targets.push_back(decoded.branch_target.value());
    }
  }

  return info;
}

/**
 * A __finally scope holds the handler in word 2 and 0 in word 3. An
 * __except scope holds the filter in word 2 and the handler in word 3. Finally handlers and except
 * filters are separate functions, and except handlers are inline.
 *
 * @param rdata_base Host pointer to the start of .rdata.
 * @param rdata_start Address of the start of .rdata.
 * @param discovered_funcs Receives the functions the table names.
 * @return The parsed info, or nullopt when the table is outside .rdata.
 */
std::optional<ParsedException> ParseSEHScopeTable(u32 handler_thunk, u32 scope_table_addr,
                                                  u32 count, const u8* rdata_base, u32 rdata_start,
                                                  u32 rdata_size, u32 function_begin_addr,
                                                  std::vector<u32>& discovered_funcs) {
  u32 table_offset = scope_table_addr - rdata_start;
  if (table_offset + 4 + count * 16 > rdata_size) {
    return std::nullopt;
  }

  SEHExceptionInfo seh_info;
  seh_info.handler_thunk = handler_thunk;
  seh_info.scope_table_addr = scope_table_addr;

  u32 max_addr = function_begin_addr;

  const auto* entries = reinterpret_cast<const SEHScopeEntry*>(rdata_base + table_offset + 4);
  for (u32 i = 0; i < count; i++) {
    SEHScope scope;
    scope.try_start = entries[i].try_start;
    scope.try_end = entries[i].try_end;
    scope.filter = entries[i].filter;
    scope.handler = entries[i].handler;

    if (scope.handler == 0 && scope.filter != 0) {
      scope.handler = scope.filter;
      scope.filter = 0;
    }

    seh_info.scopes.push_back(scope);

    if (scope.try_start != 0 && scope.try_start > max_addr)
      max_addr = scope.try_start;
    if (scope.try_end != 0 && scope.try_end > max_addr)
      max_addr = scope.try_end;
    if (scope.filter != 0 && scope.filter > max_addr)
      max_addr = scope.filter;
    if (scope.handler != 0 && scope.handler > max_addr)
      max_addr = scope.handler;

    if (scope.filter == 0 && scope.handler != 0) {
      discovered_funcs.push_back(scope.handler);
    }
    if (scope.filter != 0) {
      discovered_funcs.push_back(scope.filter);
    }
  }

  discovered_funcs.push_back(handler_thunk);

  ParsedException result;
  result.info.data = std::move(seh_info);
  result.max_address = max_addr;
  result.discovered_funcs = std::move(discovered_funcs);
  return result;
}

std::optional<ParsedException> ParseCxxFuncInfo(const Limits& limits, u32 handler_thunk,
                                                u32 func_info_addr, const u8* rdata_base,
                                                u32 rdata_start, u32 rdata_size,
                                                u32 function_begin_addr,
                                                std::vector<u32>& discovered_funcs) {
  u32 table_offset = func_info_addr - rdata_start;
  if (table_offset + 28 > rdata_size) {
    return std::nullopt;
  }

  auto read_u32 = [&](u32 addr) { return memory::load<be_u32>(rdata_base + (addr - rdata_start)); };
  auto read_i32 = [&](u32 addr) {
    return i32{memory::load<be_i32>(rdata_base + (addr - rdata_start))};
  };

  CxxExceptionInfo cxx_info;
  cxx_info.handler_thunk = handler_thunk;
  cxx_info.func_info_addr = func_info_addr;

  u32 magic = read_u32(func_info_addr + 0);
  cxx_info.max_state = read_u32(func_info_addr + 4);
  u32 unwind_map = read_u32(func_info_addr + 8);
  u32 try_block_count = read_u32(func_info_addr + 12);
  u32 try_block_map = read_u32(func_info_addr + 16);
  u32 ip_map_entry_count = read_u32(func_info_addr + 20);
  u32 ip_to_state_map = read_u32(func_info_addr + 24);

  if (magic != kCxxEHMagic) {
    return std::nullopt;
  }

  if (cxx_info.max_state > limits.max_eh_states || try_block_count > limits.max_eh_try_blocks ||
      ip_map_entry_count > limits.max_eh_ip_map_entries) {
    return std::nullopt;
  }

  u32 max_addr = function_begin_addr;
  discovered_funcs.push_back(handler_thunk);

  if (unwind_map != 0 && cxx_info.max_state > 0) {
    if (unwind_map >= rdata_start &&
        unwind_map + cxx_info.max_state * 8 <= rdata_start + rdata_size) {
      for (u32 i = 0; i < cxx_info.max_state; i++) {
        CxxUnwindEntry entry;
        entry.to_state = read_i32(unwind_map + i * 8);
        entry.action = read_u32(unwind_map + i * 8 + 4);
        cxx_info.unwind_map.push_back(entry);

        if (entry.action != 0) {
          discovered_funcs.push_back(entry.action);
        }
      }
    }
  }

  if (try_block_map != 0 && try_block_count > 0) {
    if (try_block_map >= rdata_start &&
        try_block_map + try_block_count * 20 <= rdata_start + rdata_size) {
      for (u32 i = 0; i < try_block_count; i++) {
        u32 entry_addr = try_block_map + i * 20;
        CxxTryBlock try_block;
        try_block.try_low = read_i32(entry_addr + 0);
        try_block.try_high = read_i32(entry_addr + 4);
        try_block.catch_high = read_i32(entry_addr + 8);
        u32 catch_count = read_u32(entry_addr + 12);
        u32 handlers = read_u32(entry_addr + 16);

        if (handlers != 0 && catch_count > 0 && catch_count <= 20) {
          if (handlers >= rdata_start && handlers + catch_count * 16 <= rdata_start + rdata_size) {
            for (u32 j = 0; j < catch_count; j++) {
              u32 handler_entry_addr = handlers + j * 16;
              CxxCatchHandler handler;
              handler.adjectives = read_u32(handler_entry_addr + 0);
              handler.type_descriptor = read_u32(handler_entry_addr + 4);
              handler.catch_obj_displacement = read_i32(handler_entry_addr + 8);
              handler.handler_address = read_u32(handler_entry_addr + 12);
              try_block.handlers.push_back(handler);

              if (handler.handler_address != 0) {
                discovered_funcs.push_back(handler.handler_address);
              }
            }
          }
        }

        cxx_info.try_blocks.push_back(std::move(try_block));
      }
    }
  }

  if (ip_to_state_map != 0 && ip_map_entry_count > 0) {
    if (ip_to_state_map >= rdata_start &&
        ip_to_state_map + ip_map_entry_count * 8 <= rdata_start + rdata_size) {
      for (u32 i = 0; i < ip_map_entry_count; i++) {
        CxxIPStateEntry entry;
        entry.ip = read_u32(ip_to_state_map + i * 8);
        entry.state = read_i32(ip_to_state_map + i * 8 + 4);
        cxx_info.ip_to_state_map.push_back(entry);

        if (entry.ip != 0 && entry.ip > max_addr) {
          max_addr = entry.ip;
        }
      }
    }
  }

  ParsedException result;
  result.info.data = std::move(cxx_info);
  result.max_address = max_addr;
  result.discovered_funcs = std::move(discovered_funcs);
  return result;
}

std::optional<ParsedException> ParseExceptionInfo(const BinaryView& binary, const Limits& limits,
                                                  u32 function_begin_addr) {
  u32 header_addr = function_begin_addr - 8;

  auto* text_section = binary.FindSection(header_addr);
  if (!text_section || !text_section->data) {
    return std::nullopt;
  }

  u32 header_offset = header_addr - text_section->base_address;
  if (header_offset + 8 > text_section->size) {
    return std::nullopt;
  }

  const auto* header = reinterpret_cast<const SEHHeader*>(text_section->data + header_offset);
  u32 handler_thunk = header->handler_thunk;
  u32 table_addr = header->table_addr;

  auto* rdata_section = binary.FindSectionByName(".rdata");
  if (!rdata_section || !rdata_section->data) {
    return std::nullopt;
  }

  u32 rdata_start = rdata_section->base_address;
  u32 rdata_size = rdata_section->size;
  u32 rdata_end = rdata_start + rdata_size;
  const u8* rdata_base = rdata_section->data;

  if (table_addr < rdata_start || table_addr >= rdata_end) {
    return std::nullopt;
  }

  u32 table_offset = table_addr - rdata_start;
  if (table_offset + 4 > rdata_size) {
    return std::nullopt;
  }

  u32 first_word = memory::load<be_u32>(rdata_base + table_offset);
  std::vector<u32> discovered_funcs;

  if (first_word == kCxxEHMagic) {
    return ParseCxxFuncInfo(limits, handler_thunk, table_addr, rdata_base, rdata_start, rdata_size,
                            function_begin_addr, discovered_funcs);
  } else {
    u32 count = first_word;
    if (count == 0 || count > limits.max_seh_scope_entries) {
      return std::nullopt;
    }
    return ParseSEHScopeTable(handler_thunk, table_addr, count, rdata_base, rdata_start, rdata_size,
                              function_begin_addr, discovered_funcs);
  }
}

/**
 * Measures an import thunk, which runs from its address through the bctr that follows an mtctr. A
 * thunk that does not end that way within eight words counts as 1 word.
 *
 * @return The size of the thunk in bytes.
 */
u32 GetImportThunkSize(const BinaryView& binary, u32 address) {
  constexpr u32 kMaxThunkWords = 8;
  constexpr u32 kFallbackSize = 4;
  Opcode previous = Opcode::kUnknown;
  for (u32 i = 0; i < kMaxThunkWords; ++i) {
    const u32 word_addr = address + i * 4;
    const u8* code = binary.Translate(word_addr);
    if (!code)
      break;
    const auto decoded = DecodeInstruction(word_addr, memory::load<be_u32>(code));
    if (decoded.opcode == Opcode::bcctr && !decoded.IsConditional() && previous == Opcode::mtctr)
      return (i + 1) * 4;
    if (IsTerminatorInstruction(decoded.opcode))
      break;
    previous = decoded.opcode;
  }
  REXCG_DEBUG("Import thunk at 0x{:08X} does not end in mtctr and bctr, sized as 1 word", address);
  return kFallbackSize;
}

/** Instruction of a millicode entry or tail as the disassembler prints it. */
struct MillicodeWord {
  std::string_view name;
  std::string operands;
};

constexpr u32 kGPRFirst = 14;
constexpr u32 kGPRWithR13 = 13;
constexpr u32 kVMXExtendedFirst = 64;
constexpr u32 kSavedRegisterCount = 18;
constexpr u32 kVMXExtendedCount = 64;
constexpr u32 kGPRSlot = 8;
constexpr u32 kFPRSlot = 8;
constexpr u32 kVMXSlot = 16;
constexpr u32 kGPRSlotBase = 33;
constexpr u32 kFPRSlotBase = 32;
constexpr u32 kVMXSlotBase = 32;
constexpr u32 kVMXExtendedSlotBase = 128;
constexpr u32 kWordBytes = 4;
constexpr size_t kRunClassCount = 8;

bool IsSaveType(MillicodeType type) {
  return type == MillicodeType::kGPRSave || type == MillicodeType::kFPRSave ||
         type == MillicodeType::kVMXSave;
}

bool IsGPRType(MillicodeType type) {
  return type == MillicodeType::kGPRSave || type == MillicodeType::kGPRRestore;
}

bool IsFPRType(MillicodeType type) {
  return type == MillicodeType::kFPRSave || type == MillicodeType::kFPRRestore;
}

u32 GetEntryWordCount(MillicodeType type) {
  return IsGPRType(type) || IsFPRType(type) ? 1 : 2;
}

std::string_view GetMillicodePrefix(MillicodeType type) {
  switch (type) {
    case MillicodeType::kGPRSave:
      return "__savegprlr_";
    case MillicodeType::kGPRRestore:
      return "__restgprlr_";
    case MillicodeType::kFPRSave:
      return "__savefpr_";
    case MillicodeType::kFPRRestore:
      return "__restfpr_";
    case MillicodeType::kVMXSave:
      return "__savevmx_";
    case MillicodeType::kVMXRestore:
      return "__restvmx_";
  }
  return {};
}

std::vector<MillicodeWord> GetEntryWords(MillicodeType type, u32 reg) {
  const bool save = IsSaveType(type);
  if (IsGPRType(type)) {
    return {{save ? "std" : "ld",
             std::format("r{},{}(r1)", reg, -static_cast<i32>(kGPRSlot * (kGPRSlotBase - reg)))}};
  }
  if (IsFPRType(type)) {
    return {{save ? "stfd" : "lfd",
             std::format("f{},{}(r12)", reg, -static_cast<i32>(kFPRSlot * (kFPRSlotBase - reg)))}};
  }
  const bool extended = reg >= kVMXExtendedFirst;
  const u32 slot_base = extended ? kVMXExtendedSlotBase : kVMXSlotBase;
  const std::string_view name = extended ? (save ? "stvx128" : "lvx128") : (save ? "stvx" : "lvx");
  return {{"li", std::format("r11,{}", -static_cast<i32>(kVMXSlot * (slot_base - reg)))},
          {name, std::format("v{},r11,r12", reg)}};
}

std::vector<MillicodeWord> GetTailWords(MillicodeType type) {
  if (type == MillicodeType::kGPRSave)
    return {{"stw", "r12,-8(r1)"}, {"blr", ""}};
  if (type == MillicodeType::kGPRRestore)
    return {{"lwz", "r12,-8(r1)"}, {"mtlr", "r12"}, {"blr", ""}};
  return {{"blr", ""}};
}

bool WordMatches(const BinaryView& binary, u32 addr, const MillicodeWord& expected) {
  const u8* code = binary.Translate(addr);
  if (!code)
    return false;
  ppc_insn insn;
  if (Disassemble(code, addr, insn) <= 0 || insn.opcode == nullptr)
    return false;
  return expected.name == insn.opcode->name && expected.operands == insn.op_str;
}

bool WordsMatch(const BinaryView& binary, u32 addr, const std::vector<MillicodeWord>& expected) {
  for (const auto& word : expected) {
    if (!WordMatches(binary, addr, word))
      return false;
    addr += kWordBytes;
  }
  return true;
}

std::optional<MillicodeRun> ValidateRunFrom(const BinaryView& binary, u32 head, MillicodeType type,
                                            u32 first, u32 count) {
  const u32 stride = GetEntryWordCount(type) * kWordBytes;
  for (u32 i = 0; i < count; ++i) {
    if (!WordsMatch(binary, head + i * stride, GetEntryWords(type, first + i)))
      return std::nullopt;
  }
  if (!WordsMatch(binary, head + count * stride, GetTailWords(type)))
    return std::nullopt;
  return MillicodeRun{type, head, first, count, stride};
}

std::optional<MillicodeRun> ValidateMillicodeRun(const BinaryView& binary, u32 head,
                                                 MillicodeType type) {
  if (auto run = ValidateRunFrom(binary, head, type, kGPRFirst, kSavedRegisterCount)) {
    if (IsGPRType(type) &&
        WordsMatch(binary, head - kWordBytes, GetEntryWords(type, kGPRWithR13))) {
      return MillicodeRun{type, head - kWordBytes, kGPRWithR13, run->count + 1, run->stride};
    }
    return run;
  }
  if (GetEntryWordCount(type) == 2)
    return ValidateRunFrom(binary, head, type, kVMXExtendedFirst, kVMXExtendedCount);
  return std::nullopt;
}

/**
 * Reports whether two runs are the same class, a type and either the standard or the extended
 * vector range.
 *
 * @param first First register of the other run.
 * @return True when both belong to the same class.
 */
bool IsSameRunClass(const MillicodeRun& run, MillicodeType type, u32 first) {
  return run.type == type && (run.first >= kVMXExtendedFirst) == (first >= kVMXExtendedFirst);
}

void DetectMillicodeRuns(const BinaryView& binary, AnalysisState& state) {
  auto& runs = state.millicode_runs;
  for (const auto& section : binary.GetSections()) {
    if (!section.executable)
      continue;

    for (u32 offset = 0; offset + kWordBytes <= section.size; offset += kWordBytes) {
      const u32 addr = section.base_address + offset;
      std::vector<MillicodeType> types;
      switch (LookupID(memory::load<be_u32>(section.data + offset))) {
        case PPC_INST_STD:
          types = {MillicodeType::kGPRSave};
          break;
        case PPC_INST_LD:
          types = {MillicodeType::kGPRRestore};
          break;
        case PPC_INST_STFD:
          types = {MillicodeType::kFPRSave};
          break;
        case PPC_INST_LFD:
          types = {MillicodeType::kFPRRestore};
          break;
        case PPC_INST_LI:
        case PPC_INST_LIL:
          types = {MillicodeType::kVMXSave, MillicodeType::kVMXRestore};
          break;
        default:
          continue;
      }

      for (MillicodeType type : types) {
        auto run = ValidateMillicodeRun(binary, addr, type);
        if (!run)
          continue;
        const bool known = std::any_of(runs.begin(), runs.end(), [&](const MillicodeRun& other) {
          return IsSameRunClass(other, type, run->first);
        });
        if (known)
          continue;
        REXCG_DEBUG("Found {}{} at 0x{:08X}", GetMillicodePrefix(type), run->first, run->head);
        runs.push_back(*run);
      }
      if (runs.size() == kRunClassCount)
        return;
    }
  }
}

/** A word of a runtime library routine; the bits outside the mask differ from image to image. */
struct LibraryWord {
  u32 value;
  u32 mask = 0xFFFFFFFF;
};

// The start of setjmp in Microsoft's Xbox 360 C runtime. It loads the pointer to the unwinder's
// hook, whose address is the only part that differs, and then stores f14.
constexpr LibraryWord kSetjmpWords[] = {
    {0x3C800000, 0xFFFF0000},  // lis r4, hook@ha
    {0x80040000, 0xFFFF0000},  // lwz r0, hook@l(r4)
    {0x2C000000},              // cmpwi r0, 0
    {0x7C0903A6},              // mtctr r0
    {0x4C820420},              // bnectr
    {0x7C0802A6},              // mflr r0
    {0x7C800026},              // mfcr r4
    {0xD9C30000},              // stfd f14, 0(r3)
};
constexpr LibraryWord kLongjmpWords[] = {
    {0x7C0802A6},  // mflr r0
    {0x9421FFB0},  // stwu r1, -0x50(r1)
    {0x90010008},  // stw r0, 8(r1)
    {0x7C862378},  // mr r6, r4
    {0x2C040000},  // cmpwi r4, 0
    {0x80030138},  // lwz r0, 0x138(r3)
    {0x2C800000},  // cmpwi cr1, r0, 0
    {0x7C671B78},  // mr r7, r3
};

bool StartsWith(std::span<const u8> code, std::span<const LibraryWord> words) {
  if (code.size() < words.size() * kWordBytes)
    return false;
  for (const LibraryWord& word : words) {
    if ((memory::load<be_u32>(code.data()) & word.mask) != word.value)
      return false;
    code = code.subspan(kWordBytes);
  }
  return true;
}

/**
 * Finds the setjmp and longjmp of the C runtime linked into the image, unless the config names one
 * of them. Translated as ordinary functions they save and restore the registers but cannot move
 * the host's position, so longjmp returns to its caller. An image has both or neither, and only
 * one of each counts as found.
 */
void DetectJumpRoutines(const BinaryView& binary, RecompilerConfig& config) {
  if (config.setjmp_address != 0 || config.longjmp_address != 0)
    return;
  std::vector<u32> setjmps, longjmps;
  for (const auto& section : binary.GetSections()) {
    if (!section.executable || !section.data)
      continue;
    const std::span<const u8> code(section.data, section.size);
    for (u32 offset = 0; offset + kWordBytes <= section.size; offset += kWordBytes) {
      if (StartsWith(code.subspan(offset), kSetjmpWords))
        setjmps.push_back(section.base_address + offset);
      else if (StartsWith(code.subspan(offset), kLongjmpWords))
        longjmps.push_back(section.base_address + offset);
    }
  }
  if (setjmps.size() == 1 && longjmps.size() == 1) {
    config.setjmp_address = setjmps[0];
    config.longjmp_address = longjmps[0];
    REXCG_INFO("Found setjmp at 0x{:08X} and longjmp at 0x{:08X}", setjmps[0], longjmps[0]);
  } else if (!setjmps.empty() || !longjmps.empty()) {
    REXCG_WARN("Found {} setjmp and {} longjmp routines; name them in the config", setjmps.size(),
               longjmps.size());
  }
}

/**
 * Finds the restore helper that undoes a save helper call.
 *
 * @param state Analysis state holding the runs.
 * @param entry The save helper that was called.
 * @return The restore entry address, or 0 when no restore run covers the register.
 */
u32 FindRestoreHelper(const AnalysisState& state, const MillicodeEntry& entry) {
  const auto restore_type = static_cast<MillicodeType>(static_cast<u8>(entry.type) + 1);
  for (const auto& run : state.millicode_runs) {
    if (IsSameRunClass(run, restore_type, entry.reg) && entry.reg >= run.first &&
        entry.reg < run.first + run.count) {
      return run.head + (entry.reg - run.first) * run.stride;
    }
  }
  return 0;
}

/**
 * Registers imports, millicode helpers, config functions and PDATA functions. An __except handler
 * is inline and becomes a label.
 */
[[nodiscard]] Result<void> RegisterEntryPoints(CodegenContext& ctx) {
  REXCG_TRACE("Analyze: registering entry points...");

  auto& graph = ctx.graph;
  auto& config = ctx.GetConfig();
  auto& state = ctx.GetAnalysisState();
  auto& binary = ctx.GetBinary();
  auto& eh_discovered_funcs = state.eh_discovered_funcs;

  for (const auto& [addr, size] : config.invalid_instruction_hints) {
    state.invalid_instructions[addr] = size;
  }
  for (u32 addr : config.exception_handler_func_hints) {
    state.exception_handler_funcs.push_back(addr);
  }

  for (const auto& [addr, cfg] : config.functions) {
    if (cfg.IsChunk()) {
      state.chunks_by_parent[cfg.parent].push_back(addr);
    }
  }

  DetectMillicodeRuns(binary, state);
  DetectJumpRoutines(binary, config);

  {
    size_t import_count = 0;
    size_t resolved_count = 0;
    size_t variable_count = 0;
    size_t unresolved_count = 0;
    size_t module_import_count = 0;

    for (const auto& sym : binary.GetImportSymbols()) {
      auto at_pos = sym.name.find('@');
      if (at_pos == std::string::npos) {
        REXCG_ERROR("Invalid import format (missing @): {}", sym.name);
        continue;
      }

      auto lib_name = sym.name.substr(0, at_pos);
      auto ordinal_str = sym.name.substr(at_pos + 1);
      u16 ordinal = static_cast<u16>(std::stoul(ordinal_str));

      std::string resolved_name;
      const auto export_module = kernel::ModuleFromName(lib_name);
      const auto* exp = export_module ? kernel::FindByOrdinal(*export_module, ordinal) : nullptr;
      // Exact original profile module identity and callable XAM slots.
      const bool metro_profile_module_import=lib_name=="xam" && ((binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==274432u && binary.GetEntryPoint()==0x901054E0u) || (binary.GetBaseAddress()==0x916D0000u && binary.GetImageSize()==94208u && binary.GetEntryPoint()==0x916D7230u) || (binary.GetBaseAddress()==0x917D0000u && binary.GetImageSize()==114688u && binary.GetEntryPoint()==0x917DFBA8u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==319488u && binary.GetEntryPoint()==0x9011C6C0u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==114688u && binary.GetEntryPoint()==0x901094A8u));
      // Exact system extended partition module identity and callable XAM slots.
      const bool metro_partition_module_import=lib_name=="xam" && ((binary.GetBaseAddress()==0x91240000u && binary.GetImageSize()==323584u && binary.GetEntryPoint()==0x91246D88u) || (binary.GetBaseAddress()==0x9E510000u && binary.GetImageSize()==3424256u && binary.GetEntryPoint()==0x9E78D458u) || (binary.GetBaseAddress()==0x9A9E0000u && binary.GetImageSize()==1716224u && binary.GetEntryPoint()==0x9AB26CC8u) || (binary.GetBaseAddress()==0x9C780000u && binary.GetImageSize()==561152u && binary.GetEntryPoint()==0x9C7833A0u) || (binary.GetBaseAddress()==0x9AD00000u && binary.GetImageSize()==724992u && binary.GetEntryPoint()==0x9AD123A0u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==712704u && binary.GetEntryPoint()==0x90116168u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==475136u && binary.GetEntryPoint()==0x90104BB0u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==126976u && binary.GetEntryPoint()==0x9010C360u) || (binary.GetBaseAddress()==0x9ED30000u && binary.GetImageSize()==241664u && binary.GetEntryPoint()==0x9ED3EEA8u) || (binary.GetBaseAddress()==0x9B030000u && binary.GetImageSize()==253952u && binary.GetEntryPoint()==0x9B036000u) || (binary.GetBaseAddress()==0x9AF00000u && binary.GetImageSize()==888832u && binary.GetEntryPoint()==0x9AF086B0u) || (binary.GetBaseAddress()==0x9EBF0000u && binary.GetImageSize()==716800u && binary.GetEntryPoint()==0x9EC00000u) || (binary.GetBaseAddress()==0x9BB10000u && binary.GetImageSize()==225280u && binary.GetEntryPoint()==0x9BB18B08u) || (binary.GetBaseAddress()==0x9D430000u && binary.GetImageSize()==438272u && binary.GetEntryPoint()==0x9D433000u) || (binary.GetBaseAddress()==0x9C400000u && binary.GetImageSize()==262144u && binary.GetEntryPoint()==0x9C402000u) || (binary.GetBaseAddress()==0x9C900000u && binary.GetImageSize()==212992u && binary.GetEntryPoint()==0x9C9053C0u) || (binary.GetBaseAddress()==0x9CA00000u && binary.GetImageSize()==532480u && binary.GetEntryPoint()==0x9CA083C0u) || (binary.GetBaseAddress()==0x9BC10000u && binary.GetImageSize()==430080u && binary.GetEntryPoint()==0x9BC12000u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==69632u && binary.GetEntryPoint()==0x90106A98u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==471040u && binary.GetEntryPoint()==0x9012DAC0u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==569344u && binary.GetEntryPoint()==0x901119E0u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==188416u && binary.GetEntryPoint()==0x9010CA60u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==204800u && binary.GetEntryPoint()==0x901088A8u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==622592u && binary.GetEntryPoint()==0x90115D20u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==532480u && binary.GetEntryPoint()==0x90113D50u) || (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==978944u && binary.GetEntryPoint()==0x9011AC08u) || (binary.GetBaseAddress()==0x92000000u && binary.GetImageSize()==54738944u && binary.GetEntryPoint()==0x920FEDB0u));
      // Explicit original dashboard-to-XAM forwarding. Both ordinal and
      // thunk address are checked against the independently joined inventory.
      const bool metro_retail_function_import =
          (binary.GetBaseAddress() == 0x92000000 && lib_name == "xam" && [&]() {
          switch (ordinal) {
            case 0x0001: return sym.address == 0x9293CA7C;
            case 0x0002: return sym.address == 0x9293CA8C;
            case 0x0003: return sym.address == 0x9293CA9C;
            case 0x0004: return sym.address == 0x9293CAAC;
            case 0x0005: return sym.address == 0x9293CABC;
            case 0x0006: return sym.address == 0x9293CACC;
            case 0x0007: return sym.address == 0x9293CADC;
            case 0x0008: return sym.address == 0x9293CAEC;
            case 0x0009: return sym.address == 0x9293CAFC;
            case 0x000A: return sym.address == 0x9293CB0C;
            case 0x000B: return sym.address == 0x9293CB1C;
            case 0x000C: return sym.address == 0x9293CB2C;
            case 0x000D: return sym.address == 0x9293CB3C;
            case 0x000E: return sym.address == 0x9293CB4C;
            case 0x000F: return sym.address == 0x9293CB5C;
            case 0x0010: return sym.address == 0x9293CB6C;
            case 0x0011: return sym.address == 0x9293CB7C;
            case 0x0012: return sym.address == 0x9293CB8C;
            case 0x0013: return sym.address == 0x9293CB9C;
            case 0x0014: return sym.address == 0x9293CBAC;
            case 0x0015: return sym.address == 0x9293CBBC;
            case 0x0016: return sym.address == 0x9293CBCC;
            case 0x0017: return sym.address == 0x9293CBDC;
            case 0x0018: return sym.address == 0x9293CBEC;
            case 0x0019: return sym.address == 0x9293CBFC;
            case 0x001A: return sym.address == 0x9293CC1C;
            case 0x001B: return sym.address == 0x9293CC2C;
            case 0x001D: return sym.address == 0x9293CC3C;
            case 0x001E: return sym.address == 0x9293CC4C;
            case 0x0021: return sym.address == 0x9293CC5C;
            case 0x0023: return sym.address == 0x9293CC0C;
            case 0x0033: return sym.address == 0x9293AE6C;
            case 0x0034: return sym.address == 0x9293AE7C;
            case 0x0035: return sym.address == 0x9293AE8C;
            case 0x0037: return sym.address == 0x9293AE9C;
            case 0x0038: return sym.address == 0x9293AEAC;
            case 0x0039: return sym.address == 0x9293AEBC;
            case 0x003C: return sym.address == 0x9293AECC;
            case 0x003E: return sym.address == 0x9293AEDC;
            case 0x0040: return sym.address == 0x9293AEEC;
            case 0x0041: return sym.address == 0x9293AEFC;
            case 0x0042: return sym.address == 0x9293AF0C;
            case 0x0043: return sym.address == 0x9293AF1C;
            case 0x0044: return sym.address == 0x9293AF2C;
            case 0x0049: return sym.address == 0x9293AF3C;
            case 0x004B: return sym.address == 0x9293AF4C;
            case 0x004E: return sym.address == 0x9293AF5C;
            case 0x004F: return sym.address == 0x9293AF6C;
            case 0x0055: return sym.address == 0x9293CCDC;
            case 0x0056: return sym.address == 0x9293CCEC;
            case 0x0065: return sym.address == 0x9293CC6C;
            case 0x0066: return sym.address == 0x9293CC7C;
            case 0x0068: return sym.address == 0x9293CC8C;
            case 0x0069: return sym.address == 0x9293CC9C;
            case 0x006E: return sym.address == 0x9293CCAC;
            case 0x0070: return sym.address == 0x9293CCBC;
            case 0x007B: return sym.address == 0x9293CCCC;
            case 0x0086: return sym.address == 0x9293CCFC;
            case 0x00C9: return sym.address == 0x9293AF7C;
            case 0x00CA: return sym.address == 0x9293AF8C;
            case 0x00CB: return sym.address == 0x9293AF9C;
            case 0x00CC: return sym.address == 0x9293AFAC;
            case 0x00CD: return sym.address == 0x9293AFBC;
            case 0x00CE: return sym.address == 0x9293AFCC;
            case 0x00CF: return sym.address == 0x9293AFDC;
            case 0x00D0: return sym.address == 0x9293AFEC;
            case 0x00D1: return sym.address == 0x9293AFFC;
            case 0x00D2: return sym.address == 0x9293B00C;
            case 0x00D3: return sym.address == 0x9293B01C;
            case 0x00D4: return sym.address == 0x9293B02C;
            case 0x00D5: return sym.address == 0x9293B03C;
            case 0x00D6: return sym.address == 0x9293B04C;
            case 0x00D7: return sym.address == 0x9293B05C;
            case 0x00D8: return sym.address == 0x9293B06C;
            case 0x00DB: return sym.address == 0x9293CD0C;
            case 0x00DC: return sym.address == 0x9293CD1C;
            case 0x00FB: return sym.address == 0x9293CD2C;
            case 0x00FC: return sym.address == 0x9293CD3C;
            case 0x00FD: return sym.address == 0x9293CD4C;
            case 0x00FE: return sym.address == 0x9293CD5C;
            case 0x00FF: return sym.address == 0x9293CD6C;
            case 0x0100: return sym.address == 0x9293CD7C;
            case 0x0107: return sym.address == 0x9293CD8C;
            case 0x0108: return sym.address == 0x9293CD9C;
            case 0x0135: return sym.address == 0x9293B0EC;
            case 0x0136: return sym.address == 0x9293B0FC;
            case 0x0138: return sym.address == 0x9293BB2C;
            case 0x0139: return sym.address == 0x9293B66C;
            case 0x013B: return sym.address == 0x9293B62C;
            case 0x013C: return sym.address == 0x9293B63C;
            case 0x0190: return sym.address == 0x92939F2C;
            case 0x0191: return sym.address == 0x9293A2AC;
            case 0x0198: return sym.address == 0x9293A2BC;
            case 0x019D: return sym.address == 0x9293CEBC;
            case 0x019F: return sym.address == 0x9293CFCC;
            case 0x01A0: return sym.address == 0x9293B52C;
            case 0x01A1: return sym.address == 0x9293B53C;
            case 0x01A2: return sym.address == 0x9293B48C;
            case 0x01A3: return sym.address == 0x9293B18C;
            case 0x01A4: return sym.address == 0x9293A3FC;
            case 0x01A5: return sym.address == 0x9293ABAC;
            case 0x01A6: return sym.address == 0x9293A0AC;
            case 0x01A7: return sym.address == 0x9293A09C;
            case 0x01A8: return sym.address == 0x92939F6C;
            case 0x01A9: return sym.address == 0x9293A3DC;
            case 0x01AA: return sym.address == 0x92939F9C;
            case 0x01AD: return sym.address == 0x9293B1BC;
            case 0x01AF: return sym.address == 0x9293BB0C;
            case 0x01B1: return sym.address == 0x9293A1BC;
            case 0x01B2: return sym.address == 0x9293C9BC;
            case 0x01B3: return sym.address == 0x9293BAFC;
            case 0x01B4: return sym.address == 0x9293C9AC;
            case 0x01B5: return sym.address == 0x9293ACFC;
            case 0x01B6: return sym.address == 0x9293AD1C;
            case 0x01B7: return sym.address == 0x9293AD0C;
            case 0x01B8: return sym.address == 0x9293CA0C;
            case 0x01BB: return sym.address == 0x9293B5BC;
            case 0x01BE: return sym.address == 0x9293AC7C;
            case 0x01BF: return sym.address == 0x9293B5CC;
            case 0x01C2: return sym.address == 0x9293C9DC;
            case 0x01C5: return sym.address == 0x9293B91C;
            case 0x01C7: return sym.address == 0x9293C75C;
            case 0x01C9: return sym.address == 0x9293B28C;
            case 0x01CA: return sym.address == 0x9293B44C;
            case 0x01CB: return sym.address == 0x9293ACBC;
            case 0x01CC: return sym.address == 0x9293ACDC;
            case 0x01CD: return sym.address == 0x9293A9FC;
            case 0x01CE: return sym.address == 0x9293B13C;
            case 0x01CF: return sym.address == 0x9293B32C;
            case 0x01E3: return sym.address == 0x9293AD4C;
            case 0x01E4: return sym.address == 0x9293B1AC;
            case 0x01E5: return sym.address == 0x9293B61C;
            case 0x01E6: return sym.address == 0x9293B26C;
            case 0x01E7: return sym.address == 0x9293B41C;
            case 0x01E8: return sym.address == 0x9293B42C;
            case 0x01E9: return sym.address == 0x9293B43C;
            case 0x01EA: return sym.address == 0x9293B0DC;
            case 0x01EB: return sym.address == 0x9293B0BC;
            case 0x01EC: return sym.address == 0x9293B0CC;
            case 0x01F4: return sym.address == 0x92939F5C;
            case 0x01F5: return sym.address == 0x9293A08C;
            case 0x01F6: return sym.address == 0x9293A2CC;
            case 0x01F7: return sym.address == 0x9293A2DC;
            case 0x01F8: return sym.address == 0x9293A07C;
            case 0x01FB: return sym.address == 0x9293A06C;
            case 0x01FC: return sym.address == 0x9293B08C;
            case 0x01FE: return sym.address == 0x9293CDBC;
            case 0x01FF: return sym.address == 0x9293CDAC;
            case 0x0200: return sym.address == 0x9293B0AC;
            case 0x0208: return sym.address == 0x92939FFC;
            case 0x020A: return sym.address == 0x92939F1C;
            case 0x020B: return sym.address == 0x9293A00C;
            case 0x020C: return sym.address == 0x9293AA1C;
            case 0x020D: return sym.address == 0x9293AA2C;
            case 0x020E: return sym.address == 0x9293A2EC;
            case 0x020F: return sym.address == 0x9293B23C;
            case 0x0210: return sym.address == 0x92939EEC;
            case 0x0211: return sym.address == 0x92939FBC;
            case 0x0212: return sym.address == 0x92939FAC;
            case 0x0213: return sym.address == 0x9293A2FC;
            case 0x0214: return sym.address == 0x9293AAAC;
            case 0x0215: return sym.address == 0x9293AA9C;
            case 0x0216: return sym.address == 0x92939FDC;
            case 0x0217: return sym.address == 0x9293B11C;
            case 0x0218: return sym.address == 0x9293B10C;
            case 0x0219: return sym.address == 0x9293A01C;
            case 0x021A: return sym.address == 0x9293A02C;
            case 0x021B: return sym.address == 0x92939FCC;
            case 0x021C: return sym.address == 0x92939FEC;
            case 0x021F: return sym.address == 0x9293CE9C;
            case 0x0220: return sym.address == 0x9293A05C;
            case 0x0221: return sym.address == 0x9293AA7C;
            case 0x0223: return sym.address == 0x9293AB3C;
            case 0x0224: return sym.address == 0x9293AABC;
            case 0x0227: return sym.address == 0x9293A21C;
            case 0x0228: return sym.address == 0x9293D0BC;
            case 0x022A: return sym.address == 0x9293B9BC;
            case 0x022C: return sym.address == 0x9293AA3C;
            case 0x0230: return sym.address == 0x9293C7FC;
            case 0x0231: return sym.address == 0x9293A1DC;
            case 0x0232: return sym.address == 0x9293A1CC;
            case 0x0233: return sym.address == 0x9293B75C;
            case 0x0234: return sym.address == 0x9293C7EC;
            case 0x0235: return sym.address == 0x9293B7AC;
            case 0x0237: return sym.address == 0x9293AC8C;
            case 0x0238: return sym.address == 0x9293AC6C;
            case 0x0239: return sym.address == 0x9293CE4C;
            case 0x023A: return sym.address == 0x9293B67C;
            case 0x023C: return sym.address == 0x9293C81C;
            case 0x023D: return sym.address == 0x9293CE2C;
            case 0x0244: return sym.address == 0x9293A13C;
            case 0x0246: return sym.address == 0x92939F8C;
            case 0x0248: return sym.address == 0x9293A11C;
            case 0x0249: return sym.address == 0x9293A14C;
            case 0x024E: return sym.address == 0x9293B07C;
            case 0x024F: return sym.address == 0x9293B09C;
            case 0x0250: return sym.address == 0x9293A19C;
            case 0x0255: return sym.address == 0x9293AB4C;
            case 0x0256: return sym.address == 0x9293AA8C;
            case 0x0258: return sym.address == 0x9293B94C;
            case 0x0259: return sym.address == 0x9293A29C;
            case 0x025A: return sym.address == 0x9293A22C;
            case 0x025B: return sym.address == 0x9293BB3C;
            case 0x025C: return sym.address == 0x9293BB5C;
            case 0x025D: return sym.address == 0x9293A1AC;
            case 0x025E: return sym.address == 0x9293B6DC;
            case 0x0265: return sym.address == 0x9293B78C;
            case 0x0267: return sym.address == 0x9293BB4C;
            case 0x0269: return sym.address == 0x9293A23C;
            case 0x026C: return sym.address == 0x9293B70C;
            case 0x026D: return sym.address == 0x9293B72C;
            case 0x026E: return sym.address == 0x9293B47C;
            case 0x026F: return sym.address == 0x9293C7CC;
            case 0x0270: return sym.address == 0x9293B50C;
            case 0x0271: return sym.address == 0x9293A26C;
            case 0x0272: return sym.address == 0x9293B27C;
            case 0x0276: return sym.address == 0x9293AE4C;
            case 0x0277: return sym.address == 0x9293B1EC;
            case 0x0278: return sym.address == 0x9293B19C;
            case 0x0279: return sym.address == 0x9293B21C;
            case 0x0280: return sym.address == 0x9293A3EC;
            case 0x0282: return sym.address == 0x9293A30C;
            case 0x0283: return sym.address == 0x9293B59C;
            case 0x0284: return sym.address == 0x9293B51C;
            case 0x0287: return sym.address == 0x9293B7EC;
            case 0x0289: return sym.address == 0x9293B2BC;
            case 0x028A: return sym.address == 0x9293A3AC;
            case 0x028B: return sym.address == 0x9293A15C;
            case 0x028E: return sym.address == 0x9293AD2C;
            case 0x0290: return sym.address == 0x9293C74C;
            case 0x0291: return sym.address == 0x9293A16C;
            case 0x0294: return sym.address == 0x9293AD3C;
            case 0x0299: return sym.address == 0x9293A12C;
            case 0x02AE: return sym.address == 0x9293B89C;
            case 0x02B2: return sym.address == 0x9293BB1C;
            case 0x02B3: return sym.address == 0x9293B2DC;
            case 0x02B4: return sym.address == 0x9293B7CC;
            case 0x02B5: return sym.address == 0x9293B7BC;
            case 0x02B6: return sym.address == 0x9293B22C;
            case 0x02B7: return sym.address == 0x9293B6FC;
            case 0x02B8: return sym.address == 0x9293D0CC;
            case 0x02B9: return sym.address == 0x9293C80C;
            case 0x02BA: return sym.address == 0x9293B2CC;
            case 0x02BC: return sym.address == 0x9293A32C;
            case 0x02BE: return sym.address == 0x9293A0EC;
            case 0x02C0: return sym.address == 0x9293A0FC;
            case 0x02C1: return sym.address == 0x9293A33C;
            case 0x02C4: return sym.address == 0x9293B79C;
            case 0x02C5: return sym.address == 0x9293A35C;
            case 0x02CA: return sym.address == 0x9293A1FC;
            case 0x02CB: return sym.address == 0x9293A1EC;
            case 0x02CC: return sym.address == 0x9293A36C;
            case 0x02CE: return sym.address == 0x9293A37C;
            case 0x02CF: return sym.address == 0x9293A0BC;
            case 0x02D0: return sym.address == 0x9293C8DC;
            case 0x02D1: return sym.address == 0x9293ABDC;
            case 0x02D5: return sym.address == 0x9293A34C;
            case 0x02D6: return sym.address == 0x9293A0DC;
            case 0x02D8: return sym.address == 0x9293B58C;
            case 0x02DC: return sym.address == 0x9293A3BC;
            case 0x02E4: return sym.address == 0x9293C95C;
            case 0x02E8: return sym.address == 0x9293B55C;
            case 0x02E9: return sym.address == 0x9293CECC;
            case 0x02EB: return sym.address == 0x9293A9DC;
            case 0x02EC: return sym.address == 0x92939F7C;
            case 0x02EE: return sym.address == 0x9293A31C;
            case 0x02EF: return sym.address == 0x9293B14C;
            case 0x02F2: return sym.address == 0x9293CFEC;
            case 0x02F3: return sym.address == 0x9293B15C;
            case 0x02F8: return sym.address == 0x9293B5DC;
            case 0x02FC: return sym.address == 0x9293B9CC;
            case 0x0301: return sym.address == 0x9293C92C;
            case 0x0305: return sym.address == 0x9293BADC;
            case 0x0306: return sym.address == 0x9293C91C;
            case 0x0315: return sym.address == 0x9293A9CC;
            case 0x031B: return sym.address == 0x9293C7DC;
            case 0x031D: return sym.address == 0x9293B92C;
            case 0x031E: return sym.address == 0x9293CEAC;
            case 0x0356: return sym.address == 0x9293A18C;
            case 0x03BE: return sym.address == 0x9293ABCC;
            case 0x03C3: return sym.address == 0x9293AA4C;
            case 0x03C4: return sym.address == 0x9293B16C;
            case 0x03CA: return sym.address == 0x9293B33C;
            case 0x03CB: return sym.address == 0x9293A3CC;
            case 0x03CC: return sym.address == 0x9293A40C;
            case 0x03CE: return sym.address == 0x9293B60C;
            case 0x03D0: return sym.address == 0x9293B96C;
            case 0x03D1: return sym.address == 0x92939F0C;
            case 0x03D2: return sym.address == 0x92939F3C;
            case 0x046B: return sym.address == 0x9293B4DC;
            case 0x046D: return sym.address == 0x9293B8FC;
            case 0x046E: return sym.address == 0x9293A39C;
            case 0x0474: return sym.address == 0x9293A38C;
            case 0x0477: return sym.address == 0x9293A20C;
            case 0x047C: return sym.address == 0x9293BACC;
            case 0x047D: return sym.address == 0x9293A10C;
            case 0x0481: return sym.address == 0x9293B46C;
            case 0x0488: return sym.address == 0x9293B73C;
            case 0x0492: return sym.address == 0x9293AA0C;
            case 0x04A4: return sym.address == 0x9293CFBC;
            case 0x04A5: return sym.address == 0x9293B17C;
            case 0x04A8: return sym.address == 0x9293C9CC;
            case 0x04A9: return sym.address == 0x9293A98C;
            case 0x04AA: return sym.address == 0x9293CEDC;
            case 0x04AB: return sym.address == 0x9293CEEC;
            case 0x04AC: return sym.address == 0x9293AE5C;
            case 0x04AF: return sym.address == 0x9293BABC;
            case 0x04B2: return sym.address == 0x9293ADCC;
            case 0x04B7: return sym.address == 0x9293CF4C;
            case 0x04BF: return sym.address == 0x9293B81C;
            case 0x04C1: return sym.address == 0x9293A99C;
            case 0x04C5: return sym.address == 0x9293D13C;
            case 0x04C9: return sym.address == 0x9293B95C;
            case 0x04CC: return sym.address == 0x9293B2EC;
            case 0x04CD: return sym.address == 0x9293B82C;
            case 0x04CF: return sym.address == 0x9293C98C;
            case 0x04D1: return sym.address == 0x9293B2FC;
            case 0x04D3: return sym.address == 0x9293BAEC;
            case 0x04DF: return sym.address == 0x9293B71C;
            case 0x04E4: return sym.address == 0x9293B20C;
            case 0x04ED: return sym.address == 0x9293B85C;
            case 0x04F0: return sym.address == 0x9293AA6C;
            case 0x04F5: return sym.address == 0x9293B64C;
            case 0x04F7: return sym.address == 0x9293A03C;
            case 0x04F8: return sym.address == 0x9293A04C;
            case 0x0509: return sym.address == 0x9293CF5C;
            case 0x050B: return sym.address == 0x9293AB6C;
            case 0x050C: return sym.address == 0x9293AB7C;
            case 0x050D: return sym.address == 0x9293B25C;
            case 0x050E: return sym.address == 0x9293A9BC;
            case 0x050F: return sym.address == 0x9293B80C;
            case 0x0510: return sym.address == 0x9293B84C;
            case 0x0511: return sym.address == 0x9293ADBC;
            case 0x0512: return sym.address == 0x9293CF6C;
            case 0x0515: return sym.address == 0x9293B88C;
            case 0x051A: return sym.address == 0x9293B7DC;
            case 0x051C: return sym.address == 0x9293CE3C;
            case 0x051D: return sym.address == 0x9293AD8C;
            case 0x0528: return sym.address == 0x9293B40C;
            case 0x052D: return sym.address == 0x9293CA6C;
            case 0x0531: return sym.address == 0x9293D0AC;
            case 0x0532: return sym.address == 0x9293B7FC;
            case 0x0533: return sym.address == 0x9293D0FC;
            case 0x0534: return sym.address == 0x9293D0EC;
            case 0x0535: return sym.address == 0x9293B93C;
            case 0x0538: return sym.address == 0x9293B5FC;
            case 0x053B: return sym.address == 0x9293C82C;
            case 0x053C: return sym.address == 0x9293CA4C;
            case 0x053F: return sym.address == 0x9293CA3C;
            case 0x0543: return sym.address == 0x9293B83C;
            case 0x0546: return sym.address == 0x9293C8BC;
            case 0x0547: return sym.address == 0x9293C89C;
            case 0x0548: return sym.address == 0x9293C8AC;
            case 0x0549: return sym.address == 0x9293C88C;
            case 0x054B: return sym.address == 0x9293CE6C;
            case 0x057F: return sym.address == 0x9293BAAC;
            case 0x0580: return sym.address == 0x9293BA6C;
            case 0x0581: return sym.address == 0x9293BA5C;
            case 0x0582: return sym.address == 0x9293BA4C;
            case 0x0583: return sym.address == 0x9293BA7C;
            case 0x0585: return sym.address == 0x9293CA5C;
            case 0x0588: return sym.address == 0x9293B8BC;
            case 0x0589: return sym.address == 0x9293B8AC;
            case 0x058A: return sym.address == 0x9293B5EC;
            case 0x058B: return sym.address == 0x9293A97C;
            case 0x058C: return sym.address == 0x9293B31C;
            case 0x058D: return sym.address == 0x9293B30C;
            case 0x058F: return sym.address == 0x9293AE2C;
            case 0x0596: return sym.address == 0x9293AD9C;
            case 0x0598: return sym.address == 0x9293ADAC;
            case 0x059C: return sym.address == 0x9293AC0C;
            case 0x059E: return sym.address == 0x9293B87C;
            case 0x059F: return sym.address == 0x9293A9AC;
            case 0x05A5: return sym.address == 0x9293D12C;
            case 0x05A8: return sym.address == 0x9293AE3C;
            case 0x05D8: return sym.address == 0x9293B90C;
            case 0x05D9: return sym.address == 0x9293A24C;
            case 0x05DC: return sym.address == 0x9293B9EC;
            case 0x05DD: return sym.address == 0x9293B9DC;
            case 0x05DE: return sym.address == 0x9293CF7C;
            case 0x05DF: return sym.address == 0x9293CF8C;
            case 0x05E0: return sym.address == 0x9293BA3C;
            case 0x05E1: return sym.address == 0x9293BA0C;
            case 0x05E2: return sym.address == 0x9293BA1C;
            case 0x05E3: return sym.address == 0x9293CFAC;
            case 0x05E7: return sym.address == 0x9293BA2C;
            case 0x05EB: return sym.address == 0x9293CF9C;
            case 0x05F1: return sym.address == 0x9293B9FC;
            case 0x05F9: return sym.address == 0x9293BA9C;
            case 0x05FA: return sym.address == 0x9293BA8C;
            case 0x0611: return sym.address == 0x9293B6BC;
            case 0x0614: return sym.address == 0x9293B1DC;
            case 0x0615: return sym.address == 0x9293B68C;
            case 0x0617: return sym.address == 0x9293B74C;
            case 0x0618: return sym.address == 0x9293B49C;
            case 0x061D: return sym.address == 0x9293AACC;
            case 0x061E: return sym.address == 0x9293AADC;
            case 0x061F: return sym.address == 0x9293AAEC;
            case 0x0624: return sym.address == 0x9293C8CC;
            case 0x0627: return sym.address == 0x9293B6CC;
            case 0x0629: return sym.address == 0x9293B77C;
            case 0x062B: return sym.address == 0x9293B1FC;
            case 0x0631: return sym.address == 0x9293B6AC;
            case 0x0638: return sym.address == 0x9293B24C;
            case 0x0639: return sym.address == 0x9293B2AC;
            case 0x0640: return sym.address == 0x9293AD6C;
            case 0x0642: return sym.address == 0x9293B3EC;
            case 0x0643: return sym.address == 0x9293B3DC;
            case 0x0644: return sym.address == 0x9293B69C;
            case 0x0645: return sym.address == 0x9293B29C;
            case 0x0646: return sym.address == 0x9293A96C;
            case 0x0648: return sym.address == 0x9293CF1C;
            case 0x0650: return sym.address == 0x9293ACCC;
            case 0x0651: return sym.address == 0x9293AC2C;
            case 0x0652: return sym.address == 0x9293C87C;
            case 0x0653: return sym.address == 0x9293C85C;
            case 0x0654: return sym.address == 0x9293C86C;
            case 0x0655: return sym.address == 0x9293AE1C;
            case 0x0656: return sym.address == 0x9293B8EC;
            case 0x0657: return sym.address == 0x9293B8DC;
            case 0x0659: return sym.address == 0x9293B4EC;
            case 0x06A4: return sym.address == 0x9293ABEC;
            case 0x06A5: return sym.address == 0x9293A0CC;
            case 0x06A6: return sym.address == 0x9293B76C;
            case 0x06A8: return sym.address == 0x9293ABBC;
            case 0x070A: return sym.address == 0x9293CA1C;
            case 0x070B: return sym.address == 0x9293AAFC;
            case 0x070C: return sym.address == 0x9293AD5C;
            case 0x070D: return sym.address == 0x9293B1CC;
            case 0x070E: return sym.address == 0x9293CA2C;
            case 0x070F: return sym.address == 0x9293AB0C;
            case 0x0710: return sym.address == 0x9293AB1C;
            case 0x0711: return sym.address == 0x9293AB2C;
            case 0x076E: return sym.address == 0x9293B8CC;
            case 0x076F: return sym.address == 0x9293B3BC;
            case 0x0771: return sym.address == 0x9293CE8C;
            case 0x07D0: return sym.address == 0x9293AD7C;
            case 0x07D5: return sym.address == 0x9293C77C;
            case 0x07D6: return sym.address == 0x9293C76C;
            case 0x07D9: return sym.address == 0x9293C9EC;
            case 0x07DB: return sym.address == 0x9293ABFC;
            case 0x07DC: return sym.address == 0x9293B98C;
            case 0x07DD: return sym.address == 0x9293B97C;
            case 0x07DE: return sym.address == 0x9293A94C;
            case 0x07DF: return sym.address == 0x9293A95C;
            case 0x07E0: return sym.address == 0x9293ACEC;
            case 0x07E2: return sym.address == 0x9293AC1C;
            case 0x07E3: return sym.address == 0x9293B9AC;
            case 0x07E4: return sym.address == 0x9293B99C;
            case 0x0836: return sym.address == 0x9293B54C;
            case 0x0839: return sym.address == 0x9293C84C;
            case 0x083A: return sym.address == 0x9293ACAC;
            case 0x083B: return sym.address == 0x9293AB8C;
            case 0x083C: return sym.address == 0x9293A9EC;
            case 0x0848: return sym.address == 0x9293CE7C;
            case 0x085A: return sym.address == 0x9293CE0C;
            case 0x085D: return sym.address == 0x9293B4CC;
            case 0x085E: return sym.address == 0x9293B4FC;
            case 0x085F: return sym.address == 0x9293B4BC;
            case 0x0866: return sym.address == 0x9293CDCC;
            case 0x0867: return sym.address == 0x9293CDDC;
            case 0x0868: return sym.address == 0x9293CDFC;
            case 0x0869: return sym.address == 0x9293A25C;
            case 0x086A: return sym.address == 0x9293CDEC;
            case 0x0870: return sym.address == 0x9293A28C;
            case 0x0872: return sym.address == 0x9293CE1C;
            case 0x087A: return sym.address == 0x9293AC9C;
            case 0x0881: return sym.address == 0x9293A27C;
            case 0x0885: return sym.address == 0x92939EFC;
            case 0x0890: return sym.address == 0x9293A17C;
            case 0x0891: return sym.address == 0x9293B4AC;
            case 0x0892: return sym.address == 0x9293AC5C;
            case 0x0893: return sym.address == 0x9293AC3C;
            case 0x0894: return sym.address == 0x9293AC4C;
            case 0x08E2: return sym.address == 0x9293B3CC;
            case 0x09C4: return sym.address == 0x92939F4C;
            case 0x09C6: return sym.address == 0x9293B56C;
            case 0x09C9: return sym.address == 0x9293C7BC;
            case 0x09CB: return sym.address == 0x9293B57C;
            case 0x09CE: return sym.address == 0x9293C78C;
            case 0x09D6: return sym.address == 0x9293C7AC;
            case 0x09DC: return sym.address == 0x9293C79C;
            case 0x0A5A: return sym.address == 0x9293B35C;
            case 0x0A5B: return sym.address == 0x9293B38C;
            case 0x0A5C: return sym.address == 0x9293B36C;
            case 0x0A5D: return sym.address == 0x9293B39C;
            case 0x0A5E: return sym.address == 0x9293B3AC;
            case 0x0A5F: return sym.address == 0x9293B34C;
            case 0x0A60: return sym.address == 0x9293B45C;
            case 0x0A64: return sym.address == 0x9293B37C;
            case 0x0AA8: return sym.address == 0x9293D0DC;
            case 0x0AE5: return sym.address == 0x9293B6EC;
            case 0x0AEB: return sym.address == 0x9293B65C;
            case 0x0AEC: return sym.address == 0x9293CE5C;
            case 0x0AF3: return sym.address == 0x9293B3FC;
            case 0x0AF7: return sym.address == 0x9293CF0C;
            case 0x0AFD: return sym.address == 0x9293C90C;
            case 0x0AFF: return sym.address == 0x9293CFDC;
            case 0x0B03: return sym.address == 0x9293C8FC;
            case 0x0B07: return sym.address == 0x9293B12C;
            case 0x0B15: return sym.address == 0x9293C94C;
            case 0x0B18: return sym.address == 0x9293C93C;
            case 0x0B1A: return sym.address == 0x9293B5AC;
            case 0x0B1B: return sym.address == 0x9293C8EC;
            case 0x0B22: return sym.address == 0x9293C83C;
            case 0x0B24: return sym.address == 0x9293C9FC;
            case 0x0B27: return sym.address == 0x9293C99C;
            case 0x0B2A: return sym.address == 0x9293CF3C;
            case 0x0B2C: return sym.address == 0x9293AE0C;
            case 0x0B2D: return sym.address == 0x9293ADFC;
            case 0x0B30: return sym.address == 0x9293ADEC;
            case 0x0B31: return sym.address == 0x9293ADDC;
            case 0x0B34: return sym.address == 0x9293D10C;
            case 0x0B38: return sym.address == 0x9293C97C;
            case 0x0B39: return sym.address == 0x9293C96C;
            case 0x0B43: return sym.address == 0x9293AB5C;
            case 0x0B44: return sym.address == 0x9293CEFC;
            case 0x0B45: return sym.address == 0x9293AB9C;
            case 0x0B46: return sym.address == 0x9293CF2C;
            case 0x0B48: return sym.address == 0x9293AA5C;
            case 0x0B4A: return sym.address == 0x9293B86C;
            default: return false;
          }
        }()) || (binary.GetBaseAddress() == 0x913E0000 && lib_name == "xam" && [&]() {
          switch (ordinal) {
            case 0x0001: return sym.address == 0x913FE014;
            case 0x0002: return sym.address == 0x913FE024;
            case 0x0193: return sym.address == 0x913FD814;
            case 0x0196: return sym.address == 0x913FD704;
            case 0x0197: return sym.address == 0x913FD674;
            case 0x0199: return sym.address == 0x913FD764;
            case 0x01A3: return sym.address == 0x913FD214;
            case 0x01A5: return sym.address == 0x913FDD24;
            case 0x01AA: return sym.address == 0x913FD1C4;
            case 0x01AB: return sym.address == 0x913FD1B4;
            case 0x01AF: return sym.address == 0x913FDD14;
            case 0x01B1: return sym.address == 0x913FDC94;
            case 0x01B2: return sym.address == 0x913FDCB4;
            case 0x01B3: return sym.address == 0x913FDCE4;
            case 0x01B4: return sym.address == 0x913FDCA4;
            case 0x01B5: return sym.address == 0x913FDFF4;
            case 0x01BF: return sym.address == 0x913FDC54;
            case 0x01C2: return sym.address == 0x913FDCC4;
            case 0x01C5: return sym.address == 0x913FDDA4;
            case 0x01CB: return sym.address == 0x913FD8F4;
            case 0x01CD: return sym.address == 0x913FD1E4;
            case 0x01CE: return sym.address == 0x913FD1F4;
            case 0x01CF: return sym.address == 0x913FD1D4;
            case 0x01D4: return sym.address == 0x913FD9E4;
            case 0x01E5: return sym.address == 0x913FDC64;
            case 0x01E6: return sym.address == 0x913FDC84;
            case 0x01E7: return sym.address == 0x913FDB74;
            case 0x01E8: return sym.address == 0x913FDB84;
            case 0x01EA: return sym.address == 0x913FDDF4;
            case 0x01EB: return sym.address == 0x913FDDE4;
            case 0x01EC: return sym.address == 0x913FDDC4;
            case 0x01ED: return sym.address == 0x913FDDD4;
            case 0x01F4: return sym.address == 0x913FD104;
            case 0x01F5: return sym.address == 0x913FD734;
            case 0x01F6: return sym.address == 0x913FDF94;
            case 0x01F7: return sym.address == 0x913FDE24;
            case 0x01F8: return sym.address == 0x913FD484;
            case 0x01FB: return sym.address == 0x913FDD94;
            case 0x01FC: return sym.address == 0x913FDE44;
            case 0x0200: return sym.address == 0x913FD914;
            case 0x020A: return sym.address == 0x913FD924;
            case 0x020B: return sym.address == 0x913FD2D4;
            case 0x020C: return sym.address == 0x913FD654;
            case 0x020F: return sym.address == 0x913FD174;
            case 0x0210: return sym.address == 0x913FD0A4;
            case 0x0211: return sym.address == 0x913FDFE4;
            case 0x0214: return sym.address == 0x913FDA74;
            case 0x0215: return sym.address == 0x913FDA84;
            case 0x0219: return sym.address == 0x913FDB14;
            case 0x021A: return sym.address == 0x913FDB04;
            case 0x021E: return sym.address == 0x913FDAB4;
            case 0x021F: return sym.address == 0x913FD2E4;
            case 0x0221: return sym.address == 0x913FD094;
            case 0x022A: return sym.address == 0x913FDFC4;
            case 0x0231: return sym.address == 0x913FD474;
            case 0x0232: return sym.address == 0x913FD634;
            case 0x0244: return sym.address == 0x913FD224;
            case 0x0245: return sym.address == 0x913FD744;
            case 0x0246: return sym.address == 0x913FD3C4;
            case 0x0248: return sym.address == 0x913FD234;
            case 0x024B: return sym.address == 0x913FD264;
            case 0x024C: return sym.address == 0x913FD254;
            case 0x0250: return sym.address == 0x913FDCF4;
            case 0x025E: return sym.address == 0x913FDCD4;
            case 0x026E: return sym.address == 0x913FDDB4;
            case 0x0279: return sym.address == 0x913FDD04;
            case 0x0280: return sym.address == 0x913FDA04;
            case 0x0282: return sym.address == 0x913FDFA4;
            case 0x028A: return sym.address == 0x913FD6C4;
            case 0x028B: return sym.address == 0x913FD6D4;
            case 0x0291: return sym.address == 0x913FDD54;
            case 0x0292: return sym.address == 0x913FDA34;
            case 0x0293: return sym.address == 0x913FDA54;
            case 0x0294: return sym.address == 0x913FDD44;
            case 0x02BE: return sym.address == 0x913FD084;
            case 0x02BF: return sym.address == 0x913FD344;
            case 0x02C0: return sym.address == 0x913FD384;
            case 0x02C2: return sym.address == 0x913FD394;
            case 0x02C4: return sym.address == 0x913FD3A4;
            case 0x02C5: return sym.address == 0x913FD414;
            case 0x02D0: return sym.address == 0x913FD404;
            case 0x02D1: return sym.address == 0x913FD3E4;
            case 0x02E8: return sym.address == 0x913FD3B4;
            case 0x02E9: return sym.address == 0x913FD324;
            case 0x02F2: return sym.address == 0x913FDC74;
            case 0x02F3: return sym.address == 0x913FDFD4;
            case 0x0300: return sym.address == 0x913FD3F4;
            case 0x0305: return sym.address == 0x913FD364;
            case 0x030B: return sym.address == 0x913FD374;
            case 0x0310: return sym.address == 0x913FD964;
            case 0x031B: return sym.address == 0x913FD8A4;
            case 0x031E: return sym.address == 0x913FD894;
            case 0x0320: return sym.address == 0x913FD804;
            case 0x0322: return sym.address == 0x913FD4A4;
            case 0x0325: return sym.address == 0x913FD874;
            case 0x0326: return sym.address == 0x913FD684;
            case 0x0327: return sym.address == 0x913FD2A4;
            case 0x0328: return sym.address == 0x913FD4D4;
            case 0x0329: return sym.address == 0x913FD544;
            case 0x032A: return sym.address == 0x913FD124;
            case 0x032D: return sym.address == 0x913FDA64;
            case 0x032E: return sym.address == 0x913FD514;
            case 0x032F: return sym.address == 0x913FD504;
            case 0x0331: return sym.address == 0x913FD4F4;
            case 0x0332: return sym.address == 0x913FD564;
            case 0x0334: return sym.address == 0x913FD554;
            case 0x0335: return sym.address == 0x913FD534;
            case 0x0336: return sym.address == 0x913FD864;
            case 0x0337: return sym.address == 0x913FD984;
            case 0x0338: return sym.address == 0x913FDA24;
            case 0x0339: return sym.address == 0x913FD584;
            case 0x033A: return sym.address == 0x913FD2B4;
            case 0x033B: return sym.address == 0x913FD794;
            case 0x033C: return sym.address == 0x913FD614;
            case 0x033F: return sym.address == 0x913FD0F4;
            case 0x0340: return sym.address == 0x913FD7C4;
            case 0x0342: return sym.address == 0x913FD7A4;
            case 0x0346: return sym.address == 0x913FD294;
            case 0x0348: return sym.address == 0x913FD154;
            case 0x0349: return sym.address == 0x913FD754;
            case 0x034A: return sym.address == 0x913FD9C4;
            case 0x034B: return sym.address == 0x913FD854;
            case 0x034C: return sym.address == 0x913FD7D4;
            case 0x034E: return sym.address == 0x913FD7B4;
            case 0x034F: return sym.address == 0x913FD834;
            case 0x0350: return sym.address == 0x913FD884;
            case 0x0353: return sym.address == 0x913FD824;
            case 0x0355: return sym.address == 0x913FD7E4;
            case 0x0357: return sym.address == 0x913FD6B4;
            case 0x0358: return sym.address == 0x913FD954;
            case 0x0359: return sym.address == 0x913FD974;
            case 0x035A: return sym.address == 0x913FD934;
            case 0x035B: return sym.address == 0x913FD9F4;
            case 0x035C: return sym.address == 0x913FDA14;
            case 0x035D: return sym.address == 0x913FD5E4;
            case 0x035E: return sym.address == 0x913FD5D4;
            case 0x035F: return sym.address == 0x913FD0E4;
            case 0x0361: return sym.address == 0x913FD7F4;
            case 0x0362: return sym.address == 0x913FD8B4;
            case 0x0363: return sym.address == 0x913FD594;
            case 0x0364: return sym.address == 0x913FD244;
            case 0x0368: return sym.address == 0x913FD6F4;
            case 0x036A: return sym.address == 0x913FD464;
            case 0x036C: return sym.address == 0x913FD8C4;
            case 0x036D: return sym.address == 0x913FD8D4;
            case 0x036E: return sym.address == 0x913FD2C4;
            case 0x0371: return sym.address == 0x913FD4C4;
            case 0x0372: return sym.address == 0x913FD774;
            case 0x0377: return sym.address == 0x913FD4B4;
            case 0x0379: return sym.address == 0x913FD0B4;
            case 0x037A: return sym.address == 0x913FD0C4;
            case 0x037B: return sym.address == 0x913FD0D4;
            case 0x037C: return sym.address == 0x913FD144;
            case 0x037E: return sym.address == 0x913FD664;
            case 0x0381: return sym.address == 0x913FDAD4;
            case 0x0382: return sym.address == 0x913FDAE4;
            case 0x0383: return sym.address == 0x913FDFB4;
            case 0x0384: return sym.address == 0x913FD4E4;
            case 0x038A: return sym.address == 0x913FD5B4;
            case 0x038F: return sym.address == 0x913FDAC4;
            case 0x0395: return sym.address == 0x913FD5A4;
            case 0x0397: return sym.address == 0x913FD114;
            case 0x039E: return sym.address == 0x913FD5C4;
            case 0x03A3: return sym.address == 0x913FD524;
            case 0x03B1: return sym.address == 0x913FDD74;
            case 0x03B9: return sym.address == 0x913FD5F4;
            case 0x03BA: return sym.address == 0x913FD604;
            case 0x03C0: return sym.address == 0x913FDA94;
            case 0x03C1: return sym.address == 0x913FD994;
            case 0x03C6: return sym.address == 0x913FD444;
            case 0x03C7: return sym.address == 0x913FD434;
            case 0x03C9: return sym.address == 0x913FD9B4;
            case 0x03D2: return sym.address == 0x913FDAA4;
            case 0x03D3: return sym.address == 0x913FD624;
            case 0x03DF: return sym.address == 0x913FDD64;
            case 0x03E0: return sym.address == 0x913FD6A4;
            case 0x03E1: return sym.address == 0x913FD694;
            case 0x03E2: return sym.address == 0x913FD574;
            case 0x03E4: return sym.address == 0x913FD8E4;
            case 0x03E5: return sym.address == 0x913FD714;
            case 0x03E6: return sym.address == 0x913FD9D4;
            case 0x03E7: return sym.address == 0x913FD904;
            case 0x03EE: return sym.address == 0x913FDE34;
            case 0x0414: return sym.address == 0x913FD494;
            case 0x0416: return sym.address == 0x913FDE14;
            case 0x0419: return sym.address == 0x913FDE04;
            case 0x041A: return sym.address == 0x913FD184;
            case 0x042B: return sym.address == 0x913FDE54;
            case 0x0438: return sym.address == 0x913FD2F4;
            case 0x043A: return sym.address == 0x913FD644;
            case 0x043B: return sym.address == 0x913FDE64;
            case 0x0440: return sym.address == 0x913FDB54;
            case 0x0441: return sym.address == 0x913FDB94;
            case 0x0444: return sym.address == 0x913FDBA4;
            case 0x0467: return sym.address == 0x913FDB44;
            case 0x0468: return sym.address == 0x913FD724;
            case 0x046B: return sym.address == 0x913FD454;
            case 0x04A7: return sym.address == 0x913FD204;
            case 0x04AC: return sym.address == 0x913FD3D4;
            case 0x04B2: return sym.address == 0x913FDD34;
            case 0x04C1: return sym.address == 0x913FD784;
            case 0x0515: return sym.address == 0x913FDA44;
            case 0x0527: return sym.address == 0x913FDD84;
            case 0x0540: return sym.address == 0x913FD944;
            case 0x0581: return sym.address == 0x913FDC34;
            case 0x0582: return sym.address == 0x913FDC24;
            case 0x0596: return sym.address == 0x913FD194;
            case 0x0598: return sym.address == 0x913FD1A4;
            case 0x05D8: return sym.address == 0x913FD164;
            case 0x0659: return sym.address == 0x913FE004;
            case 0x070C: return sym.address == 0x913FD284;
            case 0x0814: return sym.address == 0x913FD134;
            case 0x082A: return sym.address == 0x913FD844;
            case 0x0838: return sym.address == 0x913FD334;
            case 0x0839: return sym.address == 0x913FD314;
            case 0x085E: return sym.address == 0x913FDAF4;
            case 0x085F: return sym.address == 0x913FDB24;
            case 0x0878: return sym.address == 0x913FDC44;
            case 0x0885: return sym.address == 0x913FDB34;
            case 0x0A5A: return sym.address == 0x913FDB64;
            case 0x0A5C: return sym.address == 0x913FDBF4;
            case 0x0A5D: return sym.address == 0x913FDBD4;
            case 0x0A5E: return sym.address == 0x913FDBE4;
            case 0x0A5F: return sym.address == 0x913FD9A4;
            case 0x0A61: return sym.address == 0x913FDBB4;
            case 0x0A62: return sym.address == 0x913FDBC4;
            case 0x0A63: return sym.address == 0x913FDC14;
            case 0x0A64: return sym.address == 0x913FDC04;
            case 0x0AEA: return sym.address == 0x913FD424;
            case 0x0AFF: return sym.address == 0x913FD304;
            case 0x0B34: return sym.address == 0x913FD6E4;
            case 0x0B39: return sym.address == 0x913FD354;
            case 0x0B46: return sym.address == 0x913FD274;
            default: return false;
          }
        }());
      if (metro_profile_module_import) {
        const bool exact=[&]() {
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==274432u && binary.GetEntryPoint()==0x901054E0u) {
            switch (sym.address) {
              case 0x9011E31Cu: return ordinal==0x0001u;
              case 0x9011E33Cu: return ordinal==0x0002u;
              case 0x9011DF5Cu: return ordinal==0x0135u;
              case 0x9011DC4Cu: return ordinal==0x013Bu;
              case 0x9011DC3Cu: return ordinal==0x013Cu;
              case 0x9011DD3Cu: return ordinal==0x0191u;
              case 0x9011D5DCu: return ordinal==0x0193u;
              case 0x9011D52Cu: return ordinal==0x0196u;
              case 0x9011DD4Cu: return ordinal==0x019Du;
              case 0x9011DE1Cu: return ordinal==0x01A5u;
              case 0x9011DE0Cu: return ordinal==0x01A6u;
              case 0x9011DDECu: return ordinal==0x01A7u;
              case 0x9011DDFCu: return ordinal==0x01A8u;
              case 0x9011D98Cu: return ordinal==0x01AFu;
              case 0x9011D9DCu: return ordinal==0x01B1u;
              case 0x9011D99Cu: return ordinal==0x01B2u;
              case 0x9011D9FCu: return ordinal==0x01B3u;
              case 0x9011D9ACu: return ordinal==0x01B4u;
              case 0x9011D9BCu: return ordinal==0x01B6u;
              case 0x9011DA3Cu: return ordinal==0x01B8u;
              case 0x9011D9ECu: return ordinal==0x01C2u;
              case 0x9011D6ACu: return ordinal==0x01CBu;
              case 0x9011DDBCu: return ordinal==0x01CEu;
              case 0x9011DDACu: return ordinal==0x01CFu;
              case 0x9011DD7Cu: return ordinal==0x01E8u;
              case 0x9011D4DCu: return ordinal==0x01EAu;
              case 0x9011D4CCu: return ordinal==0x01EBu;
              case 0x9011D4ACu: return ordinal==0x01ECu;
              case 0x9011D4BCu: return ordinal==0x01EDu;
              case 0x9011DC2Cu: return ordinal==0x01F4u;
              case 0x9011D51Cu: return ordinal==0x01F5u;
              case 0x9011E16Cu: return ordinal==0x01F7u;
              case 0x9011D8FCu: return ordinal==0x01F8u;
              case 0x9011D68Cu: return ordinal==0x01FBu;
              case 0x9011E2ECu: return ordinal==0x01FDu;
              case 0x9011E30Cu: return ordinal==0x01FEu;
              case 0x9011E2FCu: return ordinal==0x01FFu;
              case 0x9011E0FCu: return ordinal==0x0204u;
              case 0x9011D7CCu: return ordinal==0x0208u;
              case 0x9011D76Cu: return ordinal==0x020Au;
              case 0x9011D7FCu: return ordinal==0x020Bu;
              case 0x9011D6FCu: return ordinal==0x020Cu;
              case 0x9011D73Cu: return ordinal==0x020Du;
              case 0x9011DD5Cu: return ordinal==0x020Fu;
              case 0x9011D54Cu: return ordinal==0x0210u;
              case 0x9011D70Cu: return ordinal==0x0211u;
              case 0x9011D6DCu: return ordinal==0x0212u;
              case 0x9011D7ECu: return ordinal==0x0214u;
              case 0x9011D7DCu: return ordinal==0x0215u;
              case 0x9011D72Cu: return ordinal==0x0216u;
              case 0x9011D88Cu: return ordinal==0x0219u;
              case 0x9011D89Cu: return ordinal==0x021Au;
              case 0x9011D71Cu: return ordinal==0x021Bu;
              case 0x9011D7ACu: return ordinal==0x021Cu;
              case 0x9011DC1Cu: return ordinal==0x021Fu;
              case 0x9011D8ECu: return ordinal==0x0220u;
              case 0x9011D79Cu: return ordinal==0x0221u;
              case 0x9011D8ACu: return ordinal==0x0223u;
              case 0x9011D80Cu: return ordinal==0x0224u;
              case 0x9011D74Cu: return ordinal==0x022Cu;
              case 0x9011DB8Cu: return ordinal==0x0230u;
              case 0x9011DB2Cu: return ordinal==0x0231u;
              case 0x9011DB3Cu: return ordinal==0x0232u;
              case 0x9011DB9Cu: return ordinal==0x0233u;
              case 0x9011DBACu: return ordinal==0x0234u;
              case 0x9011DB1Cu: return ordinal==0x0235u;
              case 0x9011DAFCu: return ordinal==0x0237u;
              case 0x9011DB0Cu: return ordinal==0x0238u;
              case 0x9011DBCCu: return ordinal==0x0239u;
              case 0x9011DBBCu: return ordinal==0x023Au;
              case 0x9011DB4Cu: return ordinal==0x023Cu;
              case 0x9011DB5Cu: return ordinal==0x023Du;
              case 0x9011DF0Cu: return ordinal==0x0244u;
              case 0x9011D4FCu: return ordinal==0x0245u;
              case 0x9011D50Cu: return ordinal==0x0246u;
              case 0x9011DEECu: return ordinal==0x0248u;
              case 0x9011DF1Cu: return ordinal==0x0249u;
              case 0x9011D46Cu: return ordinal==0x024Bu;
              case 0x9011D45Cu: return ordinal==0x024Cu;
              case 0x9011DAECu: return ordinal==0x0250u;
              case 0x9011D8DCu: return ordinal==0x0255u;
              case 0x9011D7BCu: return ordinal==0x0256u;
              case 0x9011DA9Cu: return ordinal==0x0259u;
              case 0x9011DADCu: return ordinal==0x025Au;
              case 0x9011DAACu: return ordinal==0x025Cu;
              case 0x9011DABCu: return ordinal==0x025Du;
              case 0x9011DA8Cu: return ordinal==0x025Eu;
              case 0x9011DACCu: return ordinal==0x0279u;
              case 0x9011E32Cu: return ordinal==0x0282u;
              case 0x9011DA4Cu: return ordinal==0x028Bu;
              case 0x9011DA7Cu: return ordinal==0x028Eu;
              case 0x9011DA5Cu: return ordinal==0x0291u;
              case 0x9011DEFCu: return ordinal==0x0299u;
              case 0x9011DEACu: return ordinal==0x02BEu;
              case 0x9011DEBCu: return ordinal==0x02C0u;
              case 0x9011DE2Cu: return ordinal==0x02CFu;
              case 0x9011DE7Cu: return ordinal==0x02D1u;
              case 0x9011DE6Cu: return ordinal==0x02D6u;
              case 0x9011DD6Cu: return ordinal==0x02E9u;
              case 0x9011E05Cu: return ordinal==0x02F2u;
              case 0x9011E0BCu: return ordinal==0x0315u;
              case 0x9011E07Cu: return ordinal==0x031Bu;
              case 0x9011DD2Cu: return ordinal==0x031Eu;
              case 0x9011D5BCu: return ordinal==0x0320u;
              case 0x9011D60Cu: return ordinal==0x0322u;
              case 0x9011D65Cu: return ordinal==0x0325u;
              case 0x9011D5ACu: return ordinal==0x0326u;
              case 0x9011DD0Cu: return ordinal==0x0327u;
              case 0x9011DCBCu: return ordinal==0x032Au;
              case 0x9011DCCCu: return ordinal==0x032Cu;
              case 0x9011E01Cu: return ordinal==0x032Du;
              case 0x9011DFECu: return ordinal==0x0331u;
              case 0x9011DCDCu: return ordinal==0x0334u;
              case 0x9011D64Cu: return ordinal==0x0336u;
              case 0x9011DCECu: return ordinal==0x0338u;
              case 0x9011E00Cu: return ordinal==0x0339u;
              case 0x9011DD1Cu: return ordinal==0x033Au;
              case 0x9011E23Cu: return ordinal==0x033Bu;
              case 0x9011DFBCu: return ordinal==0x033Cu;
              case 0x9011DFDCu: return ordinal==0x033Fu;
              case 0x9011D56Cu: return ordinal==0x0340u;
              case 0x9011E24Cu: return ordinal==0x0342u;
              case 0x9011DFACu: return ordinal==0x0346u;
              case 0x9011E15Cu: return ordinal==0x0347u;
              case 0x9011E14Cu: return ordinal==0x0348u;
              case 0x9011D5CCu: return ordinal==0x0349u;
              case 0x9011DFCCu: return ordinal==0x034Au;
              case 0x9011D63Cu: return ordinal==0x034Bu;
              case 0x9011D57Cu: return ordinal==0x034Cu;
              case 0x9011D55Cu: return ordinal==0x034Eu;
              case 0x9011D5FCu: return ordinal==0x034Fu;
              case 0x9011D66Cu: return ordinal==0x0350u;
              case 0x9011D5ECu: return ordinal==0x0353u;
              case 0x9011D58Cu: return ordinal==0x0355u;
              case 0x9011DC5Cu: return ordinal==0x0357u;
              case 0x9011DC6Cu: return ordinal==0x0358u;
              case 0x9011DC7Cu: return ordinal==0x0359u;
              case 0x9011DC8Cu: return ordinal==0x035Au;
              case 0x9011D61Cu: return ordinal==0x035Fu;
              case 0x9011D59Cu: return ordinal==0x0361u;
              case 0x9011DF9Cu: return ordinal==0x0362u;
              case 0x9011E0DCu: return ordinal==0x0363u;
              case 0x9011E09Cu: return ordinal==0x0364u;
              case 0x9011DFFCu: return ordinal==0x0373u;
              case 0x9011E0ECu: return ordinal==0x0377u;
              case 0x9011E10Cu: return ordinal==0x0379u;
              case 0x9011E11Cu: return ordinal==0x037Au;
              case 0x9011E12Cu: return ordinal==0x037Bu;
              case 0x9011E13Cu: return ordinal==0x037Cu;
              case 0x9011E06Cu: return ordinal==0x037Eu;
              case 0x9011E03Cu: return ordinal==0x038Au;
              case 0x9011E0ACu: return ordinal==0x0391u;
              case 0x9011E02Cu: return ordinal==0x0395u;
              case 0x9011E25Cu: return ordinal==0x0397u;
              case 0x9011DC9Cu: return ordinal==0x039Eu;
              case 0x9011DE5Cu: return ordinal==0x03BEu;
              case 0x9011D75Cu: return ordinal==0x03C3u;
              case 0x9011D6BCu: return ordinal==0x03C9u;
              case 0x9011DCFCu: return ordinal==0x03E2u;
              case 0x9011E17Cu: return ordinal==0x03EEu;
              case 0x9011E18Cu: return ordinal==0x03EFu;
              case 0x9011DA6Cu: return ordinal==0x0414u;
              case 0x9011E19Cu: return ordinal==0x0419u;
              case 0x9011E1BCu: return ordinal==0x041Bu;
              case 0x9011E1ACu: return ordinal==0x042Bu;
              case 0x9011E26Cu: return ordinal==0x0436u;
              case 0x9011D6CCu: return ordinal==0x0438u;
              case 0x9011D67Cu: return ordinal==0x043Au;
              case 0x9011E2ACu: return ordinal==0x0440u;
              case 0x9011E28Cu: return ordinal==0x0460u;
              case 0x9011D4ECu: return ordinal==0x0468u;
              case 0x9011D53Cu: return ordinal==0x046Au;
              case 0x9011DEDCu: return ordinal==0x047Du;
              case 0x9011D47Cu: return ordinal==0x0489u;
              case 0x9011D48Cu: return ordinal==0x048Au;
              case 0x9011D49Cu: return ordinal==0x048Bu;
              case 0x9011D6ECu: return ordinal==0x0492u;
              case 0x9011D9CCu: return ordinal==0x04A8u;
              case 0x9011DD8Cu: return ordinal==0x04AAu;
              case 0x9011DD9Cu: return ordinal==0x04ABu;
              case 0x9011E27Cu: return ordinal==0x04ACu;
              case 0x9011D78Cu: return ordinal==0x04F0u;
              case 0x9011D8BCu: return ordinal==0x04F7u;
              case 0x9011D8CCu: return ordinal==0x04F8u;
              case 0x9011DB7Cu: return ordinal==0x051Cu;
              case 0x9011DB6Cu: return ordinal==0x051Du;
              case 0x9011DCACu: return ordinal==0x0527u;
              case 0x9011E2DCu: return ordinal==0x0532u;
              case 0x9011DBECu: return ordinal==0x054Bu;
              case 0x9011DECCu: return ordinal==0x059Cu;
              case 0x9011D81Cu: return ordinal==0x061Du;
              case 0x9011D82Cu: return ordinal==0x061Eu;
              case 0x9011D83Cu: return ordinal==0x061Fu;
              case 0x9011DF3Cu: return ordinal==0x0642u;
              case 0x9011DF4Cu: return ordinal==0x0643u;
              case 0x9011DF2Cu: return ordinal==0x0648u;
              case 0x9011DE8Cu: return ordinal==0x06A4u;
              case 0x9011DE4Cu: return ordinal==0x06A5u;
              case 0x9011DE3Cu: return ordinal==0x06A8u;
              case 0x9011D84Cu: return ordinal==0x070Bu;
              case 0x9011E2CCu: return ordinal==0x070Eu;
              case 0x9011D85Cu: return ordinal==0x070Fu;
              case 0x9011D86Cu: return ordinal==0x0710u;
              case 0x9011D87Cu: return ordinal==0x0711u;
              case 0x9011DC0Cu: return ordinal==0x0771u;
              case 0x9011DA1Cu: return ordinal==0x07D9u;
              case 0x9011DE9Cu: return ordinal==0x07DBu;
              case 0x9011E08Cu: return ordinal==0x0814u;
              case 0x9011D62Cu: return ordinal==0x082Au;
              case 0x9011D96Cu: return ordinal==0x083Au;
              case 0x9011DF6Cu: return ordinal==0x083Bu;
              case 0x9011DBFCu: return ordinal==0x0848u;
              case 0x9011D95Cu: return ordinal==0x085Au;
              case 0x9011D90Cu: return ordinal==0x0866u;
              case 0x9011D91Cu: return ordinal==0x0867u;
              case 0x9011D94Cu: return ordinal==0x0868u;
              case 0x9011D92Cu: return ordinal==0x0869u;
              case 0x9011D93Cu: return ordinal==0x086Au;
              case 0x9011D97Cu: return ordinal==0x0872u;
              case 0x9011E04Cu: return ordinal==0x0878u;
              case 0x9011E0CCu: return ordinal==0x087Du;
              case 0x9011E2BCu: return ordinal==0x0AEBu;
              case 0x9011DBDCu: return ordinal==0x0AECu;
              case 0x9011DDDCu: return ordinal==0x0AF7u;
              case 0x9011DA0Cu: return ordinal==0x0B22u;
              case 0x9011DA2Cu: return ordinal==0x0B24u;
              case 0x9011DF8Cu: return ordinal==0x0B2Au;
              case 0x9011E29Cu: return ordinal==0x0B34u;
              case 0x9011DDCCu: return ordinal==0x0B44u;
              case 0x9011DF7Cu: return ordinal==0x0B45u;
              case 0x9011D69Cu: return ordinal==0x0B46u;
              case 0x9011D77Cu: return ordinal==0x0B48u;
              default: return false;
            }
          }
          if (binary.GetBaseAddress()==0x916D0000u && binary.GetImageSize()==94208u && binary.GetEntryPoint()==0x916D7230u) {
            switch (sym.address) {
              case 0x916D80B4u: return ordinal==0x0193u;
              case 0x916D7FD4u: return ordinal==0x0196u;
              case 0x916D8014u: return ordinal==0x0199u;
              case 0x916D7F94u: return ordinal==0x01A5u;
              case 0x916D7FA4u: return ordinal==0x01A6u;
              case 0x916D8234u: return ordinal==0x01CDu;
              case 0x916D7DB4u: return ordinal==0x01CFu;
              case 0x916D7E94u: return ordinal==0x01E5u;
              case 0x916D7E24u: return ordinal==0x01E6u;
              case 0x916D8294u: return ordinal==0x01EAu;
              case 0x916D8284u: return ordinal==0x01EBu;
              case 0x916D8264u: return ordinal==0x01ECu;
              case 0x916D8274u: return ordinal==0x01EDu;
              case 0x916D7FE4u: return ordinal==0x01F5u;
              case 0x916D7ED4u: return ordinal==0x01F8u;
              case 0x916D7EE4u: return ordinal==0x020Fu;
              case 0x916D8194u: return ordinal==0x0210u;
              case 0x916D7FF4u: return ordinal==0x0245u;
              case 0x916D81E4u: return ordinal==0x0246u;
              case 0x916D8254u: return ordinal==0x024Bu;
              case 0x916D8244u: return ordinal==0x024Cu;
              case 0x916D7F04u: return ordinal==0x0250u;
              case 0x916D7F34u: return ordinal==0x025Du;
              case 0x916D7F54u: return ordinal==0x028Au;
              case 0x916D7F64u: return ordinal==0x028Bu;
              case 0x916D7FC4u: return ordinal==0x02E9u;
              case 0x916D7E44u: return ordinal==0x0315u;
              case 0x916D8144u: return ordinal==0x031Bu;
              case 0x916D7E34u: return ordinal==0x031Eu;
              case 0x916D80A4u: return ordinal==0x0320u;
              case 0x916D80E4u: return ordinal==0x0322u;
              case 0x916D8124u: return ordinal==0x0325u;
              case 0x916D8094u: return ordinal==0x0326u;
              case 0x916D7E64u: return ordinal==0x032Au;
              case 0x916D7D74u: return ordinal==0x0331u;
              case 0x916D8114u: return ordinal==0x0336u;
              case 0x916D8024u: return ordinal==0x033Bu;
              case 0x916D7EF4u: return ordinal==0x033Cu;
              case 0x916D7D44u: return ordinal==0x033Fu;
              case 0x916D8054u: return ordinal==0x0340u;
              case 0x916D8034u: return ordinal==0x0342u;
              case 0x916D7F84u: return ordinal==0x0346u;
              case 0x916D8004u: return ordinal==0x0349u;
              case 0x916D8184u: return ordinal==0x034Au;
              case 0x916D8104u: return ordinal==0x034Bu;
              case 0x916D8064u: return ordinal==0x034Cu;
              case 0x916D8044u: return ordinal==0x034Eu;
              case 0x916D80D4u: return ordinal==0x034Fu;
              case 0x916D8134u: return ordinal==0x0350u;
              case 0x916D80C4u: return ordinal==0x0353u;
              case 0x916D8074u: return ordinal==0x0355u;
              case 0x916D8174u: return ordinal==0x0357u;
              case 0x916D7F74u: return ordinal==0x0358u;
              case 0x916D8164u: return ordinal==0x0359u;
              case 0x916D81C4u: return ordinal==0x035Au;
              case 0x916D7D34u: return ordinal==0x035Fu;
              case 0x916D8084u: return ordinal==0x0361u;
              case 0x916D8154u: return ordinal==0x0362u;
              case 0x916D7F44u: return ordinal==0x0364u;
              case 0x916D81A4u: return ordinal==0x0371u;
              case 0x916D81B4u: return ordinal==0x0372u;
              case 0x916D7E54u: return ordinal==0x0388u;
              case 0x916D7E74u: return ordinal==0x038Au;
              case 0x916D7E84u: return ordinal==0x0395u;
              case 0x916D7D64u: return ordinal==0x0397u;
              case 0x916D7D84u: return ordinal==0x03D2u;
              case 0x916D7EC4u: return ordinal==0x0414u;
              case 0x916D7FB4u: return ordinal==0x0438u;
              case 0x916D7E14u: return ordinal==0x043Au;
              case 0x916D7D54u: return ordinal==0x04C1u;
              case 0x916D7D94u: return ordinal==0x050Du;
              case 0x916D7DC4u: return ordinal==0x0618u;
              case 0x916D7F14u: return ordinal==0x0619u;
              case 0x916D8204u: return ordinal==0x0620u;
              case 0x916D8224u: return ordinal==0x0629u;
              case 0x916D8214u: return ordinal==0x062Au;
              case 0x916D7E04u: return ordinal==0x062Du;
              case 0x916D7DE4u: return ordinal==0x0631u;
              case 0x916D81D4u: return ordinal==0x0632u;
              case 0x916D7DD4u: return ordinal==0x0634u;
              case 0x916D7DA4u: return ordinal==0x0636u;
              case 0x916D7DF4u: return ordinal==0x0638u;
              case 0x916D7EB4u: return ordinal==0x0639u;
              case 0x916D7EA4u: return ordinal==0x0645u;
              case 0x916D81F4u: return ordinal==0x06A5u;
              case 0x916D80F4u: return ordinal==0x082Au;
              case 0x916D7F24u: return ordinal==0x0B46u;
              default: return false;
            }
          }
          if (binary.GetBaseAddress()==0x917D0000u && binary.GetImageSize()==114688u && binary.GetEntryPoint()==0x917DFBA8u) {
            switch (sym.address) {
              case 0x917E0998u: return ordinal==0x0193u;
              case 0x917E08C8u: return ordinal==0x0196u;
              case 0x917E0758u: return ordinal==0x019Bu;
              case 0x917E0788u: return ordinal==0x019Cu;
              case 0x917E0908u: return ordinal==0x019Du;
              case 0x917E0598u: return ordinal==0x019Eu;
              case 0x917E0768u: return ordinal==0x01C0u;
              case 0x917E0828u: return ordinal==0x01C1u;
              case 0x917E0748u: return ordinal==0x01CFu;
              case 0x917E0678u: return ordinal==0x01EAu;
              case 0x917E0A18u: return ordinal==0x01EBu;
              case 0x917E0668u: return ordinal==0x01ECu;
              case 0x917E04A8u: return ordinal==0x01F4u;
              case 0x917E08D8u: return ordinal==0x01F5u;
              case 0x917E0918u: return ordinal==0x020Bu;
              case 0x917E08E8u: return ordinal==0x0245u;
              case 0x917E0898u: return ordinal==0x024Bu;
              case 0x917E0888u: return ordinal==0x024Cu;
              case 0x917E0848u: return ordinal==0x031Eu;
              case 0x917E0988u: return ordinal==0x0320u;
              case 0x917E09C8u: return ordinal==0x0322u;
              case 0x917E09F8u: return ordinal==0x0325u;
              case 0x917E0978u: return ordinal==0x0326u;
              case 0x917E0798u: return ordinal==0x0327u;
              case 0x917E0728u: return ordinal==0x0329u;
              case 0x917E0518u: return ordinal==0x032Au;
              case 0x917E0738u: return ordinal==0x032Eu;
              case 0x917E06B8u: return ordinal==0x0330u;
              case 0x917E05F8u: return ordinal==0x0331u;
              case 0x917E0608u: return ordinal==0x0332u;
              case 0x917E0718u: return ordinal==0x0335u;
              case 0x917E06D8u: return ordinal==0x0336u;
              case 0x917E0618u: return ordinal==0x0338u;
              case 0x917E07D8u: return ordinal==0x033Au;
              case 0x917E05C8u: return ordinal==0x033Bu;
              case 0x917E0578u: return ordinal==0x033Cu;
              case 0x917E0508u: return ordinal==0x033Fu;
              case 0x917E0938u: return ordinal==0x0340u;
              case 0x917E05D8u: return ordinal==0x0342u;
              case 0x917E05E8u: return ordinal==0x0344u;
              case 0x917E0568u: return ordinal==0x0346u;
              case 0x917E0558u: return ordinal==0x0348u;
              case 0x917E08F8u: return ordinal==0x0349u;
              case 0x917E08B8u: return ordinal==0x034Au;
              case 0x917E09E8u: return ordinal==0x034Bu;
              case 0x917E0948u: return ordinal==0x034Cu;
              case 0x917E0928u: return ordinal==0x034Eu;
              case 0x917E09B8u: return ordinal==0x034Fu;
              case 0x917E0A08u: return ordinal==0x0350u;
              case 0x917E09A8u: return ordinal==0x0353u;
              case 0x917E0958u: return ordinal==0x0355u;
              case 0x917E0588u: return ordinal==0x0357u;
              case 0x917E0538u: return ordinal==0x0358u;
              case 0x917E0528u: return ordinal==0x0359u;
              case 0x917E04F8u: return ordinal==0x035Fu;
              case 0x917E0968u: return ordinal==0x0361u;
              case 0x917E08A8u: return ordinal==0x0362u;
              case 0x917E07F8u: return ordinal==0x0364u;
              case 0x917E05A8u: return ordinal==0x0371u;
              case 0x917E04C8u: return ordinal==0x0379u;
              case 0x917E04D8u: return ordinal==0x037Au;
              case 0x917E04E8u: return ordinal==0x037Bu;
              case 0x917E0548u: return ordinal==0x037Cu;
              case 0x917E07E8u: return ordinal==0x037Fu;
              case 0x917E06A8u: return ordinal==0x0384u;
              case 0x917E0698u: return ordinal==0x0385u;
              case 0x917E0778u: return ordinal==0x038Cu;
              case 0x917E0708u: return ordinal==0x0396u;
              case 0x917E0648u: return ordinal==0x0399u;
              case 0x917E0658u: return ordinal==0x039Cu;
              case 0x917E0808u: return ordinal==0x039Du;
              case 0x917E05B8u: return ordinal==0x03A6u;
              case 0x917E06E8u: return ordinal==0x03B1u;
              case 0x917E04B8u: return ordinal==0x03B4u;
              case 0x917E0838u: return ordinal==0x03D2u;
              case 0x917E06F8u: return ordinal==0x03DFu;
              case 0x917E0498u: return ordinal==0x0438u;
              case 0x917E0858u: return ordinal==0x0460u;
              case 0x917E0638u: return ordinal==0x0464u;
              case 0x917E0628u: return ordinal==0x0468u;
              case 0x917E0818u: return ordinal==0x050Du;
              case 0x917E0878u: return ordinal==0x057Fu;
              case 0x917E07C8u: return ordinal==0x0580u;
              case 0x917E07B8u: return ordinal==0x0581u;
              case 0x917E0688u: return ordinal==0x0582u;
              case 0x917E06C8u: return ordinal==0x0583u;
              case 0x917E0868u: return ordinal==0x05F9u;
              case 0x917E07A8u: return ordinal==0x05FAu;
              case 0x917E09D8u: return ordinal==0x082Au;
              default: return false;
            }
          }
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==319488u && binary.GetEntryPoint()==0x9011C6C0u) {
            switch (sym.address) {
              case 0x90126970u: return ordinal==0x0001u;
              case 0x90126980u: return ordinal==0x0002u;
              case 0x90126990u: return ordinal==0x0070u;
              case 0x901265C0u: return ordinal==0x0135u;
              case 0x901265D0u: return ordinal==0x0136u;
              case 0x90126240u: return ordinal==0x0193u;
              case 0x90126300u: return ordinal==0x0196u;
              case 0x90126330u: return ordinal==0x0199u;
              case 0x90125F50u: return ordinal==0x01A5u;
              case 0x90125F60u: return ordinal==0x01A6u;
              case 0x90126920u: return ordinal==0x01C5u;
              case 0x90126420u: return ordinal==0x01CBu;
              case 0x901260E0u: return ordinal==0x01CDu;
              case 0x901260F0u: return ordinal==0x01CEu;
              case 0x90126060u: return ordinal==0x01CFu;
              case 0x90126070u: return ordinal==0x01E5u;
              case 0x90125EB0u: return ordinal==0x01E8u;
              case 0x90126020u: return ordinal==0x01EAu;
              case 0x90126560u: return ordinal==0x01EBu;
              case 0x90126040u: return ordinal==0x01ECu;
              case 0x90126550u: return ordinal==0x01EDu;
              case 0x90126580u: return ordinal==0x01F4u;
              case 0x901265B0u: return ordinal==0x01F7u;
              case 0x90125E40u: return ordinal==0x01F8u;
              case 0x901267D0u: return ordinal==0x01FEu;
              case 0x90126760u: return ordinal==0x01FFu;
              case 0x90126530u: return ordinal==0x0204u;
              case 0x901260C0u: return ordinal==0x020Au;
              case 0x90126830u: return ordinal==0x020Cu;
              case 0x90125EF0u: return ordinal==0x020Fu;
              case 0x90125E80u: return ordinal==0x0210u;
              case 0x901260D0u: return ordinal==0x0219u;
              case 0x90126090u: return ordinal==0x021Au;
              case 0x90126370u: return ordinal==0x021Eu;
              case 0x901268A0u: return ordinal==0x0221u;
              case 0x90126110u: return ordinal==0x0222u;
              case 0x90126100u: return ordinal==0x0228u;
              case 0x901266D0u: return ordinal==0x022Au;
              case 0x90126890u: return ordinal==0x0231u;
              case 0x90126880u: return ordinal==0x0232u;
              case 0x901260B0u: return ordinal==0x0236u;
              case 0x90126320u: return ordinal==0x0245u;
              case 0x90126310u: return ordinal==0x0246u;
              case 0x901261B0u: return ordinal==0x024Bu;
              case 0x901261A0u: return ordinal==0x024Cu;
              case 0x901266C0u: return ordinal==0x0250u;
              case 0x90126840u: return ordinal==0x0255u;
              case 0x90125FB0u: return ordinal==0x025Au;
              case 0x90125FF0u: return ordinal==0x0271u;
              case 0x90126750u: return ordinal==0x0279u;
              case 0x90126930u: return ordinal==0x0282u;
              case 0x90125F00u: return ordinal==0x028Au;
              case 0x90125EA0u: return ordinal==0x028Bu;
              case 0x90125E90u: return ordinal==0x0291u;
              case 0x90126710u: return ordinal==0x02B6u;
              case 0x90126700u: return ordinal==0x02B9u;
              case 0x90126010u: return ordinal==0x02C3u;
              case 0x90126480u: return ordinal==0x02C7u;
              case 0x90126460u: return ordinal==0x02D1u;
              case 0x90126470u: return ordinal==0x02D4u;
              case 0x901260A0u: return ordinal==0x02E8u;
              case 0x90126000u: return ordinal==0x02E9u;
              case 0x901266E0u: return ordinal==0x02EEu;
              case 0x901268B0u: return ordinal==0x02EFu;
              case 0x90125F80u: return ordinal==0x02F0u;
              case 0x90125ED0u: return ordinal==0x02F2u;
              case 0x90126740u: return ordinal==0x02F3u;
              case 0x90126490u: return ordinal==0x02F9u;
              case 0x90125F70u: return ordinal==0x02FBu;
              case 0x90126720u: return ordinal==0x02FCu;
              case 0x901268D0u: return ordinal==0x030Au;
              case 0x901268C0u: return ordinal==0x0315u;
              case 0x901262D0u: return ordinal==0x031Bu;
              case 0x901262C0u: return ordinal==0x031Eu;
              case 0x90126220u: return ordinal==0x0320u;
              case 0x90126270u: return ordinal==0x0322u;
              case 0x901262A0u: return ordinal==0x0325u;
              case 0x90125F40u: return ordinal==0x0326u;
              case 0x901264E0u: return ordinal==0x0327u;
              case 0x901263B0u: return ordinal==0x0328u;
              case 0x90125DF0u: return ordinal==0x0329u;
              case 0x90125D60u: return ordinal==0x032Au;
              case 0x90126940u: return ordinal==0x032Du;
              case 0x901264F0u: return ordinal==0x0331u;
              case 0x90126360u: return ordinal==0x0332u;
              case 0x901263A0u: return ordinal==0x0334u;
              case 0x90125DE0u: return ordinal==0x0335u;
              case 0x90125DD0u: return ordinal==0x0336u;
              case 0x90126050u: return ordinal==0x0337u;
              case 0x90125E00u: return ordinal==0x0338u;
              case 0x90126950u: return ordinal==0x0339u;
              case 0x90126500u: return ordinal==0x033Au;
              case 0x90126850u: return ordinal==0x033Bu;
              case 0x90125E70u: return ordinal==0x033Cu;
              case 0x90125D50u: return ordinal==0x033Fu;
              case 0x901261E0u: return ordinal==0x0340u;
              case 0x90126860u: return ordinal==0x0342u;
              case 0x90125E60u: return ordinal==0x0346u;
              case 0x90125E30u: return ordinal==0x0348u;
              case 0x90126230u: return ordinal==0x0349u;
              case 0x901263E0u: return ordinal==0x034Au;
              case 0x90126290u: return ordinal==0x034Bu;
              case 0x901261F0u: return ordinal==0x034Cu;
              case 0x901261D0u: return ordinal==0x034Eu;
              case 0x90126260u: return ordinal==0x034Fu;
              case 0x901262B0u: return ordinal==0x0350u;
              case 0x90126250u: return ordinal==0x0353u;
              case 0x90126200u: return ordinal==0x0355u;
              case 0x901262F0u: return ordinal==0x0357u;
              case 0x90125E10u: return ordinal==0x0358u;
              case 0x901262E0u: return ordinal==0x0359u;
              case 0x901264C0u: return ordinal==0x035Au;
              case 0x90125F30u: return ordinal==0x035Bu;
              case 0x90126380u: return ordinal==0x035Eu;
              case 0x90125D40u: return ordinal==0x035Fu;
              case 0x90126210u: return ordinal==0x0361u;
              case 0x901261C0u: return ordinal==0x0362u;
              case 0x90125DC0u: return ordinal==0x0364u;
              case 0x90125DB0u: return ordinal==0x0368u;
              case 0x90126400u: return ordinal==0x036Au;
              case 0x90126540u: return ordinal==0x036Eu;
              case 0x90126440u: return ordinal==0x0371u;
              case 0x90125F10u: return ordinal==0x0372u;
              case 0x90125D80u: return ordinal==0x0379u;
              case 0x90125D90u: return ordinal==0x037Au;
              case 0x90125DA0u: return ordinal==0x037Bu;
              case 0x90125E20u: return ordinal==0x037Cu;
              case 0x90126390u: return ordinal==0x0384u;
              case 0x901263F0u: return ordinal==0x038Cu;
              case 0x90126520u: return ordinal==0x0391u;
              case 0x901268F0u: return ordinal==0x0392u;
              case 0x901264B0u: return ordinal==0x0393u;
              case 0x90126960u: return ordinal==0x0395u;
              case 0x90126870u: return ordinal==0x0397u;
              case 0x901264D0u: return ordinal==0x039Du;
              case 0x90125F20u: return ordinal==0x039Eu;
              case 0x90126410u: return ordinal==0x03E4u;
              case 0x901263C0u: return ordinal==0x03E5u;
              case 0x90126430u: return ordinal==0x03E6u;
              case 0x90126350u: return ordinal==0x03E7u;
              case 0x90126590u: return ordinal==0x03EEu;
              case 0x901265A0u: return ordinal==0x03EFu;
              case 0x901268E0u: return ordinal==0x0410u;
              case 0x90125E50u: return ordinal==0x0414u;
              case 0x90126340u: return ordinal==0x0415u;
              case 0x90126570u: return ordinal==0x0419u;
              case 0x90126600u: return ordinal==0x041Bu;
              case 0x90125FC0u: return ordinal==0x041Cu;
              case 0x90125FD0u: return ordinal==0x0427u;
              case 0x901265F0u: return ordinal==0x042Bu;
              case 0x90126120u: return ordinal==0x0438u;
              case 0x901265E0u: return ordinal==0x043Au;
              case 0x90126080u: return ordinal==0x043Bu;
              case 0x90125FE0u: return ordinal==0x0447u;
              case 0x90126910u: return ordinal==0x0449u;
              case 0x90126900u: return ordinal==0x044Au;
              case 0x90125EC0u: return ordinal==0x0467u;
              case 0x90126730u: return ordinal==0x0468u;
              case 0x901267B0u: return ordinal==0x0469u;
              case 0x90126450u: return ordinal==0x04B9u;
              case 0x901267C0u: return ordinal==0x04F3u;
              case 0x90126190u: return ordinal==0x0646u;
              case 0x90126140u: return ordinal==0x0647u;
              case 0x90126130u: return ordinal==0x070Cu;
              case 0x90126820u: return ordinal==0x070Du;
              case 0x901263D0u: return ordinal==0x07DBu;
              case 0x901266F0u: return ordinal==0x0802u;
              case 0x90125D30u: return ordinal==0x0803u;
              case 0x90125D70u: return ordinal==0x0804u;
              case 0x90125D20u: return ordinal==0x0805u;
              case 0x90126510u: return ordinal==0x0814u;
              case 0x90126280u: return ordinal==0x082Au;
              case 0x90125F90u: return ordinal==0x0834u;
              case 0x90125FA0u: return ordinal==0x0835u;
              case 0x90125EE0u: return ordinal==0x083Au;
              case 0x901267F0u: return ordinal==0x083Du;
              case 0x90126800u: return ordinal==0x083Eu;
              case 0x901267A0u: return ordinal==0x08A2u;
              case 0x901267E0u: return ordinal==0x08A3u;
              case 0x90126780u: return ordinal==0x08AAu;
              case 0x90126790u: return ordinal==0x08D0u;
              case 0x90126770u: return ordinal==0x08D2u;
              case 0x901264A0u: return ordinal==0x0AEAu;
              case 0x90126180u: return ordinal==0x0B2Cu;
              case 0x90126170u: return ordinal==0x0B2Du;
              case 0x90126160u: return ordinal==0x0B30u;
              case 0x90126150u: return ordinal==0x0B31u;
              case 0x90126810u: return ordinal==0x0B38u;
              case 0x90126030u: return ordinal==0x0B46u;
              default: return false;
            }
          }
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==114688u && binary.GetEntryPoint()==0x901094A8u) {
            switch (sym.address) {
              case 0x9010C608u: return ordinal==0x013Bu;
              case 0x9010C8C8u: return ordinal==0x0193u;
              case 0x9010C7A8u: return ordinal==0x0196u;
              case 0x9010C7E8u: return ordinal==0x0199u;
              case 0x9010C528u: return ordinal==0x01A5u;
              case 0x9010C538u: return ordinal==0x01A6u;
              case 0x9010C708u: return ordinal==0x01CEu;
              case 0x9010C828u: return ordinal==0x01EAu;
              case 0x9010CAE8u: return ordinal==0x01EBu;
              case 0x9010C9E8u: return ordinal==0x01ECu;
              case 0x9010CAD8u: return ordinal==0x01EDu;
              case 0x9010C588u: return ordinal==0x01F4u;
              case 0x9010C5F8u: return ordinal==0x01F8u;
              case 0x9010C558u: return ordinal==0x020Au;
              case 0x9010C548u: return ordinal==0x020Bu;
              case 0x9010C6A8u: return ordinal==0x020Fu;
              case 0x9010C6B8u: return ordinal==0x0210u;
              case 0x9010CBD8u: return ordinal==0x0230u;
              case 0x9010CA78u: return ordinal==0x0231u;
              case 0x9010CA68u: return ordinal==0x0232u;
              case 0x9010CBC8u: return ordinal==0x0234u;
              case 0x9010C9C8u: return ordinal==0x0235u;
              case 0x9010C678u: return ordinal==0x0244u;
              case 0x9010C7C8u: return ordinal==0x0245u;
              case 0x9010C7B8u: return ordinal==0x0246u;
              case 0x9010C838u: return ordinal==0x0248u;
              case 0x9010C668u: return ordinal==0x0249u;
              case 0x9010C788u: return ordinal==0x024Bu;
              case 0x9010C778u: return ordinal==0x024Cu;
              case 0x9010C6E8u: return ordinal==0x0250u;
              case 0x9010C6F8u: return ordinal==0x025Du;
              case 0x9010C9D8u: return ordinal==0x025Eu;
              case 0x9010CC38u: return ordinal==0x0282u;
              case 0x9010C9B8u: return ordinal==0x028Au;
              case 0x9010C7F8u: return ordinal==0x028Bu;
              case 0x9010C688u: return ordinal==0x0299u;
              case 0x9010C818u: return ordinal==0x02CBu;
              case 0x9010C848u: return ordinal==0x02CFu;
              case 0x9010C518u: return ordinal==0x02E9u;
              case 0x9010CC28u: return ordinal==0x02F0u;
              case 0x9010CC18u: return ordinal==0x02F1u;
              case 0x9010CC08u: return ordinal==0x02FBu;
              case 0x9010CBE8u: return ordinal==0x02FCu;
              case 0x9010C968u: return ordinal==0x031Bu;
              case 0x9010C958u: return ordinal==0x031Eu;
              case 0x9010C8B8u: return ordinal==0x0320u;
              case 0x9010C8F8u: return ordinal==0x0322u;
              case 0x9010C938u: return ordinal==0x0325u;
              case 0x9010C718u: return ordinal==0x0326u;
              case 0x9010CB78u: return ordinal==0x0328u;
              case 0x9010C758u: return ordinal==0x0329u;
              case 0x9010C648u: return ordinal==0x032Au;
              case 0x9010CC68u: return ordinal==0x032Du;
              case 0x9010C748u: return ordinal==0x0335u;
              case 0x9010C928u: return ordinal==0x0336u;
              case 0x9010C728u: return ordinal==0x0338u;
              case 0x9010CC78u: return ordinal==0x0339u;
              case 0x9010CB88u: return ordinal==0x033Au;
              case 0x9010CB98u: return ordinal==0x033Bu;
              case 0x9010C628u: return ordinal==0x033Cu;
              case 0x9010C578u: return ordinal==0x033Fu;
              case 0x9010C978u: return ordinal==0x0340u;
              case 0x9010CBA8u: return ordinal==0x0342u;
              case 0x9010CA18u: return ordinal==0x0345u;
              case 0x9010C618u: return ordinal==0x0346u;
              case 0x9010CA98u: return ordinal==0x0348u;
              case 0x9010C7D8u: return ordinal==0x0349u;
              case 0x9010C798u: return ordinal==0x034Au;
              case 0x9010C918u: return ordinal==0x034Bu;
              case 0x9010C988u: return ordinal==0x034Cu;
              case 0x9010C8A8u: return ordinal==0x034Eu;
              case 0x9010C8E8u: return ordinal==0x034Fu;
              case 0x9010C948u: return ordinal==0x0350u;
              case 0x9010C8D8u: return ordinal==0x0353u;
              case 0x9010C888u: return ordinal==0x0355u;
              case 0x9010C9A8u: return ordinal==0x0357u;
              case 0x9010C5C8u: return ordinal==0x0358u;
              case 0x9010C998u: return ordinal==0x0359u;
              case 0x9010CB68u: return ordinal==0x035Au;
              case 0x9010C5E8u: return ordinal==0x035Bu;
              case 0x9010C568u: return ordinal==0x035Fu;
              case 0x9010C898u: return ordinal==0x0361u;
              case 0x9010C768u: return ordinal==0x0362u;
              case 0x9010C598u: return ordinal==0x0364u;
              case 0x9010CC58u: return ordinal==0x0368u;
              case 0x9010CC48u: return ordinal==0x036Au;
              case 0x9010CC88u: return ordinal==0x036Eu;
              case 0x9010C5A8u: return ordinal==0x0371u;
              case 0x9010C5B8u: return ordinal==0x0372u;
              case 0x9010CA28u: return ordinal==0x0379u;
              case 0x9010CA38u: return ordinal==0x037Au;
              case 0x9010CA88u: return ordinal==0x037Cu;
              case 0x9010C738u: return ordinal==0x0393u;
              case 0x9010CBB8u: return ordinal==0x0397u;
              case 0x9010CA48u: return ordinal==0x039Au;
              case 0x9010C5D8u: return ordinal==0x039Eu;
              case 0x9010C6D8u: return ordinal==0x0414u;
              case 0x9010C808u: return ordinal==0x0415u;
              case 0x9010CA58u: return ordinal==0x0435u;
              case 0x9010C698u: return ordinal==0x0438u;
              case 0x9010C9F8u: return ordinal==0x043Au;
              case 0x9010CA08u: return ordinal==0x043Bu;
              case 0x9010CBF8u: return ordinal==0x0468u;
              case 0x9010CAC8u: return ordinal==0x04ACu;
              case 0x9010C868u: return ordinal==0x0648u;
              case 0x9010C658u: return ordinal==0x0654u;
              case 0x9010C638u: return ordinal==0x0657u;
              case 0x9010C6C8u: return ordinal==0x0659u;
              case 0x9010C858u: return ordinal==0x06A4u;
              case 0x9010CAB8u: return ordinal==0x070Eu;
              case 0x9010C878u: return ordinal==0x07DBu;
              case 0x9010C908u: return ordinal==0x082Au;
              case 0x9010CAA8u: return ordinal==0x0AEBu;
              default: return false;
            }
          }
          return false;
        }();
        if (!exact)
          return Err(ErrorCategory::kValidation, "Unverified Metro profile XAM import");
        resolved_name=std::format("sub_{:X}", sym.address);
        state.module_imports[sym.address]={lib_name,ordinal};
        module_import_count++;
      } else if (metro_partition_module_import) {
        const bool exact=[&]() {
          // Xam.Community.xex
          if (binary.GetBaseAddress()==0x91240000u && binary.GetImageSize()==323584u && binary.GetEntryPoint()==0x91246D88u) {
            switch (sym.address) {
              case 0x91284F8Cu: return ordinal==0x01EAu;
              case 0x91284F9Cu: return ordinal==0x01ECu;
              case 0x91284FACu: return ordinal==0x01EDu;
              case 0x91284FBCu: return ordinal==0x024Cu;
              case 0x91284FCCu: return ordinal==0x024Bu;
              case 0x91284FDCu: return ordinal==0x01B1u;
              case 0x91284FECu: return ordinal==0x01B4u;
              case 0x91284FFCu: return ordinal==0x01B2u;
              case 0x9128500Cu: return ordinal==0x01AFu;
              case 0x9128501Cu: return ordinal==0x01F4u;
              case 0x9128502Cu: return ordinal==0x01F7u;
              case 0x9128503Cu: return ordinal==0x01EBu;
              case 0x9128504Cu: return ordinal==0x043Au;
              case 0x9128505Cu: return ordinal==0x042Bu;
              case 0x9128506Cu: return ordinal==0x041Bu;
              case 0x9128508Cu: return ordinal==0x0AFDu;
              case 0x9128509Cu: return ordinal==0x0212u;
              case 0x912850ACu: return ordinal==0x0492u;
              case 0x912850BCu: return ordinal==0x020Cu;
              case 0x912850CCu: return ordinal==0x0211u;
              case 0x912850DCu: return ordinal==0x021Bu;
              case 0x912850ECu: return ordinal==0x0210u;
              case 0x912850FCu: return ordinal==0x0216u;
              case 0x9128510Cu: return ordinal==0x020Du;
              case 0x9128511Cu: return ordinal==0x022Cu;
              case 0x9128512Cu: return ordinal==0x03C3u;
              case 0x9128513Cu: return ordinal==0x020Au;
              case 0x9128514Cu: return ordinal==0x0B48u;
              case 0x9128515Cu: return ordinal==0x04F0u;
              case 0x9128516Cu: return ordinal==0x0221u;
              case 0x9128517Cu: return ordinal==0x021Cu;
              case 0x9128518Cu: return ordinal==0x0256u;
              case 0x9128519Cu: return ordinal==0x0208u;
              case 0x912851ACu: return ordinal==0x0215u;
              case 0x912851BCu: return ordinal==0x0214u;
              case 0x912851CCu: return ordinal==0x020Bu;
              case 0x912851DCu: return ordinal==0x0224u;
              case 0x912851ECu: return ordinal==0x061Du;
              case 0x912851FCu: return ordinal==0x061Eu;
              case 0x9128520Cu: return ordinal==0x061Fu;
              case 0x9128521Cu: return ordinal==0x070Bu;
              case 0x9128522Cu: return ordinal==0x070Fu;
              case 0x9128523Cu: return ordinal==0x0710u;
              case 0x9128524Cu: return ordinal==0x0711u;
              case 0x9128525Cu: return ordinal==0x0219u;
              case 0x9128526Cu: return ordinal==0x021Au;
              case 0x9128527Cu: return ordinal==0x0223u;
              case 0x9128528Cu: return ordinal==0x04F7u;
              case 0x9128529Cu: return ordinal==0x04F8u;
              case 0x912852ACu: return ordinal==0x0255u;
              case 0x912852BCu: return ordinal==0x0220u;
              case 0x912852CCu: return ordinal==0x01FBu;
              case 0x912852DCu: return ordinal==0x01F8u;
              case 0x912852ECu: return ordinal==0x01F5u;
              case 0x912852FCu: return ordinal==0x0B22u;
              case 0x9128530Cu: return ordinal==0x0250u;
              case 0x9128531Cu: return ordinal==0x070Cu;
              case 0x9128532Cu: return ordinal==0x049Fu;
              case 0x9128533Cu: return ordinal==0x0B38u;
              case 0x9128534Cu: return ordinal==0x01CFu;
              case 0x9128535Cu: return ordinal==0x028Au;
              case 0x9128536Cu: return ordinal==0x0213u;
              case 0x9128537Cu: return ordinal==0x0136u;
              case 0x9128538Cu: return ordinal==0x0227u;
              case 0x9128539Cu: return ordinal==0x028Eu;
              case 0x912853ACu: return ordinal==0x0247u;
              case 0x912853BCu: return ordinal==0x022Fu;
              case 0x912853CCu: return ordinal==0x0280u;
              case 0x912853DCu: return ordinal==0x0290u;
              case 0x912853ECu: return ordinal==0x028Bu;
              case 0x912853FCu: return ordinal==0x021Fu;
              case 0x9128540Cu: return ordinal==0x04CAu;
              case 0x9128541Cu: return ordinal==0x0414u;
              case 0x9128542Cu: return ordinal==0x0416u;
              case 0x9128543Cu: return ordinal==0x0415u;
              case 0x9128544Cu: return ordinal==0x041Au;
              case 0x9128545Cu: return ordinal==0x03EEu;
              case 0x9128546Cu: return ordinal==0x03EFu;
              case 0x9128547Cu: return ordinal==0x0419u;
              case 0x9128548Cu: return ordinal==0x0001u;
              case 0x9128549Cu: return ordinal==0x0282u;
              case 0x912854ACu: return ordinal==0x0002u;
              case 0x912854BCu: return ordinal==0x0003u;
              case 0x912854CCu: return ordinal==0x0004u;
              case 0x912854DCu: return ordinal==0x0006u;
              case 0x912854ECu: return ordinal==0x000Bu;
              case 0x912854FCu: return ordinal==0x0010u;
              case 0x9128550Cu: return ordinal==0x0015u;
              case 0x9128551Cu: return ordinal==0x0019u;
              case 0x9128552Cu: return ordinal==0x001Bu;
              case 0x9128553Cu: return ordinal==0x0033u;
              case 0x9128554Cu: return ordinal==0x0034u;
              case 0x9128555Cu: return ordinal==0x0035u;
              case 0x9128556Cu: return ordinal==0x0037u;
              case 0x9128557Cu: return ordinal==0x0038u;
              case 0x9128558Cu: return ordinal==0x0039u;
              case 0x9128559Cu: return ordinal==0x003Cu;
              case 0x912855ACu: return ordinal==0x003Fu;
              case 0x912855BCu: return ordinal==0x0040u;
              case 0x912855CCu: return ordinal==0x0041u;
              case 0x912855DCu: return ordinal==0x0042u;
              case 0x912855ECu: return ordinal==0x0049u;
              case 0x912855FCu: return ordinal==0x0051u;
              default: return false;
            }
          }
          // dashnui.xex
          if (binary.GetBaseAddress()==0x9E510000u && binary.GetImageSize()==3424256u && binary.GetEntryPoint()==0x9E78D458u) {
            switch (sym.address) {
              case 0x9E7FE39Cu: return ordinal==0x0686u;
              case 0x9E7FE3ACu: return ordinal==0x01CFu;
              case 0x9E7FE3BCu: return ordinal==0x07E1u;
              case 0x9E7FE3CCu: return ordinal==0x0870u;
              case 0x9E7FE3DCu: return ordinal==0x0895u;
              case 0x9E7FE3ECu: return ordinal==0x0883u;
              case 0x9E7FE3FCu: return ordinal==0x0881u;
              case 0x9E7FE40Cu: return ordinal==0x0880u;
              case 0x9E7FE41Cu: return ordinal==0x0865u;
              case 0x9E7FE42Cu: return ordinal==0x086Du;
              case 0x9E7FE43Cu: return ordinal==0x03D1u;
              case 0x9E7FE44Cu: return ordinal==0x025Au;
              case 0x9E7FE45Cu: return ordinal==0x0269u;
              case 0x9E7FE46Cu: return ordinal==0x0282u;
              case 0x9E7FE47Cu: return ordinal==0x0869u;
              case 0x9E7FE48Cu: return ordinal==0x0873u;
              case 0x9E7FE49Cu: return ordinal==0x0232u;
              case 0x9E7FE4ACu: return ordinal==0x0231u;
              case 0x9E7FE4BCu: return ordinal==0x02ECu;
              case 0x9E7FE4CCu: return ordinal==0x0482u;
              case 0x9E7FE4DCu: return ordinal==0x0483u;
              case 0x9E7FE4ECu: return ordinal==0x0485u;
              case 0x9E7FE4FCu: return ordinal==0x0484u;
              case 0x9E7FE50Cu: return ordinal==0x086Au;
              case 0x9E7FE51Cu: return ordinal==0x0211u;
              case 0x9E7FE52Cu: return ordinal==0x02B5u;
              case 0x9E7FE53Cu: return ordinal==0x02B7u;
              case 0x9E7FE54Cu: return ordinal==0x02B4u;
              case 0x9E7FE55Cu: return ordinal==0x0849u;
              case 0x9E7FE56Cu: return ordinal==0x020Au;
              case 0x9E7FE57Cu: return ordinal==0x084Au;
              case 0x9E7FE58Cu: return ordinal==0x0863u;
              case 0x9E7FE59Cu: return ordinal==0x028Bu;
              case 0x9E7FE5ACu: return ordinal==0x04F7u;
              case 0x9E7FE5BCu: return ordinal==0x04F8u;
              case 0x9E7FE5CCu: return ordinal==0x0219u;
              case 0x9E7FE5DCu: return ordinal==0x0222u;
              case 0x9E7FE5ECu: return ordinal==0x08DDu;
              case 0x9E7FE5FCu: return ordinal==0x0318u;
              case 0x9E7FE60Cu: return ordinal==0x0885u;
              case 0x9E7FE61Cu: return ordinal==0x0250u;
              case 0x9E7FE62Cu: return ordinal==0x025Du;
              case 0x9E7FE63Cu: return ordinal==0x0271u;
              case 0x9E7FE64Cu: return ordinal==0x0270u;
              case 0x9E7FE65Cu: return ordinal==0x0890u;
              case 0x9E7FE66Cu: return ordinal==0x01F6u;
              case 0x9E7FE67Cu: return ordinal==0x01F4u;
              case 0x9E7FE68Cu: return ordinal==0x01F7u;
              case 0x9E7FE69Cu: return ordinal==0x0210u;
              case 0x9E7FE6ACu: return ordinal==0x01F8u;
              case 0x9E7FE6BCu: return ordinal==0x028Au;
              case 0x9E7FEE7Cu: return ordinal==0x0490u;
              case 0x9E7FEE8Cu: return ordinal==0x048Eu;
              case 0x9E7FEE9Cu: return ordinal==0x01EBu;
              default: return false;
            }
          }
          // dash.ClosedCaptionDll.xex
          if (binary.GetBaseAddress()==0x9A9E0000u && binary.GetImageSize()==1716224u && binary.GetEntryPoint()==0x9AB26CC8u) {
            switch (sym.address) {
              case 0x9AB4489Cu: return ordinal==0x052Du;
              case 0x9AB448ACu: return ordinal==0x052Eu;
              default: return false;
            }
          }
          // dash.natalpregame.xex
          if (binary.GetBaseAddress()==0x9C780000u && binary.GetImageSize()==561152u && binary.GetEntryPoint()==0x9C7833A0u) {
            switch (sym.address) {
              case 0x9C78B41Cu: return ordinal==0x028Du;
              case 0x9C78B42Cu: return ordinal==0x02ECu;
              case 0x9C78B43Cu: return ordinal==0x0890u;
              case 0x9C78B44Cu: return ordinal==0x01F6u;
              case 0x9C78B45Cu: return ordinal==0x02CAu;
              case 0x9C78B68Cu: return ordinal==0x01CCu;
              case 0x9C78B69Cu: return ordinal==0x083Bu;
              case 0x9C78B6ACu: return ordinal==0x020Fu;
              case 0x9C78B6BCu: return ordinal==0x0452u;
              case 0x9C78B6CCu: return ordinal==0x040Du;
              case 0x9C78B6DCu: return ordinal==0x0453u;
              case 0x9C78B6ECu: return ordinal==0x05F6u;
              case 0x9C78B6FCu: return ordinal==0x04C1u;
              default: return false;
            }
          }
          // Dash.Search.xex
          if (binary.GetBaseAddress()==0x9AD00000u && binary.GetImageSize()==724992u && binary.GetEntryPoint()==0x9AD123A0u) {
            switch (sym.address) {
              case 0x9AD72E90u: return ordinal==0x01F8u;
              case 0x9AD72EA0u: return ordinal==0x03D2u;
              case 0x9AD72EB0u: return ordinal==0x04B8u;
              case 0x9AD72EC0u: return ordinal==0x03D1u;
              case 0x9AD72ED0u: return ordinal==0x02AEu;
              case 0x9AD72EE0u: return ordinal==0x019Eu;
              case 0x9AD72EF0u: return ordinal==0x01ECu;
              case 0x9AD72F00u: return ordinal==0x01EAu;
              case 0x9AD72F10u: return ordinal==0x0582u;
              case 0x9AD72F20u: return ordinal==0x0583u;
              case 0x9AD72F30u: return ordinal==0x01CFu;
              case 0x9AD72F40u: return ordinal==0x05FAu;
              case 0x9AD72F50u: return ordinal==0x0581u;
              case 0x9AD72F60u: return ordinal==0x0580u;
              case 0x9AD72F70u: return ordinal==0x05F9u;
              case 0x9AD72F80u: return ordinal==0x057Fu;
              case 0x9AD72F90u: return ordinal==0x01F4u;
              case 0x9AD73BE0u: return ordinal==0x04B2u;
              case 0x9AD73BF0u: return ordinal==0x070Cu;
              case 0x9AD73C00u: return ordinal==0x0656u;
              case 0x9AD73C10u: return ordinal==0x01E5u;
              case 0x9AD73C20u: return ordinal==0x0511u;
              case 0x9AD73C30u: return ordinal==0x046Du;
              case 0x9AD73C40u: return ordinal==0x019Bu;
              case 0x9AD73C50u: return ordinal==0x01C0u;
              case 0x9AD73C60u: return ordinal==0x019Cu;
              case 0x9AD73C70u: return ordinal==0x050Du;
              case 0x9AD73C80u: return ordinal==0x01C1u;
              case 0x9AD73C90u: return ordinal==0x031Eu;
              case 0x9AD73CA0u: return ordinal==0x020Au;
              case 0x9AD73CB0u: return ordinal==0x0890u;
              case 0x9AD73CC0u: return ordinal==0x01FBu;
              case 0x9AD73CD0u: return ordinal==0x0210u;
              case 0x9AD73CE0u: return ordinal==0x0217u;
              case 0x9AD73E60u: return ordinal==0x0255u;
              case 0x9AD73E70u: return ordinal==0x0B4Au;
              case 0x9AD73E80u: return ordinal==0x0512u;
              case 0x9AD73E90u: return ordinal==0x00DDu;
              case 0x9AD73EA0u: return ordinal==0x01F7u;
              case 0x9AD73EB0u: return ordinal==0x01EBu;
              default: return false;
            }
          }
          // Guide.TFA.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==712704u && binary.GetEntryPoint()==0x90116168u) {
            switch (sym.address) {
              case 0x9015F468u: return ordinal==0x0362u;
              case 0x9015F478u: return ordinal==0x028Du;
              case 0x9015F488u: return ordinal==0x0711u;
              case 0x9015F498u: return ordinal==0x0468u;
              case 0x9015F4A8u: return ordinal==0x01EAu;
              case 0x9015F4B8u: return ordinal==0x024Cu;
              case 0x9015F4C8u: return ordinal==0x01ECu;
              case 0x9015F4D8u: return ordinal==0x01F5u;
              case 0x9015F4E8u: return ordinal==0x024Bu;
              case 0x9015F4F8u: return ordinal==0x034Au;
              case 0x9015F508u: return ordinal==0x043Au;
              case 0x9015F518u: return ordinal==0x01FBu;
              case 0x9015F528u: return ordinal==0x043Bu;
              case 0x9015F538u: return ordinal==0x070Fu;
              case 0x9015F548u: return ordinal==0x0227u;
              case 0x9015F558u: return ordinal==0x050Du;
              case 0x9015F568u: return ordinal==0x01F4u;
              case 0x9015F578u: return ordinal==0x023Du;
              case 0x9015F588u: return ordinal==0x0416u;
              case 0x9015F598u: return ordinal==0x0530u;
              case 0x9015F5A8u: return ordinal==0x070Eu;
              case 0x9015F5B8u: return ordinal==0x0438u;
              case 0x9015F5C8u: return ordinal==0x0415u;
              case 0x9015F5D8u: return ordinal==0x0280u;
              case 0x9015F5E8u: return ordinal==0x01CFu;
              case 0x9015F5F8u: return ordinal==0x020Au;
              case 0x9015F608u: return ordinal==0x0489u;
              case 0x9015F618u: return ordinal==0x048Au;
              case 0x9015F628u: return ordinal==0x01EBu;
              case 0x9015F638u: return ordinal==0x01F7u;
              case 0x9015F648u: return ordinal==0x03EEu;
              case 0x9015F658u: return ordinal==0x03EFu;
              case 0x9015F668u: return ordinal==0x0135u;
              case 0x9015F678u: return ordinal==0x01FCu;
              case 0x9015F688u: return ordinal==0x0136u;
              case 0x9015F698u: return ordinal==0x0443u;
              case 0x9015F6A8u: return ordinal==0x042Bu;
              case 0x9015F6B8u: return ordinal==0x041Bu;
              case 0x9015F6C8u: return ordinal==0x0210u;
              case 0x9015F828u: return ordinal==0x041Au;
              case 0x9015F838u: return ordinal==0x0414u;
              case 0x9015F848u: return ordinal==0x0447u;
              case 0x9015F858u: return ordinal==0x0441u;
              case 0x9015F868u: return ordinal==0x0AEBu;
              case 0x9015F878u: return ordinal==0x03D1u;
              case 0x9015F888u: return ordinal==0x0839u;
              case 0x9015F898u: return ordinal==0x0444u;
              case 0x9015F8A8u: return ordinal==0x01A0u;
              case 0x9015F8B8u: return ordinal==0x019Fu;
              case 0x9015F8C8u: return ordinal==0x01A1u;
              case 0x9015F8D8u: return ordinal==0x0AA8u;
              case 0x9015F8E8u: return ordinal==0x083Cu;
              case 0x9015F8F8u: return ordinal==0x02ECu;
              case 0x9015F908u: return ordinal==0x0652u;
              case 0x9015F918u: return ordinal==0x0890u;
              case 0x9015F928u: return ordinal==0x0B46u;
              case 0x9015F938u: return ordinal==0x0282u;
              case 0x9015F948u: return ordinal==0x02BEu;
              case 0x9015F958u: return ordinal==0x0191u;
              case 0x9015F968u: return ordinal==0x070Cu;
              case 0x9015F978u: return ordinal==0x0442u;
              case 0x9015F988u: return ordinal==0x013Cu;
              case 0x9015F998u: return ordinal==0x04BFu;
              case 0x9015F9A8u: return ordinal==0x04CDu;
              case 0x9015F9B8u: return ordinal==0x020Fu;
              case 0x9015F9C8u: return ordinal==0x0532u;
              case 0x9015F9D8u: return ordinal==0x01FFu;
              case 0x9015F9E8u: return ordinal==0x02C1u;
              case 0x9015F9F8u: return ordinal==0x04D0u;
              case 0x9015FA08u: return ordinal==0x01FDu;
              case 0x9015FA18u: return ordinal==0x01FEu;
              case 0x9015FA28u: return ordinal==0x02CAu;
              case 0x9015FA38u: return ordinal==0x02E9u;
              case 0x9015FA48u: return ordinal==0x01F8u;
              case 0x9015FA58u: return ordinal==0x0436u;
              case 0x9015FA68u: return ordinal==0x0425u;
              case 0x9015FA78u: return ordinal==0x0420u;
              case 0x9015FA88u: return ordinal==0x0446u;
              case 0x9015FA98u: return ordinal==0x041Eu;
              case 0x9015FAA8u: return ordinal==0x0417u;
              case 0x9015FAB8u: return ordinal==0x0807u;
              case 0x9015FAC8u: return ordinal==0x0325u;
              case 0x9015FAD8u: return ordinal==0x0326u;
              case 0x9015FAE8u: return ordinal==0x0368u;
              case 0x9015FAF8u: return ordinal==0x0808u;
              case 0x9015FB08u: return ordinal==0x0809u;
              case 0x9015FB18u: return ordinal==0x033Eu;
              case 0x9015FB28u: return ordinal==0x033Du;
              case 0x9015FB38u: return ordinal==0x0371u;
              case 0x9015FB48u: return ordinal==0x0341u;
              case 0x9015FB58u: return ordinal==0x080Au;
              case 0x9015FB68u: return ordinal==0x0364u;
              case 0x9015FB78u: return ordinal==0x03A6u;
              case 0x9015FB88u: return ordinal==0x0379u;
              case 0x9015FB98u: return ordinal==0x037Au;
              case 0x9015FBA8u: return ordinal==0x0398u;
              case 0x9015FBB8u: return ordinal==0x082Cu;
              case 0x9015FBC8u: return ordinal==0x039Au;
              case 0x9015FBD8u: return ordinal==0x082Du;
              case 0x9015FBE8u: return ordinal==0x037Bu;
              case 0x9015FBF8u: return ordinal==0x03A1u;
              case 0x9015FC08u: return ordinal==0x0347u;
              case 0x9015FC18u: return ordinal==0x082Eu;
              case 0x9015FC28u: return ordinal==0x037Cu;
              case 0x9015FC38u: return ordinal==0x03A0u;
              case 0x9015FC48u: return ordinal==0x080Bu;
              case 0x9015FC58u: return ordinal==0x080Cu;
              case 0x9015FC68u: return ordinal==0x081Cu;
              case 0x9015FC78u: return ordinal==0x081Du;
              case 0x9015FC88u: return ordinal==0x081Eu;
              case 0x9015FC98u: return ordinal==0x081Fu;
              case 0x9015FCA8u: return ordinal==0x0820u;
              case 0x9015FCB8u: return ordinal==0x080Du;
              case 0x9015FCC8u: return ordinal==0x0348u;
              case 0x9015FCD8u: return ordinal==0x0331u;
              case 0x9015FCE8u: return ordinal==0x080Eu;
              case 0x9015FCF8u: return ordinal==0x0366u;
              case 0x9015FD08u: return ordinal==0x0363u;
              case 0x9015FD18u: return ordinal==0x0837u;
              case 0x9015FD28u: return ordinal==0x080Fu;
              case 0x9015FD38u: return ordinal==0x03BAu;
              case 0x9015FD48u: return ordinal==0x03B9u;
              case 0x9015FD58u: return ordinal==0x0397u;
              case 0x9015FD68u: return ordinal==0x0344u;
              case 0x9015FD78u: return ordinal==0x033Bu;
              case 0x9015FD88u: return ordinal==0x0342u;
              case 0x9015FD98u: return ordinal==0x038Fu;
              case 0x9015FDA8u: return ordinal==0x0810u;
              case 0x9015FDB8u: return ordinal==0x0382u;
              case 0x9015FDC8u: return ordinal==0x0383u;
              case 0x9015FDD8u: return ordinal==0x0811u;
              case 0x9015FDE8u: return ordinal==0x0381u;
              case 0x9015FDF8u: return ordinal==0x0357u;
              case 0x9015FE08u: return ordinal==0x0359u;
              case 0x9015FE18u: return ordinal==0x035Au;
              case 0x9015FE28u: return ordinal==0x035Eu;
              case 0x9015FE38u: return ordinal==0x035Du;
              case 0x9015FE48u: return ordinal==0x035Cu;
              case 0x9015FE58u: return ordinal==0x035Bu;
              case 0x9015FE68u: return ordinal==0x048Fu;
              case 0x9015FE78u: return ordinal==0x039Eu;
              case 0x9015FE88u: return ordinal==0x035Fu;
              case 0x9015FE98u: return ordinal==0x0358u;
              case 0x9015FEA8u: return ordinal==0x0812u;
              case 0x9015FEB8u: return ordinal==0x0389u;
              case 0x9015FEC8u: return ordinal==0x0387u;
              case 0x9015FED8u: return ordinal==0x0388u;
              case 0x9015FEE8u: return ordinal==0x033Fu;
              case 0x9015FEF8u: return ordinal==0x03B6u;
              case 0x9015FF08u: return ordinal==0x0394u;
              case 0x9015FF18u: return ordinal==0x0393u;
              case 0x9015FF28u: return ordinal==0x0328u;
              case 0x9015FF38u: return ordinal==0x0329u;
              case 0x9015FF48u: return ordinal==0x0378u;
              case 0x9015FF58u: return ordinal==0x0372u;
              case 0x9015FF68u: return ordinal==0x032Au;
              case 0x9015FF78u: return ordinal==0x032Bu;
              case 0x9015FF88u: return ordinal==0x032Cu;
              case 0x9015FF98u: return ordinal==0x032Eu;
              case 0x9015FFA8u: return ordinal==0x032Fu;
              case 0x9015FFB8u: return ordinal==0x0330u;
              case 0x9015FFC8u: return ordinal==0x037Du;
              case 0x9015FFD8u: return ordinal==0x0816u;
              case 0x9015FFE8u: return ordinal==0x0334u;
              case 0x9015FFF8u: return ordinal==0x0373u;
              case 0x90160008u: return ordinal==0x0385u;
              case 0x90160018u: return ordinal==0x03A5u;
              case 0x90160028u: return ordinal==0x0335u;
              case 0x90160038u: return ordinal==0x0337u;
              case 0x90160048u: return ordinal==0x037Eu;
              case 0x90160058u: return ordinal==0x0384u;
              case 0x90160068u: return ordinal==0x083Fu;
              case 0x90160078u: return ordinal==0x03E2u;
              case 0x90160088u: return ordinal==0x0322u;
              case 0x90160098u: return ordinal==0x0377u;
              case 0x901600A8u: return ordinal==0x0815u;
              case 0x901600B8u: return ordinal==0x03DFu;
              case 0x901600C8u: return ordinal==0x0817u;
              case 0x901600D8u: return ordinal==0x0818u;
              case 0x901600E8u: return ordinal==0x03B1u;
              case 0x901600F8u: return ordinal==0x0819u;
              case 0x90160108u: return ordinal==0x081Au;
              case 0x90160118u: return ordinal==0x02F2u;
              case 0x90160128u: return ordinal==0x081Bu;
              case 0x90160138u: return ordinal==0x0336u;
              case 0x90160148u: return ordinal==0x0350u;
              case 0x90160158u: return ordinal==0x0196u;
              case 0x90160168u: return ordinal==0x0245u;
              case 0x90160178u: return ordinal==0x040Bu;
              case 0x90160188u: return ordinal==0x0349u;
              case 0x90160198u: return ordinal==0x0199u;
              case 0x901601A8u: return ordinal==0x09C4u;
              case 0x901601B8u: return ordinal==0x03EDu;
              case 0x901601C8u: return ordinal==0x0270u;
              case 0x901601D8u: return ordinal==0x020Bu;
              case 0x901601E8u: return ordinal==0x0492u;
              case 0x901601F8u: return ordinal==0x0246u;
              case 0x90160208u: return ordinal==0x0770u;
              case 0x90160218u: return ordinal==0x0395u;
              case 0x90160228u: return ordinal==0x033Cu;
              case 0x90160238u: return ordinal==0x070Au;
              case 0x90160248u: return ordinal==0x0238u;
              case 0x90160258u: return ordinal==0x0237u;
              case 0x90160268u: return ordinal==0x0B48u;
              case 0x90160278u: return ordinal==0x0440u;
              case 0x90160288u: return ordinal==0x059Cu;
              case 0x90160298u: return ordinal==0x070Du;
              case 0x901602A8u: return ordinal==0x02CBu;
              case 0x901602B8u: return ordinal==0x0234u;
              case 0x901602C8u: return ordinal==0x0230u;
              case 0x901602D8u: return ordinal==0x051Du;
              case 0x901602E8u: return ordinal==0x023Cu;
              case 0x901602F8u: return ordinal==0x0239u;
              case 0x90160308u: return ordinal==0x023Au;
              case 0x90160318u: return ordinal==0x0220u;
              case 0x90160328u: return ordinal==0x021Fu;
              case 0x90160338u: return ordinal==0x020Du;
              case 0x90160348u: return ordinal==0x021Au;
              case 0x90160358u: return ordinal==0x0219u;
              case 0x90160368u: return ordinal==0x02EFu;
              case 0x90160378u: return ordinal==0x02F0u;
              case 0x90160388u: return ordinal==0x0435u;
              case 0x90160398u: return ordinal==0x0250u;
              case 0x901603A8u: return ordinal==0x025Du;
              case 0x901603B8u: return ordinal==0x025Eu;
              case 0x901603C8u: return ordinal==0x0232u;
              case 0x901603D8u: return ordinal==0x0231u;
              case 0x901603E8u: return ordinal==0x013Bu;
              case 0x901603F8u: return ordinal==0x070Bu;
              case 0x90160408u: return ordinal==0x0138u;
              case 0x90160418u: return ordinal==0x051Cu;
              case 0x90160428u: return ordinal==0x043Cu;
              case 0x90160438u: return ordinal==0x01CDu;
              case 0x90160448u: return ordinal==0x01A3u;
              case 0x90160458u: return ordinal==0x01ACu;
              case 0x90160468u: return ordinal==0x02B6u;
              case 0x90160478u: return ordinal==0x02EDu;
              case 0x90160488u: return ordinal==0x0294u;
              case 0x90160498u: return ordinal==0x0476u;
              case 0x901604A8u: return ordinal==0x0433u;
              case 0x901604B8u: return ordinal==0x0001u;
              case 0x901604C8u: return ordinal==0x0002u;
              case 0x901604D8u: return ordinal==0x0035u;
              case 0x901604E8u: return ordinal==0x04D4u;
              case 0x901605D8u: return ordinal==0x0659u;
              default: return false;
            }
          }
          // Guide.AvatarMiniCreator.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==475136u && binary.GetEntryPoint()==0x90104BB0u) {
            switch (sym.address) {
              case 0x90108584u: return ordinal==0x024Cu;
              case 0x90108594u: return ordinal==0x024Bu;
              case 0x901085A4u: return ordinal==0x0196u;
              case 0x901085B4u: return ordinal==0x0245u;
              case 0x901085C4u: return ordinal==0x033Bu;
              case 0x901085D4u: return ordinal==0x0342u;
              case 0x901085E4u: return ordinal==0x034Eu;
              case 0x901085F4u: return ordinal==0x0340u;
              case 0x90108604u: return ordinal==0x034Cu;
              case 0x90108614u: return ordinal==0x0355u;
              case 0x90108624u: return ordinal==0x0361u;
              case 0x90108634u: return ordinal==0x0326u;
              case 0x90108644u: return ordinal==0x0320u;
              case 0x90108654u: return ordinal==0x0349u;
              case 0x90108664u: return ordinal==0x0193u;
              case 0x90108674u: return ordinal==0x0353u;
              case 0x90108684u: return ordinal==0x034Fu;
              case 0x90108694u: return ordinal==0x0322u;
              case 0x901086A4u: return ordinal==0x035Fu;
              case 0x901086B4u: return ordinal==0x082Au;
              case 0x901086C4u: return ordinal==0x034Bu;
              case 0x901086D4u: return ordinal==0x0336u;
              case 0x901086E4u: return ordinal==0x0325u;
              case 0x901086F4u: return ordinal==0x0350u;
              case 0x90108704u: return ordinal==0x031Eu;
              case 0x90108714u: return ordinal==0x031Bu;
              case 0x90108724u: return ordinal==0x0362u;
              case 0x90108734u: return ordinal==0x0359u;
              case 0x90108744u: return ordinal==0x0357u;
              case 0x90108754u: return ordinal==0x0199u;
              case 0x90108764u: return ordinal==0x07DBu;
              case 0x90108774u: return ordinal==0x034Au;
              case 0x90108784u: return ordinal==0x033Fu;
              case 0x90108794u: return ordinal==0x0397u;
              case 0x901087A4u: return ordinal==0x032Au;
              case 0x901087B4u: return ordinal==0x0363u;
              case 0x901087C4u: return ordinal==0x035Au;
              case 0x901087D4u: return ordinal==0x0346u;
              case 0x901087E4u: return ordinal==0x033Cu;
              case 0x901087F4u: return ordinal==0x0246u;
              case 0x90108804u: return ordinal==0x02CFu;
              case 0x90108814u: return ordinal==0x02E9u;
              case 0x90108824u: return ordinal==0x020Cu;
              case 0x90108834u: return ordinal==0x03A1u;
              case 0x90108844u: return ordinal==0x043Au;
              case 0x90108854u: return ordinal==0x05E4u;
              case 0x90108864u: return ordinal==0x020Au;
              case 0x90108874u: return ordinal==0x03A0u;
              case 0x90108884u: return ordinal==0x039Fu;
              case 0x90108894u: return ordinal==0x020Fu;
              case 0x901088A4u: return ordinal==0x01CDu;
              case 0x901088B4u: return ordinal==0x01CEu;
              case 0x901088C4u: return ordinal==0x0210u;
              case 0x901088D4u: return ordinal==0x01F8u;
              case 0x901088E4u: return ordinal==0x021Fu;
              case 0x901088F4u: return ordinal==0x020Du;
              case 0x90108904u: return ordinal==0x01ECu;
              case 0x90108914u: return ordinal==0x01EDu;
              case 0x90108924u: return ordinal==0x01EBu;
              case 0x90108934u: return ordinal==0x01EAu;
              case 0x90108944u: return ordinal==0x01F4u;
              case 0x90108954u: return ordinal==0x01F7u;
              case 0x90108964u: return ordinal==0x042Bu;
              case 0x90108974u: return ordinal==0x041Bu;
              case 0x901089C4u: return ordinal==0x0328u;
              case 0x901089D4u: return ordinal==0x0371u;
              case 0x901089E4u: return ordinal==0x0364u;
              case 0x901089F4u: return ordinal==0x033Au;
              case 0x90108A04u: return ordinal==0x0438u;
              case 0x90108A14u: return ordinal==0x043Bu;
              case 0x90108A24u: return ordinal==0x0468u;
              case 0x90108A34u: return ordinal==0x02FBu;
              case 0x90108A44u: return ordinal==0x02F1u;
              case 0x90108A54u: return ordinal==0x02F0u;
              case 0x90108A64u: return ordinal==0x0001u;
              case 0x90108A74u: return ordinal==0x0282u;
              case 0x90108A84u: return ordinal==0x0002u;
              case 0x90108A94u: return ordinal==0x03EEu;
              case 0x90108AA4u: return ordinal==0x03EFu;
              default: return false;
            }
          }
          // minimediaplayer.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==126976u && binary.GetEntryPoint()==0x9010C360u) {
            switch (sym.address) {
              case 0x90110FACu: return ordinal==0x031Eu;
              case 0x90110FBCu: return ordinal==0x031Bu;
              case 0x90110FCCu: return ordinal==0x024Cu;
              case 0x90110FDCu: return ordinal==0x024Bu;
              case 0x90110FECu: return ordinal==0x035Au;
              case 0x90110FFCu: return ordinal==0x0357u;
              case 0x9011100Cu: return ordinal==0x0245u;
              case 0x9011101Cu: return ordinal==0x0349u;
              case 0x9011102Cu: return ordinal==0x0199u;
              case 0x9011103Cu: return ordinal==0x033Bu;
              case 0x9011104Cu: return ordinal==0x0342u;
              case 0x9011105Cu: return ordinal==0x034Eu;
              case 0x9011106Cu: return ordinal==0x0340u;
              case 0x9011107Cu: return ordinal==0x034Cu;
              case 0x9011108Cu: return ordinal==0x0355u;
              case 0x9011109Cu: return ordinal==0x0361u;
              case 0x901110ACu: return ordinal==0x0326u;
              case 0x901110BCu: return ordinal==0x0320u;
              case 0x901110CCu: return ordinal==0x0193u;
              case 0x901110DCu: return ordinal==0x0353u;
              case 0x901110ECu: return ordinal==0x034Fu;
              case 0x901110FCu: return ordinal==0x0322u;
              case 0x9011110Cu: return ordinal==0x035Fu;
              case 0x9011111Cu: return ordinal==0x082Au;
              case 0x9011112Cu: return ordinal==0x034Bu;
              case 0x9011113Cu: return ordinal==0x0336u;
              case 0x9011114Cu: return ordinal==0x0325u;
              case 0x9011115Cu: return ordinal==0x0350u;
              case 0x9011116Cu: return ordinal==0x0362u;
              case 0x9011117Cu: return ordinal==0x034Au;
              case 0x9011118Cu: return ordinal==0x0196u;
              case 0x9011119Cu: return ordinal==0x0359u;
              case 0x901111ACu: return ordinal==0x0371u;
              case 0x901111BCu: return ordinal==0x0386u;
              case 0x901111CCu: return ordinal==0x0A71u;
              case 0x901111DCu: return ordinal==0x0379u;
              case 0x901111ECu: return ordinal==0x037Au;
              case 0x901111FCu: return ordinal==0x037Bu;
              case 0x9011120Cu: return ordinal==0x033Fu;
              case 0x9011121Cu: return ordinal==0x0397u;
              case 0x9011122Cu: return ordinal==0x0364u;
              case 0x9011123Cu: return ordinal==0x0331u;
              case 0x9011124Cu: return ordinal==0x032Au;
              case 0x9011125Cu: return ordinal==0x03A5u;
              case 0x9011126Cu: return ordinal==0x037Cu;
              case 0x9011127Cu: return ordinal==0x0348u;
              case 0x9011128Cu: return ordinal==0x01F8u;
              case 0x9011129Cu: return ordinal==0x0338u;
              case 0x901112ACu: return ordinal==0x0332u;
              case 0x901112BCu: return ordinal==0x0346u;
              case 0x901112CCu: return ordinal==0x0327u;
              case 0x901112DCu: return ordinal==0x033Au;
              case 0x901112ECu: return ordinal==0x0A6Fu;
              case 0x901112FCu: return ordinal==0x0A70u;
              case 0x9011130Cu: return ordinal==0x0A73u;
              case 0x9011131Cu: return ordinal==0x0A72u;
              case 0x9011132Cu: return ordinal==0x0A6Eu;
              case 0x9011133Cu: return ordinal==0x0414u;
              case 0x9011134Cu: return ordinal==0x033Cu;
              case 0x9011135Cu: return ordinal==0x028Au;
              case 0x9011136Cu: return ordinal==0x028Bu;
              case 0x9011137Cu: return ordinal==0x0191u;
              case 0x9011138Cu: return ordinal==0x0358u;
              case 0x9011139Cu: return ordinal==0x020Fu;
              case 0x901113ACu: return ordinal==0x0250u;
              case 0x901113BCu: return ordinal==0x0415u;
              case 0x901113CCu: return ordinal==0x043Bu;
              case 0x901113DCu: return ordinal==0x02E9u;
              case 0x901113ECu: return ordinal==0x01ECu;
              case 0x901113FCu: return ordinal==0x01EBu;
              case 0x9011142Cu: return ordinal==0x024Eu;
              case 0x9011143Cu: return ordinal==0x01FCu;
              case 0x9011144Cu: return ordinal==0x01F4u;
              case 0x9011145Cu: return ordinal==0x024Fu;
              case 0x9011146Cu: return ordinal==0x043Au;
              case 0x9011147Cu: return ordinal==0x01F7u;
              case 0x9011148Cu: return ordinal==0x03EEu;
              case 0x9011149Cu: return ordinal==0x01F6u;
              case 0x901114ACu: return ordinal==0x03EDu;
              case 0x901114BCu: return ordinal==0x043Cu;
              case 0x901114CCu: return ordinal==0x0347u;
              default: return false;
            }
          }
          // luaext.xex
          if (binary.GetBaseAddress()==0x9ED30000u && binary.GetImageSize()==241664u && binary.GetEntryPoint()==0x9ED3EEA8u) {
            switch (sym.address) {
              case 0x9ED543C0u: return ordinal==0x01CBu;
              case 0x9ED543D0u: return ordinal==0x04B2u;
              case 0x9ED543E0u: return ordinal==0x02E8u;
              case 0x9ED545E0u: return ordinal==0x01F4u;
              case 0x9ED545F0u: return ordinal==0x01F7u;
              case 0x9ED54600u: return ordinal==0x01EBu;
              default: return false;
            }
          }
          // Dash.Search.lex
          if (binary.GetBaseAddress()==0x9B030000u && binary.GetImageSize()==253952u && binary.GetEntryPoint()==0x9B036000u) {
            switch (sym.address) {
              case 0x9B04D8C8u: return ordinal==0x0210u;
              case 0x9B04DA98u: return ordinal==0x0B4Au;
              case 0x9B04DAA8u: return ordinal==0x01F4u;
              case 0x9B04DAB8u: return ordinal==0x01F7u;
              case 0x9B04DAC8u: return ordinal==0x01EBu;
              default: return false;
            }
          }
          // Dash.Social.lex
          if (binary.GetBaseAddress()==0x9AF00000u && binary.GetImageSize()==888832u && binary.GetEntryPoint()==0x9AF086B0u) {
            switch (sym.address) {
              case 0x9AF27DA4u: return ordinal==0x02D5u;
              case 0x9AF27DB4u: return ordinal==0x0474u;
              case 0x9AF27DC4u: return ordinal==0x02C0u;
              case 0x9AF27DD4u: return ordinal==0x02CFu;
              case 0x9AF27DE4u: return ordinal==0x02CCu;
              case 0x9AF27DF4u: return ordinal==0x04AFu;
              case 0x9AF27E04u: return ordinal==0x047Cu;
              case 0x9AF27E14u: return ordinal==0x0305u;
              case 0x9AF27E24u: return ordinal==0x02CEu;
              case 0x9AF27E34u: return ordinal==0x04D3u;
              case 0x9AF27E44u: return ordinal==0x06A5u;
              case 0x9AF27E54u: return ordinal==0x02BEu;
              case 0x9AF27E64u: return ordinal==0x020Au;
              case 0x9AF27E74u: return ordinal==0x0211u;
              case 0x9AF27F74u: return ordinal==0x0624u;
              case 0x9AF27F84u: return ordinal==0x02D0u;
              case 0x9AF27F94u: return ordinal==0x07DBu;
              case 0x9AF27FA4u: return ordinal==0x0B1Bu;
              case 0x9AF27FB4u: return ordinal==0x0B03u;
              case 0x9AF27FC4u: return ordinal==0x0AFDu;
              case 0x9AF27FD4u: return ordinal==0x0306u;
              case 0x9AF27FE4u: return ordinal==0x0301u;
              case 0x9AF27FF4u: return ordinal==0x0B18u;
              case 0x9AF28004u: return ordinal==0x0B15u;
              case 0x9AF28014u: return ordinal==0x031Bu;
              case 0x9AF28464u: return ordinal==0x01F8u;
              case 0x9AF28474u: return ordinal==0x0291u;
              case 0x9AF28484u: return ordinal==0x028Bu;
              case 0x9AF28494u: return ordinal==0x0210u;
              case 0x9AF284A4u: return ordinal==0x022Au;
              case 0x9AF284B4u: return ordinal==0x01F4u;
              case 0x9AF284C4u: return ordinal==0x01F7u;
              case 0x9AF284D4u: return ordinal==0x01ECu;
              case 0x9AF284E4u: return ordinal==0x01EAu;
              case 0x9AF284F4u: return ordinal==0x02B6u;
              case 0x9AF28504u: return ordinal==0x013Cu;
              case 0x9AF28514u: return ordinal==0x0212u;
              case 0x9AF28524u: return ordinal==0x021Bu;
              case 0x9AF28534u: return ordinal==0x0216u;
              case 0x9AF28544u: return ordinal==0x021Cu;
              case 0x9AF28554u: return ordinal==0x0208u;
              case 0x9AF28564u: return ordinal==0x020Bu;
              case 0x9AF28574u: return ordinal==0x0219u;
              case 0x9AF28584u: return ordinal==0x021Au;
              case 0x9AF28594u: return ordinal==0x04F7u;
              case 0x9AF285A4u: return ordinal==0x04F8u;
              case 0x9AF285B4u: return ordinal==0x0220u;
              case 0x9AF285C4u: return ordinal==0x01FBu;
              case 0x9AF285D4u: return ordinal==0x01F5u;
              case 0x9AF285E4u: return ordinal==0x01CFu;
              case 0x9AF285F4u: return ordinal==0x02C5u;
              case 0x9AF28604u: return ordinal==0x046Eu;
              case 0x9AF28614u: return ordinal==0x0250u;
              case 0x9AF28624u: return ordinal==0x025Du;
              case 0x9AF28634u: return ordinal==0x025Au;
              case 0x9AF28644u: return ordinal==0x0269u;
              case 0x9AF28654u: return ordinal==0x04A5u;
              case 0x9AF28944u: return ordinal==0x0492u;
              case 0x9AF28954u: return ordinal==0x020Cu;
              case 0x9AF28964u: return ordinal==0x020Du;
              case 0x9AF28974u: return ordinal==0x022Cu;
              case 0x9AF28984u: return ordinal==0x03C3u;
              case 0x9AF28994u: return ordinal==0x0B48u;
              case 0x9AF289A4u: return ordinal==0x04F0u;
              case 0x9AF289B4u: return ordinal==0x0221u;
              case 0x9AF289C4u: return ordinal==0x0256u;
              case 0x9AF289D4u: return ordinal==0x0215u;
              case 0x9AF289E4u: return ordinal==0x0214u;
              case 0x9AF289F4u: return ordinal==0x0224u;
              case 0x9AF28A04u: return ordinal==0x061Du;
              case 0x9AF28A14u: return ordinal==0x061Eu;
              case 0x9AF28A24u: return ordinal==0x061Fu;
              case 0x9AF28A34u: return ordinal==0x070Bu;
              case 0x9AF28A44u: return ordinal==0x070Fu;
              case 0x9AF28A54u: return ordinal==0x0710u;
              case 0x9AF28A64u: return ordinal==0x0711u;
              case 0x9AF28A74u: return ordinal==0x0223u;
              case 0x9AF28A84u: return ordinal==0x0255u;
              case 0x9AF28A94u: return ordinal==0x02E4u;
              case 0x9AF28AA4u: return ordinal==0x01E8u;
              case 0x9AF28AB4u: return ordinal==0x0B39u;
              case 0x9AF28AC4u: return ordinal==0x01BFu;
              case 0x9AF28AD4u: return ordinal==0x0B38u;
              case 0x9AF28AE4u: return ordinal==0x01E5u;
              case 0x9AF28AF4u: return ordinal==0x070Du;
              case 0x9AF28B04u: return ordinal==0x0B0Fu;
              case 0x9AF28B14u: return ordinal==0x0B07u;
              case 0x9AF28B24u: return ordinal==0x0B14u;
              case 0x9AF28B34u: return ordinal==0x0B1Cu;
              case 0x9AF28B44u: return ordinal==0x0278u;
              case 0x9AF28B54u: return ordinal==0x0276u;
              case 0x9AF28B64u: return ordinal==0x0640u;
              case 0x9AF28B74u: return ordinal==0x0585u;
              case 0x9AF28B84u: return ordinal==0x050Du;
              case 0x9AF28B94u: return ordinal==0x04ACu;
              case 0x9AF28ED4u: return ordinal==0x0001u;
              case 0x9AF28EE4u: return ordinal==0x0282u;
              case 0x9AF28EF4u: return ordinal==0x0002u;
              case 0x9AF28F04u: return ordinal==0x0135u;
              case 0x9AF28F14u: return ordinal==0x0136u;
              default: return false;
            }
          }
          // Dash.MP.Core.xex
          if (binary.GetBaseAddress()==0x9EBF0000u && binary.GetImageSize()==716800u && binary.GetEntryPoint()==0x9EC00000u) {
            switch (sym.address) {
              case 0x9EC48098u: return ordinal==0x020Au;
              case 0x9EC480A8u: return ordinal==0x0280u;
              case 0x9EC480B8u: return ordinal==0x01CFu;
              case 0x9EC480C8u: return ordinal==0x02AEu;
              case 0x9EC480D8u: return ordinal==0x0256u;
              case 0x9EC480E8u: return ordinal==0x0212u;
              case 0x9EC480F8u: return ordinal==0x028Eu;
              case 0x9EC48108u: return ordinal==0x03D2u;
              case 0x9EC48118u: return ordinal==0x013Cu;
              case 0x9EC48128u: return ordinal==0x0239u;
              case 0x9EC48138u: return ordinal==0x0235u;
              case 0x9EC48148u: return ordinal==0x0236u;
              case 0x9EC48158u: return ordinal==0x05F1u;
              case 0x9EC48168u: return ordinal==0x020Bu;
              case 0x9EC48178u: return ordinal==0x01F8u;
              case 0x9EC48188u: return ordinal==0x01FBu;
              case 0x9EC48198u: return ordinal==0x0250u;
              case 0x9EC481A8u: return ordinal==0x02EEu;
              case 0x9EC481B8u: return ordinal==0x09C4u;
              case 0x9EC481C8u: return ordinal==0x09D9u;
              case 0x9EC481D8u: return ordinal==0x09C5u;
              case 0x9EC481E8u: return ordinal==0x09CCu;
              case 0x9EC481F8u: return ordinal==0x09CDu;
              case 0x9EC48208u: return ordinal==0x09D7u;
              case 0x9EC48218u: return ordinal==0x09D8u;
              case 0x9EC48228u: return ordinal==0x09C6u;
              case 0x9EC48238u: return ordinal==0x09D0u;
              case 0x9EC48248u: return ordinal==0x09C8u;
              case 0x9EC48258u: return ordinal==0x09C9u;
              case 0x9EC48268u: return ordinal==0x09E2u;
              case 0x9EC48278u: return ordinal==0x09E3u;
              case 0x9EC48288u: return ordinal==0x09CAu;
              case 0x9EC48298u: return ordinal==0x09DDu;
              case 0x9EC482A8u: return ordinal==0x09CBu;
              case 0x9EC482B8u: return ordinal==0x09D6u;
              case 0x9EC482C8u: return ordinal==0x09DCu;
              case 0x9EC482D8u: return ordinal==0x09DAu;
              case 0x9EC482E8u: return ordinal==0x09DBu;
              case 0x9EC482F8u: return ordinal==0x09CEu;
              case 0x9EC48308u: return ordinal==0x09DEu;
              case 0x9EC48318u: return ordinal==0x04EBu;
              case 0x9EC48328u: return ordinal==0x04FEu;
              case 0x9EC48338u: return ordinal==0x09D5u;
              case 0x9EC48348u: return ordinal==0x09D4u;
              case 0x9EC48358u: return ordinal==0x09C7u;
              case 0x9EC48368u: return ordinal==0x025Au;
              case 0x9EC48378u: return ordinal==0x0271u;
              case 0x9EC48388u: return ordinal==0x0543u;
              case 0x9EC48398u: return ordinal==0x0545u;
              case 0x9EC483A8u: return ordinal==0x06A8u;
              case 0x9EC483B8u: return ordinal==0x053Bu;
              case 0x9EC483C8u: return ordinal==0x053Fu;
              case 0x9EC483D8u: return ordinal==0x020Fu;
              case 0x9EC483E8u: return ordinal==0x0244u;
              case 0x9EC483F8u: return ordinal==0x0299u;
              case 0x9EC48408u: return ordinal==0x03CCu;
              case 0x9EC48418u: return ordinal==0x04A5u;
              case 0x9EC48428u: return ordinal==0x0255u;
              case 0x9EC48438u: return ordinal==0x01A5u;
              case 0x9EC48448u: return ordinal==0x01A6u;
              case 0x9EC48458u: return ordinal==0x053Cu;
              case 0x9EC48468u: return ordinal==0x02D5u;
              case 0x9EC48478u: return ordinal==0x01E8u;
              case 0x9EC48488u: return ordinal==0x076Fu;
              case 0x9EC48498u: return ordinal==0x07DBu;
              case 0x9EC484A8u: return ordinal==0x0135u;
              case 0x9EC484B8u: return ordinal==0x0217u;
              case 0x9EC484C8u: return ordinal==0x058Bu;
              case 0x9EC484D8u: return ordinal==0x04D4u;
              case 0x9EC484E8u: return ordinal==0x04D6u;
              case 0x9EC484F8u: return ordinal==0x04ECu;
              case 0x9EC48508u: return ordinal==0x04D7u;
              case 0x9EC48518u: return ordinal==0x04D5u;
              case 0x9EC48528u: return ordinal==0x070Cu;
              case 0x9EC48538u: return ordinal==0x0276u;
              case 0x9EC48BC8u: return ordinal==0x01ECu;
              case 0x9EC48BD8u: return ordinal==0x01F7u;
              case 0x9EC48BE8u: return ordinal==0x01EAu;
              case 0x9EC48BF8u: return ordinal==0x01F4u;
              case 0x9EC48C08u: return ordinal==0x0136u;
              case 0x9EC48C18u: return ordinal==0x0218u;
              case 0x9EC48C28u: return ordinal==0x0210u;
              case 0x9EC48C38u: return ordinal==0x01EBu;
              case 0x9EC48C48u: return ordinal==0x0232u;
              case 0x9EC48C58u: return ordinal==0x0231u;
              case 0x9EC48C68u: return ordinal==0x0282u;
              case 0x9EC48C78u: return ordinal==0x0001u;
              case 0x9EC48C88u: return ordinal==0x0002u;
              case 0x9EC48C98u: return ordinal==0x0291u;
              case 0x9EC48CA8u: return ordinal==0x028Bu;
              case 0x9EC48CB8u: return ordinal==0x02ECu;
              case 0x9EC48CC8u: return ordinal==0x02DAu;
              case 0x9EC48CD8u: return ordinal==0x0267u;
              case 0x9EC490D8u: return ordinal==0x031Bu;
              case 0x9EC490E8u: return ordinal==0x01CDu;
              case 0x9EC490F8u: return ordinal==0x01CCu;
              case 0x9EC49108u: return ordinal==0x0302u;
              case 0x9EC49118u: return ordinal==0x0272u;
              case 0x9EC49128u: return ordinal==0x01C9u;
              case 0x9EC492E8u: return ordinal==0x0211u;
              default: return false;
            }
          }
          // Dash.OnlineCommon.lex
          if (binary.GetBaseAddress()==0x9BB10000u && binary.GetImageSize()==225280u && binary.GetEntryPoint()==0x9BB18B08u) {
            switch (sym.address) {
              case 0x9BB31C50u: return ordinal==0x01CCu;
              case 0x9BB31C60u: return ordinal==0x031Bu;
              case 0x9BB31C70u: return ordinal==0x019Eu;
              case 0x9BB31C80u: return ordinal==0x01ECu;
              case 0x9BB31C90u: return ordinal==0x01EAu;
              case 0x9BB31CA0u: return ordinal==0x0582u;
              case 0x9BB31CB0u: return ordinal==0x0583u;
              case 0x9BB31CC0u: return ordinal==0x01CFu;
              case 0x9BB31CD0u: return ordinal==0x05FAu;
              case 0x9BB31CE0u: return ordinal==0x0581u;
              case 0x9BB31CF0u: return ordinal==0x0580u;
              case 0x9BB31D00u: return ordinal==0x03D2u;
              case 0x9BB31D10u: return ordinal==0x05F9u;
              case 0x9BB31D20u: return ordinal==0x057Fu;
              case 0x9BB31D30u: return ordinal==0x01F4u;
              case 0x9BB32160u: return ordinal==0x019Bu;
              case 0x9BB32170u: return ordinal==0x01C0u;
              case 0x9BB32180u: return ordinal==0x019Cu;
              case 0x9BB32190u: return ordinal==0x050Du;
              case 0x9BB321A0u: return ordinal==0x01C1u;
              case 0x9BB321B0u: return ordinal==0x031Eu;
              default: return false;
            }
          }
          // Dash.MP.AccountMgmt.lex
          if (binary.GetBaseAddress()==0x9D430000u && binary.GetImageSize()==438272u && binary.GetEntryPoint()==0x9D433000u) {
            switch (sym.address) {
              case 0x9D441DECu: return ordinal==0x01E8u;
              case 0x9D441DFCu: return ordinal==0x01F4u;
              case 0x9D441E0Cu: return ordinal==0x01F7u;
              case 0x9D441E1Cu: return ordinal==0x01ECu;
              case 0x9D441E2Cu: return ordinal==0x01EAu;
              case 0x9D441E3Cu: return ordinal==0x020Au;
              default: return false;
            }
          }
          // Dash.MP.Purchase.lex
          if (binary.GetBaseAddress()==0x9C400000u && binary.GetImageSize()==262144u && binary.GetEntryPoint()==0x9C402000u) {
            switch (sym.address) {
              case 0x9C4065C0u: return ordinal==0x01F4u;
              case 0x9C4065D0u: return ordinal==0x0220u;
              case 0x9C4065E0u: return ordinal==0x013Bu;
              case 0x9C4065F0u: return ordinal==0x020Bu;
              default: return false;
            }
          }
          // Dash.FamilyCenter.xex
          if (binary.GetBaseAddress()==0x9C900000u && binary.GetImageSize()==212992u && binary.GetEntryPoint()==0x9C9053C0u) {
            switch (sym.address) {
              case 0x9C919334u: return ordinal==0x02B9u;
              case 0x9C919344u: return ordinal==0x020Cu;
              case 0x9C919354u: return ordinal==0x0211u;
              case 0x9C919364u: return ordinal==0x020Au;
              case 0x9C919374u: return ordinal==0x01F8u;
              case 0x9C919384u: return ordinal==0x0212u;
              case 0x9C919394u: return ordinal==0x0492u;
              case 0x9C9193A4u: return ordinal==0x021Bu;
              case 0x9C9193B4u: return ordinal==0x0210u;
              case 0x9C9193C4u: return ordinal==0x0216u;
              case 0x9C9193D4u: return ordinal==0x020Du;
              case 0x9C9193E4u: return ordinal==0x022Cu;
              case 0x9C9193F4u: return ordinal==0x03C3u;
              case 0x9C919404u: return ordinal==0x0B48u;
              case 0x9C919414u: return ordinal==0x04F0u;
              case 0x9C919424u: return ordinal==0x0221u;
              case 0x9C919434u: return ordinal==0x021Cu;
              case 0x9C919444u: return ordinal==0x0256u;
              case 0x9C919454u: return ordinal==0x0208u;
              case 0x9C919464u: return ordinal==0x0215u;
              case 0x9C919474u: return ordinal==0x0214u;
              case 0x9C919484u: return ordinal==0x020Bu;
              case 0x9C919494u: return ordinal==0x0224u;
              case 0x9C9194A4u: return ordinal==0x061Du;
              case 0x9C9194B4u: return ordinal==0x061Eu;
              case 0x9C9194C4u: return ordinal==0x061Fu;
              case 0x9C9194D4u: return ordinal==0x070Bu;
              case 0x9C9194E4u: return ordinal==0x070Fu;
              case 0x9C9194F4u: return ordinal==0x0710u;
              case 0x9C919504u: return ordinal==0x0711u;
              case 0x9C919514u: return ordinal==0x0219u;
              case 0x9C919524u: return ordinal==0x021Au;
              case 0x9C919534u: return ordinal==0x0223u;
              case 0x9C919544u: return ordinal==0x04F7u;
              case 0x9C919554u: return ordinal==0x04F8u;
              case 0x9C919564u: return ordinal==0x0255u;
              case 0x9C919574u: return ordinal==0x0220u;
              case 0x9C919584u: return ordinal==0x01FBu;
              case 0x9C919594u: return ordinal==0x01F5u;
              case 0x9C9195A4u: return ordinal==0x0291u;
              case 0x9C9195B4u: return ordinal==0x028Bu;
              case 0x9C9195C4u: return ordinal==0x01F4u;
              case 0x9C9195D4u: return ordinal==0x01F7u;
              case 0x9C9195E4u: return ordinal==0x01ECu;
              case 0x9C9195F4u: return ordinal==0x01EAu;
              case 0x9C919604u: return ordinal==0x022Au;
              default: return false;
            }
          }
          // Dash.PrivacyUI.xex
          if (binary.GetBaseAddress()==0x9CA00000u && binary.GetImageSize()==532480u && binary.GetEntryPoint()==0x9CA083C0u) {
            switch (sym.address) {
              case 0x9CA2F95Cu: return ordinal==0x020Au;
              case 0x9CA2F96Cu: return ordinal==0x02C1u;
              case 0x9CA2F97Cu: return ordinal==0x053Bu;
              case 0x9CA2F98Cu: return ordinal==0x01F8u;
              case 0x9CA2F99Cu: return ordinal==0x0291u;
              case 0x9CA2F9ACu: return ordinal==0x0212u;
              case 0x9CA2F9BCu: return ordinal==0x028Bu;
              case 0x9CA2F9CCu: return ordinal==0x021Bu;
              case 0x9CA2F9DCu: return ordinal==0x0491u;
              case 0x9CA2F9ECu: return ordinal==0x020Bu;
              case 0x9CA2F9FCu: return ordinal==0x0492u;
              case 0x9CA2FA0Cu: return ordinal==0x020Cu;
              case 0x9CA2FA1Cu: return ordinal==0x0211u;
              case 0x9CA2FA2Cu: return ordinal==0x0210u;
              case 0x9CA2FA3Cu: return ordinal==0x0216u;
              case 0x9CA2FA4Cu: return ordinal==0x020Du;
              case 0x9CA2FA5Cu: return ordinal==0x022Cu;
              case 0x9CA2FA6Cu: return ordinal==0x03C3u;
              case 0x9CA2FA7Cu: return ordinal==0x0B48u;
              case 0x9CA2FA8Cu: return ordinal==0x04F0u;
              case 0x9CA2FA9Cu: return ordinal==0x0221u;
              case 0x9CA2FAACu: return ordinal==0x021Cu;
              case 0x9CA2FABCu: return ordinal==0x0256u;
              case 0x9CA2FACCu: return ordinal==0x0208u;
              case 0x9CA2FADCu: return ordinal==0x0215u;
              case 0x9CA2FAECu: return ordinal==0x0214u;
              case 0x9CA2FAFCu: return ordinal==0x0224u;
              case 0x9CA2FB0Cu: return ordinal==0x061Du;
              case 0x9CA2FB1Cu: return ordinal==0x061Eu;
              case 0x9CA2FB2Cu: return ordinal==0x061Fu;
              case 0x9CA2FB3Cu: return ordinal==0x070Bu;
              case 0x9CA2FB4Cu: return ordinal==0x070Fu;
              case 0x9CA2FB5Cu: return ordinal==0x0710u;
              case 0x9CA2FB6Cu: return ordinal==0x0711u;
              case 0x9CA2FB7Cu: return ordinal==0x0219u;
              case 0x9CA2FB8Cu: return ordinal==0x021Au;
              case 0x9CA2FB9Cu: return ordinal==0x0223u;
              case 0x9CA2FBACu: return ordinal==0x04F7u;
              case 0x9CA2FBBCu: return ordinal==0x04F8u;
              case 0x9CA2FBCCu: return ordinal==0x0255u;
              case 0x9CA2FBDCu: return ordinal==0x0220u;
              case 0x9CA2FBECu: return ordinal==0x01FBu;
              case 0x9CA2FBFCu: return ordinal==0x01F5u;
              case 0x9CA2FC0Cu: return ordinal==0x0222u;
              case 0x9CA2FC1Cu: return ordinal==0x04A5u;
              case 0x9CA2FC2Cu: return ordinal==0x0524u;
              case 0x9CA2FC3Cu: return ordinal==0x04FBu;
              case 0x9CA2FC4Cu: return ordinal==0x053Cu;
              case 0x9CA2FC5Cu: return ordinal==0x013Cu;
              case 0x9CA2FC6Cu: return ordinal==0x01F7u;
              case 0x9CA2FC7Cu: return ordinal==0x02ECu;
              case 0x9CA2FC8Cu: return ordinal==0x02CAu;
              case 0x9CA2FC9Cu: return ordinal==0x022Au;
              case 0x9CA2FCACu: return ordinal==0x01F4u;
              case 0x9CA2FCBCu: return ordinal==0x01ECu;
              case 0x9CA2FCCCu: return ordinal==0x01EAu;
              case 0x9CA2FCDCu: return ordinal==0x0135u;
              case 0x9CA2FCECu: return ordinal==0x0136u;
              case 0x9CA2FCFCu: return ordinal==0x00C9u;
              case 0x9CA2FD0Cu: return ordinal==0x00CAu;
              case 0x9CA2FD1Cu: return ordinal==0x00CBu;
              case 0x9CA2FD2Cu: return ordinal==0x00CCu;
              case 0x9CA2FD3Cu: return ordinal==0x00CDu;
              case 0x9CA2FD4Cu: return ordinal==0x00CEu;
              case 0x9CA2FD5Cu: return ordinal==0x00D0u;
              case 0x9CA2FD6Cu: return ordinal==0x00D1u;
              case 0x9CA2FD7Cu: return ordinal==0x00D2u;
              case 0x9CA2FD8Cu: return ordinal==0x00D3u;
              case 0x9CA2FD9Cu: return ordinal==0x00D4u;
              case 0x9CA2FDACu: return ordinal==0x00D5u;
              case 0x9CA2FDBCu: return ordinal==0x00D7u;
              case 0x9CA2FDCCu: return ordinal==0x00D8u;
              case 0x9CA2FDDCu: return ordinal==0x028Au;
              default: return false;
            }
          }
          // Dash.LF.GamerTagChange.lex
          if (binary.GetBaseAddress()==0x9BC10000u && binary.GetImageSize()==430080u && binary.GetEntryPoint()==0x9BC12000u) {
            switch (sym.address) {
              case 0x9BC16804u: return ordinal==0x0280u;
              case 0x9BC16814u: return ordinal==0x01CFu;
              case 0x9BC16824u: return ordinal==0x020Au;
              case 0x9BC169D4u: return ordinal==0x0001u;
              case 0x9BC169E4u: return ordinal==0x0282u;
              case 0x9BC169F4u: return ordinal==0x0002u;
              default: return false;
            }
          }
          // Guide.ChatAndMessenger.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==69632u && binary.GetEntryPoint()==0x90106A98u) {
            switch (sym.address) {
              case 0x9010878Cu: return ordinal==0x024Cu;
              case 0x9010879Cu: return ordinal==0x024Bu;
              case 0x901087ACu: return ordinal==0x0346u;
              case 0x901087BCu: return ordinal==0x033Cu;
              case 0x901087CCu: return ordinal==0x0196u;
              case 0x901087DCu: return ordinal==0x03E5u;
              case 0x901087ECu: return ordinal==0x0245u;
              case 0x901087FCu: return ordinal==0x0331u;
              case 0x9010880Cu: return ordinal==0x0379u;
              case 0x9010881Cu: return ordinal==0x037Au;
              case 0x9010882Cu: return ordinal==0x037Bu;
              case 0x9010883Cu: return ordinal==0x033Bu;
              case 0x9010884Cu: return ordinal==0x0342u;
              case 0x9010885Cu: return ordinal==0x0397u;
              case 0x9010886Cu: return ordinal==0x034Eu;
              case 0x9010887Cu: return ordinal==0x0340u;
              case 0x9010888Cu: return ordinal==0x034Cu;
              case 0x9010889Cu: return ordinal==0x0355u;
              case 0x901088ACu: return ordinal==0x0361u;
              case 0x901088BCu: return ordinal==0x0326u;
              case 0x901088CCu: return ordinal==0x0320u;
              case 0x901088DCu: return ordinal==0x0349u;
              case 0x901088ECu: return ordinal==0x0193u;
              case 0x901088FCu: return ordinal==0x0353u;
              case 0x9010890Cu: return ordinal==0x034Fu;
              case 0x9010891Cu: return ordinal==0x0322u;
              case 0x9010892Cu: return ordinal==0x035Fu;
              case 0x9010893Cu: return ordinal==0x082Au;
              case 0x9010894Cu: return ordinal==0x034Bu;
              case 0x9010895Cu: return ordinal==0x0336u;
              case 0x9010896Cu: return ordinal==0x0325u;
              case 0x9010897Cu: return ordinal==0x0350u;
              case 0x9010898Cu: return ordinal==0x037Cu;
              case 0x9010899Cu: return ordinal==0x0348u;
              case 0x901089ACu: return ordinal==0x031Eu;
              case 0x901089BCu: return ordinal==0x031Bu;
              case 0x901089CCu: return ordinal==0x0362u;
              case 0x901089DCu: return ordinal==0x03E4u;
              case 0x901089ECu: return ordinal==0x01CBu;
              case 0x901089FCu: return ordinal==0x020Au;
              case 0x90108A0Cu: return ordinal==0x03E7u;
              case 0x90108A1Cu: return ordinal==0x02E4u;
              case 0x90108A2Cu: return ordinal==0x0AFFu;
              case 0x90108A3Cu: return ordinal==0x02E9u;
              case 0x90108A4Cu: return ordinal==0x020Fu;
              case 0x90108A5Cu: return ordinal==0x0359u;
              case 0x90108A6Cu: return ordinal==0x0357u;
              case 0x90108A7Cu: return ordinal==0x0235u;
              case 0x90108A8Cu: return ordinal==0x021Cu;
              case 0x90108A9Cu: return ordinal==0x0212u;
              case 0x90108AACu: return ordinal==0x0885u;
              case 0x90108ABCu: return ordinal==0x0B46u;
              case 0x90108ACCu: return ordinal==0x01CFu;
              case 0x90108ADCu: return ordinal==0x01CEu;
              case 0x90108AECu: return ordinal==0x0199u;
              case 0x90108AFCu: return ordinal==0x034Au;
              case 0x90108B0Cu: return ordinal==0x03E6u;
              case 0x90108B1Cu: return ordinal==0x033Fu;
              case 0x90108B2Cu: return ordinal==0x032Au;
              case 0x90108B3Cu: return ordinal==0x035Au;
              case 0x90108B4Cu: return ordinal==0x039Eu;
              case 0x90108B5Cu: return ordinal==0x035Bu;
              case 0x90108B6Cu: return ordinal==0x0372u;
              case 0x90108B7Cu: return ordinal==0x0371u;
              case 0x90108B8Cu: return ordinal==0x0B31u;
              case 0x90108B9Cu: return ordinal==0x0B30u;
              case 0x90108BACu: return ordinal==0x0B2Du;
              case 0x90108BBCu: return ordinal==0x0B2Cu;
              case 0x90108BCCu: return ordinal==0x0414u;
              case 0x90108BDCu: return ordinal==0x020Eu;
              case 0x90108BECu: return ordinal==0x02B6u;
              case 0x90108BFCu: return ordinal==0x02F2u;
              case 0x90108C0Cu: return ordinal==0x0364u;
              case 0x90108C1Cu: return ordinal==0x02DEu;
              case 0x90108C2Cu: return ordinal==0x02DBu;
              case 0x90108C3Cu: return ordinal==0x0306u;
              case 0x90108C4Cu: return ordinal==0x0305u;
              case 0x90108C5Cu: return ordinal==0x0B03u;
              case 0x90108C6Cu: return ordinal==0x0B0Fu;
              case 0x90108C7Cu: return ordinal==0x06A5u;
              case 0x90108C8Cu: return ordinal==0x085Du;
              case 0x90108C9Cu: return ordinal==0x085Eu;
              case 0x90108CACu: return ordinal==0x032Cu;
              case 0x90108CBCu: return ordinal==0x0440u;
              case 0x90108CCCu: return ordinal==0x028Bu;
              case 0x90108CDCu: return ordinal==0x085Fu;
              case 0x90108CECu: return ordinal==0x02EFu;
              case 0x90108CFCu: return ordinal==0x028Au;
              case 0x90108D0Cu: return ordinal==0x0358u;
              case 0x90108D1Cu: return ordinal==0x02D5u;
              case 0x90108D2Cu: return ordinal==0x01ECu;
              case 0x90108D3Cu: return ordinal==0x01EBu;
              case 0x90108D4Cu: return ordinal==0x01EAu;
              case 0x90108D5Cu: return ordinal==0x01F4u;
              case 0x90108D6Cu: return ordinal==0x01F7u;
              case 0x90108D7Cu: return ordinal==0x0419u;
              case 0x90108D8Cu: return ordinal==0x042Bu;
              case 0x90108E3Cu: return ordinal==0x0415u;
              case 0x90108E4Cu: return ordinal==0x0395u;
              case 0x90108E5Cu: return ordinal==0x0335u;
              case 0x90108E6Cu: return ordinal==0x0329u;
              case 0x90108E7Cu: return ordinal==0x0001u;
              case 0x90108E8Cu: return ordinal==0x0282u;
              case 0x90108E9Cu: return ordinal==0x0002u;
              default: return false;
            }
          }
          // Guide.Friends.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==471040u && binary.GetEntryPoint()==0x9012DAC0u) {
            switch (sym.address) {
              case 0x9013CE80u: return ordinal==0x028Au;
              case 0x9013CE90u: return ordinal==0x0415u;
              case 0x9013CEA0u: return ordinal==0x01F8u;
              case 0x9013CEB0u: return ordinal==0x043Bu;
              case 0x9013CEC0u: return ordinal==0x043Au;
              case 0x9013CED0u: return ordinal==0x03D2u;
              case 0x9013CEE0u: return ordinal==0x03CEu;
              case 0x9013CEF0u: return ordinal==0x0322u;
              case 0x9013CF00u: return ordinal==0x033Fu;
              case 0x9013CF10u: return ordinal==0x035Fu;
              case 0x9013CF20u: return ordinal==0x0397u;
              case 0x9013CF30u: return ordinal==0x0346u;
              case 0x9013CF40u: return ordinal==0x028Bu;
              case 0x9013CF50u: return ordinal==0x0290u;
              case 0x9013CF60u: return ordinal==0x01CFu;
              case 0x9013CF70u: return ordinal==0x0B15u;
              case 0x9013CF80u: return ordinal==0x045Fu;
              case 0x9013CF90u: return ordinal==0x022Au;
              case 0x9013CFA0u: return ordinal==0x0219u;
              case 0x9013CFB0u: return ordinal==0x02E9u;
              case 0x9013CFC0u: return ordinal==0x01CDu;
              case 0x9013CFD0u: return ordinal==0x01CEu;
              case 0x9013CFE0u: return ordinal==0x01A5u;
              case 0x9013CFF0u: return ordinal==0x01A3u;
              case 0x9013D000u: return ordinal==0x02EDu;
              case 0x9013D010u: return ordinal==0x0210u;
              case 0x9013D020u: return ordinal==0x0136u;
              case 0x9013D030u: return ordinal==0x02B6u;
              case 0x9013D040u: return ordinal==0x0414u;
              case 0x9013D050u: return ordinal==0x0B03u;
              case 0x9013D060u: return ordinal==0x0250u;
              case 0x9013D070u: return ordinal==0x0279u;
              case 0x9013D080u: return ordinal==0x0327u;
              case 0x9013D090u: return ordinal==0x033Au;
              case 0x9013D0A0u: return ordinal==0x032Cu;
              case 0x9013D0B0u: return ordinal==0x0332u;
              case 0x9013D0C0u: return ordinal==0x02E8u;
              case 0x9013D0D0u: return ordinal==0x0294u;
              case 0x9013D0E0u: return ordinal==0x01A6u;
              case 0x9013D0F0u: return ordinal==0x01ACu;
              case 0x9013D100u: return ordinal==0x0B46u;
              case 0x9013D110u: return ordinal==0x020Fu;
              case 0x9013D120u: return ordinal==0x035Au;
              case 0x9013D130u: return ordinal==0x0357u;
              case 0x9013D140u: return ordinal==0x0416u;
              case 0x9013D150u: return ordinal==0x032Au;
              case 0x9013D160u: return ordinal==0x0B1Au;
              case 0x9013D170u: return ordinal==0x01BBu;
              case 0x9013D180u: return ordinal==0x0331u;
              case 0x9013D190u: return ordinal==0x031Eu;
              case 0x9013D1A0u: return ordinal==0x031Bu;
              case 0x9013D1B0u: return ordinal==0x0364u;
              case 0x9013D1C0u: return ordinal==0x02B9u;
              case 0x9013D1D0u: return ordinal==0x02F2u;
              case 0x9013D1E0u: return ordinal==0x020Au;
              case 0x9013D1F0u: return ordinal==0x0371u;
              case 0x9013D200u: return ordinal==0x0313u;
              case 0x9013D210u: return ordinal==0x0B07u;
              case 0x9013D220u: return ordinal==0x0372u;
              case 0x9013D230u: return ordinal==0x0393u;
              case 0x9013D240u: return ordinal==0x01E5u;
              case 0x9013D250u: return ordinal==0x02C6u;
              case 0x9013D260u: return ordinal==0x02F8u;
              case 0x9013D270u: return ordinal==0x0358u;
              case 0x9013D280u: return ordinal==0x033Cu;
              case 0x9013D290u: return ordinal==0x039Eu;
              case 0x9013D2A0u: return ordinal==0x035Bu;
              case 0x9013D2B0u: return ordinal==0x0326u;
              case 0x9013D2C0u: return ordinal==0x024Cu;
              case 0x9013D2D0u: return ordinal==0x024Bu;
              case 0x9013D2E0u: return ordinal==0x0303u;
              case 0x9013D2F0u: return ordinal==0x0323u;
              case 0x9013D300u: return ordinal==0x0386u;
              case 0x9013D310u: return ordinal==0x070Cu;
              case 0x9013D320u: return ordinal==0x0A8Du;
              case 0x9013D330u: return ordinal==0x0438u;
              case 0x9013D340u: return ordinal==0x0246u;
              case 0x9013D350u: return ordinal==0x04ACu;
              case 0x9013D360u: return ordinal==0x0245u;
              case 0x9013D370u: return ordinal==0x0A8Cu;
              case 0x9013D380u: return ordinal==0x02B8u;
              case 0x9013D390u: return ordinal==0x0B02u;
              case 0x9013D3A0u: return ordinal==0x02C2u;
              case 0x9013D3B0u: return ordinal==0x01DBu;
              case 0x9013D3C0u: return ordinal==0x02D3u;
              case 0x9013D3D0u: return ordinal==0x02D0u;
              case 0x9013D3E0u: return ordinal==0x01F5u;
              case 0x9013D3F0u: return ordinal==0x0B31u;
              case 0x9013D400u: return ordinal==0x0B30u;
              case 0x9013D410u: return ordinal==0x0B2Du;
              case 0x9013D420u: return ordinal==0x0B2Cu;
              case 0x9013D430u: return ordinal==0x0379u;
              case 0x9013D440u: return ordinal==0x037Au;
              case 0x9013D450u: return ordinal==0x037Bu;
              case 0x9013D460u: return ordinal==0x033Bu;
              case 0x9013D470u: return ordinal==0x0342u;
              case 0x9013D480u: return ordinal==0x034Eu;
              case 0x9013D490u: return ordinal==0x0340u;
              case 0x9013D4A0u: return ordinal==0x034Cu;
              case 0x9013D4B0u: return ordinal==0x0355u;
              case 0x9013D4C0u: return ordinal==0x0361u;
              case 0x9013D4D0u: return ordinal==0x0320u;
              case 0x9013D4E0u: return ordinal==0x0349u;
              case 0x9013D4F0u: return ordinal==0x0193u;
              case 0x9013D500u: return ordinal==0x0353u;
              case 0x9013D510u: return ordinal==0x034Fu;
              case 0x9013D520u: return ordinal==0x082Au;
              case 0x9013D530u: return ordinal==0x034Bu;
              case 0x9013D540u: return ordinal==0x0336u;
              case 0x9013D550u: return ordinal==0x0325u;
              case 0x9013D560u: return ordinal==0x0350u;
              case 0x9013D570u: return ordinal==0x037Cu;
              case 0x9013D580u: return ordinal==0x0348u;
              case 0x9013D590u: return ordinal==0x0362u;
              case 0x9013D5A0u: return ordinal==0x06A5u;
              case 0x9013D5B0u: return ordinal==0x0196u;
              case 0x9013D5C0u: return ordinal==0x03E5u;
              case 0x9013D5D0u: return ordinal==0x021Eu;
              case 0x9013D5E0u: return ordinal==0x0359u;
              case 0x9013D5F0u: return ordinal==0x041Au;
              case 0x9013D600u: return ordinal==0x03E7u;
              case 0x9013D610u: return ordinal==0x034Au;
              case 0x9013D620u: return ordinal==0x03E4u;
              case 0x9013D630u: return ordinal==0x01CBu;
              case 0x9013D640u: return ordinal==0x0199u;
              case 0x9013D650u: return ordinal==0x0377u;
              case 0x9013D660u: return ordinal==0x03E6u;
              case 0x9013D670u: return ordinal==0x01E6u;
              case 0x9013D680u: return ordinal==0x03B6u;
              case 0x9013D690u: return ordinal==0x03B5u;
              case 0x9013D6A0u: return ordinal==0x0335u;
              case 0x9013D6B0u: return ordinal==0x0329u;
              case 0x9013D6C0u: return ordinal==0x0370u;
              case 0x9013D6D0u: return ordinal==0x0391u;
              case 0x9013D6E0u: return ordinal==0x01EAu;
              case 0x9013D6F0u: return ordinal==0x01ECu;
              case 0x9013D700u: return ordinal==0x01E8u;
              case 0x9013D710u: return ordinal==0x01E7u;
              case 0x9013D720u: return ordinal==0x0467u;
              case 0x9013D730u: return ordinal==0x0440u;
              case 0x9013D740u: return ordinal==0x0338u;
              case 0x9013D750u: return ordinal==0x02C3u;
              case 0x9013D760u: return ordinal==0x02C4u;
              case 0x9013D770u: return ordinal==0x0291u;
              case 0x9013D780u: return ordinal==0x04A7u;
              case 0x9013D790u: return ordinal==0x0212u;
              case 0x9013D7A0u: return ordinal==0x0334u;
              case 0x9013D7B0u: return ordinal==0x0399u;
              case 0x9013D7C0u: return ordinal==0x02C1u;
              case 0x9013D7D0u: return ordinal==0x0460u;
              case 0x9013D7E0u: return ordinal==0x020Cu;
              case 0x9013D7F0u: return ordinal==0x0328u;
              case 0x9013D800u: return ordinal==0x0B09u;
              case 0x9013D810u: return ordinal==0x0B06u;
              case 0x9013D820u: return ordinal==0x0B12u;
              case 0x9013D830u: return ordinal==0x0B08u;
              case 0x9013D840u: return ordinal==0x0384u;
              case 0x9013D850u: return ordinal==0x03B8u;
              case 0x9013D860u: return ordinal==0x0385u;
              case 0x9013D870u: return ordinal==0x0330u;
              case 0x9013D880u: return ordinal==0x03A4u;
              case 0x9013D890u: return ordinal==0x01F4u;
              case 0x9013D8A0u: return ordinal==0x03A3u;
              case 0x9013D8B0u: return ordinal==0x03A2u;
              case 0x9013D8C0u: return ordinal==0x0211u;
              case 0x9013D8D0u: return ordinal==0x022Eu;
              case 0x9013D8E0u: return ordinal==0x0308u;
              case 0x9013D8F0u: return ordinal==0x0309u;
              case 0x9013D900u: return ordinal==0x0AFFu;
              case 0x9013D910u: return ordinal==0x0B18u;
              case 0x9013D920u: return ordinal==0x0395u;
              case 0x9013D930u: return ordinal==0x0337u;
              case 0x9013D940u: return ordinal==0x0B0Fu;
              case 0x9013D950u: return ordinal==0x0446u;
              case 0x9013D960u: return ordinal==0x0B00u;
              case 0x9013D970u: return ordinal==0x0AFCu;
              case 0x9013D980u: return ordinal==0x042Bu;
              case 0x9013D990u: return ordinal==0x0374u;
              case 0x9013D9A0u: return ordinal==0x02D5u;
              case 0x9013D9B0u: return ordinal==0x0280u;
              case 0x9013D9C0u: return ordinal==0x0249u;
              case 0x9013D9D0u: return ordinal==0x0244u;
              case 0x9013D9E0u: return ordinal==0x0299u;
              case 0x9013D9F0u: return ordinal==0x01EDu;
              case 0x9013DA00u: return ordinal==0x01EBu;
              case 0x9013DA10u: return ordinal==0x0419u;
              case 0x9013DA20u: return ordinal==0x03EEu;
              case 0x9013DA30u: return ordinal==0x03EFu;
              case 0x9013DA40u: return ordinal==0x01F7u;
              case 0x9013DA50u: return ordinal==0x0135u;
              case 0x9013DA60u: return ordinal==0x0468u;
              case 0x9013DA70u: return ordinal==0x041Bu;
              case 0x9013DBF0u: return ordinal==0x0378u;
              case 0x9013DC00u: return ordinal==0x0B1Bu;
              case 0x9013DC10u: return ordinal==0x0235u;
              case 0x9013DC20u: return ordinal==0x0533u;
              case 0x9013DC30u: return ordinal==0x0534u;
              case 0x9013DC40u: return ordinal==0x0659u;
              case 0x9013DC50u: return ordinal==0x0256u;
              case 0x9013DC60u: return ordinal==0x0282u;
              case 0x9013DC70u: return ordinal==0x0368u;
              case 0x9013DC80u: return ordinal==0x0443u;
              case 0x9013DC90u: return ordinal==0x0585u;
              case 0x9013DCA0u: return ordinal==0x050Du;
              case 0x9013DCB0u: return ordinal==0x070Du;
              case 0x9013DCC0u: return ordinal==0x04A5u;
              case 0x9013DCD0u: return ordinal==0x0001u;
              case 0x9013DCE0u: return ordinal==0x0002u;
              case 0x9013DCF0u: return ordinal==0x0070u;
              default: return false;
            }
          }
          // Guide.Beacons.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==569344u && binary.GetEntryPoint()==0x901119E0u) {
            switch (sym.address) {
              case 0x9015B4C4u: return ordinal==0x024Cu;
              case 0x9015B4D4u: return ordinal==0x01CBu;
              case 0x9015B4E4u: return ordinal==0x01FFu;
              case 0x9015B4F4u: return ordinal==0x024Bu;
              case 0x9015B504u: return ordinal==0x0489u;
              case 0x9015B514u: return ordinal==0x048Au;
              case 0x9015B524u: return ordinal==0x01ECu;
              case 0x9015B534u: return ordinal==0x01EBu;
              case 0x9015B544u: return ordinal==0x01EAu;
              case 0x9015B554u: return ordinal==0x01F4u;
              case 0x9015B564u: return ordinal==0x01F7u;
              case 0x9015B574u: return ordinal==0x043Au;
              case 0x9015B584u: return ordinal==0x042Bu;
              case 0x9015B594u: return ordinal==0x041Bu;
              case 0x9015B5C4u: return ordinal==0x0468u;
              case 0x9015B5D4u: return ordinal==0x0438u;
              case 0x9015B5E4u: return ordinal==0x0416u;
              case 0x9015B5F4u: return ordinal==0x041Au;
              case 0x9015B604u: return ordinal==0x0414u;
              case 0x9015B614u: return ordinal==0x0447u;
              case 0x9015B624u: return ordinal==0x0441u;
              case 0x9015B634u: return ordinal==0x0415u;
              case 0x9015B644u: return ordinal==0x041Eu;
              case 0x9015B654u: return ordinal==0x0417u;
              case 0x9015B664u: return ordinal==0x02C1u;
              case 0x9015B674u: return ordinal==0x04D0u;
              case 0x9015B684u: return ordinal==0x01FDu;
              case 0x9015B694u: return ordinal==0x01FEu;
              case 0x9015B6A4u: return ordinal==0x0291u;
              case 0x9015B6B4u: return ordinal==0x028Bu;
              case 0x9015B6C4u: return ordinal==0x0211u;
              case 0x9015B6D4u: return ordinal==0x0228u;
              case 0x9015B6E4u: return ordinal==0x020Cu;
              case 0x9015B6F4u: return ordinal==0x02B8u;
              case 0x9015B704u: return ordinal==0x0220u;
              case 0x9015B714u: return ordinal==0x04A4u;
              case 0x9015B724u: return ordinal==0x04A5u;
              case 0x9015B734u: return ordinal==0x03D2u;
              case 0x9015B744u: return ordinal==0x020Au;
              case 0x9015B754u: return ordinal==0x043Bu;
              case 0x9015B764u: return ordinal==0x0250u;
              case 0x9015B774u: return ordinal==0x02F3u;
              case 0x9015B784u: return ordinal==0x02EEu;
              case 0x9015B794u: return ordinal==0x020Fu;
              case 0x9015B7A4u: return ordinal==0x0532u;
              case 0x9015B7B4u: return ordinal==0x02CAu;
              case 0x9015B7C4u: return ordinal==0x02E9u;
              case 0x9015B7D4u: return ordinal==0x03D1u;
              case 0x9015B7E4u: return ordinal==0x0839u;
              case 0x9015B7F4u: return ordinal==0x0444u;
              case 0x9015B804u: return ordinal==0x0443u;
              case 0x9015B814u: return ordinal==0x01A0u;
              case 0x9015B824u: return ordinal==0x019Fu;
              case 0x9015B834u: return ordinal==0x01A1u;
              case 0x9015B844u: return ordinal==0x0AA8u;
              case 0x9015B854u: return ordinal==0x083Cu;
              case 0x9015B864u: return ordinal==0x02ECu;
              case 0x9015B874u: return ordinal==0x0652u;
              case 0x9015B884u: return ordinal==0x0890u;
              case 0x9015B894u: return ordinal==0x0B46u;
              case 0x9015B8A4u: return ordinal==0x0282u;
              case 0x9015B8B4u: return ordinal==0x02BEu;
              case 0x9015B8C4u: return ordinal==0x0191u;
              case 0x9015B8D4u: return ordinal==0x070Cu;
              case 0x9015B8E4u: return ordinal==0x0442u;
              case 0x9015B8F4u: return ordinal==0x0436u;
              case 0x9015B904u: return ordinal==0x01F8u;
              case 0x9015B914u: return ordinal==0x023Au;
              case 0x9015B924u: return ordinal==0x0492u;
              case 0x9015B934u: return ordinal==0x0227u;
              case 0x9015B944u: return ordinal==0x0239u;
              case 0x9015B954u: return ordinal==0x0212u;
              case 0x9015B964u: return ordinal==0x0210u;
              case 0x9015B974u: return ordinal==0x0217u;
              case 0x9015B984u: return ordinal==0x0255u;
              case 0x9015B994u: return ordinal==0x022Au;
              case 0x9015B9A4u: return ordinal==0x021Au;
              case 0x9015B9B4u: return ordinal==0x0232u;
              case 0x9015B9C4u: return ordinal==0x0231u;
              case 0x9015B9D4u: return ordinal==0x0534u;
              case 0x9015B9E4u: return ordinal==0x0533u;
              case 0x9015B9F4u: return ordinal==0x0213u;
              case 0x9015BA04u: return ordinal==0x0AFFu;
              case 0x9015BA14u: return ordinal==0x0256u;
              case 0x9015BA24u: return ordinal==0x0425u;
              case 0x9015BA34u: return ordinal==0x0420u;
              case 0x9015BA44u: return ordinal==0x0446u;
              case 0x9015BA54u: return ordinal==0x0368u;
              case 0x9015BA64u: return ordinal==0x080Du;
              case 0x9015BA74u: return ordinal==0x0347u;
              case 0x9015BA84u: return ordinal==0x0348u;
              case 0x9015BA94u: return ordinal==0x0331u;
              case 0x9015BAA4u: return ordinal==0x037Cu;
              case 0x9015BAB4u: return ordinal==0x080Eu;
              case 0x9015BAC4u: return ordinal==0x0379u;
              case 0x9015BAD4u: return ordinal==0x037Au;
              case 0x9015BAE4u: return ordinal==0x03A1u;
              case 0x9015BAF4u: return ordinal==0x03A0u;
              case 0x9015BB04u: return ordinal==0x080Bu;
              case 0x9015BB14u: return ordinal==0x080Cu;
              case 0x9015BB24u: return ordinal==0x081Cu;
              case 0x9015BB34u: return ordinal==0x081Du;
              case 0x9015BB44u: return ordinal==0x081Eu;
              case 0x9015BB54u: return ordinal==0x081Fu;
              case 0x9015BB64u: return ordinal==0x0820u;
              case 0x9015BB74u: return ordinal==0x0807u;
              case 0x9015BB84u: return ordinal==0x0325u;
              case 0x9015BB94u: return ordinal==0x0326u;
              case 0x9015BBA4u: return ordinal==0x0808u;
              case 0x9015BBB4u: return ordinal==0x0809u;
              case 0x9015BBC4u: return ordinal==0x033Eu;
              case 0x9015BBD4u: return ordinal==0x033Du;
              case 0x9015BBE4u: return ordinal==0x0371u;
              case 0x9015BBF4u: return ordinal==0x0341u;
              case 0x9015BC04u: return ordinal==0x080Au;
              case 0x9015BC14u: return ordinal==0x0364u;
              case 0x9015BC24u: return ordinal==0x03A6u;
              case 0x9015BC34u: return ordinal==0x0398u;
              case 0x9015BC44u: return ordinal==0x082Cu;
              case 0x9015BC54u: return ordinal==0x039Au;
              case 0x9015BC64u: return ordinal==0x082Du;
              case 0x9015BC74u: return ordinal==0x037Bu;
              case 0x9015BC84u: return ordinal==0x082Eu;
              case 0x9015BC94u: return ordinal==0x02B6u;
              case 0x9015BCA4u: return ordinal==0x0366u;
              case 0x9015BCB4u: return ordinal==0x0363u;
              case 0x9015BCC4u: return ordinal==0x0837u;
              case 0x9015BCD4u: return ordinal==0x080Fu;
              case 0x9015BCE4u: return ordinal==0x03BAu;
              case 0x9015BCF4u: return ordinal==0x03B9u;
              case 0x9015BD04u: return ordinal==0x0397u;
              case 0x9015BD14u: return ordinal==0x0344u;
              case 0x9015BD24u: return ordinal==0x033Bu;
              case 0x9015BD34u: return ordinal==0x0342u;
              case 0x9015BD44u: return ordinal==0x038Fu;
              case 0x9015BD54u: return ordinal==0x0810u;
              case 0x9015BD64u: return ordinal==0x0382u;
              case 0x9015BD74u: return ordinal==0x0383u;
              case 0x9015BD84u: return ordinal==0x0811u;
              case 0x9015BD94u: return ordinal==0x0381u;
              case 0x9015BDA4u: return ordinal==0x0357u;
              case 0x9015BDB4u: return ordinal==0x0359u;
              case 0x9015BDC4u: return ordinal==0x035Au;
              case 0x9015BDD4u: return ordinal==0x035Eu;
              case 0x9015BDE4u: return ordinal==0x035Du;
              case 0x9015BDF4u: return ordinal==0x035Cu;
              case 0x9015BE04u: return ordinal==0x035Bu;
              case 0x9015BE14u: return ordinal==0x048Fu;
              case 0x9015BE24u: return ordinal==0x039Eu;
              case 0x9015BE34u: return ordinal==0x035Fu;
              case 0x9015BE44u: return ordinal==0x0358u;
              case 0x9015BE54u: return ordinal==0x0812u;
              case 0x9015BE64u: return ordinal==0x0389u;
              case 0x9015BE74u: return ordinal==0x0387u;
              case 0x9015BE84u: return ordinal==0x0388u;
              case 0x9015BE94u: return ordinal==0x033Fu;
              case 0x9015BEA4u: return ordinal==0x03B6u;
              case 0x9015BEB4u: return ordinal==0x0394u;
              case 0x9015BEC4u: return ordinal==0x0393u;
              case 0x9015BED4u: return ordinal==0x0328u;
              case 0x9015BEE4u: return ordinal==0x0329u;
              case 0x9015BEF4u: return ordinal==0x0378u;
              case 0x9015BF04u: return ordinal==0x0372u;
              case 0x9015BF14u: return ordinal==0x032Au;
              case 0x9015BF24u: return ordinal==0x032Bu;
              case 0x9015BF34u: return ordinal==0x032Cu;
              case 0x9015BF44u: return ordinal==0x032Eu;
              case 0x9015BF54u: return ordinal==0x032Fu;
              case 0x9015BF64u: return ordinal==0x0330u;
              case 0x9015BF74u: return ordinal==0x037Du;
              case 0x9015BF84u: return ordinal==0x0816u;
              case 0x9015BF94u: return ordinal==0x0334u;
              case 0x9015BFA4u: return ordinal==0x0373u;
              case 0x9015BFB4u: return ordinal==0x0385u;
              case 0x9015BFC4u: return ordinal==0x03A5u;
              case 0x9015BFD4u: return ordinal==0x0335u;
              case 0x9015BFE4u: return ordinal==0x0337u;
              case 0x9015BFF4u: return ordinal==0x037Eu;
              case 0x9015C004u: return ordinal==0x0384u;
              case 0x9015C014u: return ordinal==0x083Fu;
              case 0x9015C024u: return ordinal==0x03E2u;
              case 0x9015C034u: return ordinal==0x0322u;
              case 0x9015C044u: return ordinal==0x0377u;
              case 0x9015C054u: return ordinal==0x0815u;
              case 0x9015C064u: return ordinal==0x03DFu;
              case 0x9015C074u: return ordinal==0x0817u;
              case 0x9015C084u: return ordinal==0x0818u;
              case 0x9015C094u: return ordinal==0x03B1u;
              case 0x9015C0A4u: return ordinal==0x0819u;
              case 0x9015C0B4u: return ordinal==0x081Au;
              case 0x9015C0C4u: return ordinal==0x02F2u;
              case 0x9015C0D4u: return ordinal==0x081Bu;
              case 0x9015C0E4u: return ordinal==0x01F5u;
              case 0x9015C0F4u: return ordinal==0x0336u;
              case 0x9015C104u: return ordinal==0x0350u;
              case 0x9015C114u: return ordinal==0x0196u;
              case 0x9015C124u: return ordinal==0x0245u;
              case 0x9015C134u: return ordinal==0x040Bu;
              case 0x9015C144u: return ordinal==0x0349u;
              case 0x9015C154u: return ordinal==0x0199u;
              case 0x9015C164u: return ordinal==0x0246u;
              case 0x9015C174u: return ordinal==0x0770u;
              case 0x9015C184u: return ordinal==0x09C4u;
              case 0x9015C194u: return ordinal==0x03EDu;
              case 0x9015C1A4u: return ordinal==0x0270u;
              case 0x9015C1B4u: return ordinal==0x020Bu;
              case 0x9015C1C4u: return ordinal==0x01CFu;
              case 0x9015C1D4u: return ordinal==0x0298u;
              case 0x9015C1E4u: return ordinal==0x02D5u;
              case 0x9015C1F4u: return ordinal==0x0B3Du;
              case 0x9015C204u: return ordinal==0x0469u;
              case 0x9015C214u: return ordinal==0x04F3u;
              case 0x9015C224u: return ordinal==0x083Du;
              case 0x9015C234u: return ordinal==0x0B38u;
              case 0x9015C244u: return ordinal==0x01E5u;
              case 0x9015C254u: return ordinal==0x070Du;
              case 0x9015C264u: return ordinal==0x0419u;
              case 0x9015C274u: return ordinal==0x0433u;
              case 0x9015C284u: return ordinal==0x0001u;
              case 0x9015C294u: return ordinal==0x0002u;
              case 0x9015C2A4u: return ordinal==0x0035u;
              case 0x9015C2B4u: return ordinal==0x00DBu;
              case 0x9015C2C4u: return ordinal==0x03EEu;
              case 0x9015C2D4u: return ordinal==0x03EFu;
              case 0x9015C2E4u: return ordinal==0x0136u;
              case 0x9015C2F4u: return ordinal==0x042Cu;
              case 0x9015C4C4u: return ordinal==0x08D2u;
              case 0x9015C4D4u: return ordinal==0x08AAu;
              case 0x9015C4E4u: return ordinal==0x08A2u;
              case 0x9015C4F4u: return ordinal==0x08A3u;
              case 0x9015C504u: return ordinal==0x08D0u;
              case 0x9015C514u: return ordinal==0x0070u;
              case 0x9015C524u: return ordinal==0x00C9u;
              case 0x9015C534u: return ordinal==0x00CAu;
              case 0x9015C544u: return ordinal==0x00CBu;
              case 0x9015C554u: return ordinal==0x00CCu;
              case 0x9015C564u: return ordinal==0x00CDu;
              case 0x9015C574u: return ordinal==0x00CEu;
              case 0x9015C584u: return ordinal==0x00D0u;
              case 0x9015C594u: return ordinal==0x00D1u;
              case 0x9015C5A4u: return ordinal==0x00D2u;
              case 0x9015C5B4u: return ordinal==0x00D3u;
              case 0x9015C5C4u: return ordinal==0x00D4u;
              case 0x9015C5D4u: return ordinal==0x00D7u;
              case 0x9015C5E4u: return ordinal==0x00D8u;
              default: return false;
            }
          }
          // Guide.Voicemail.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==188416u && binary.GetEntryPoint()==0x9010CA60u) {
            switch (sym.address) {
              case 0x90114AC4u: return ordinal==0x024Cu;
              case 0x90114AD4u: return ordinal==0x024Bu;
              case 0x90114AE4u: return ordinal==0x0196u;
              case 0x90114AF4u: return ordinal==0x01ECu;
              case 0x90114B04u: return ordinal==0x0245u;
              case 0x90114B14u: return ordinal==0x0349u;
              case 0x90114B24u: return ordinal==0x0199u;
              case 0x90114B34u: return ordinal==0x033Bu;
              case 0x90114B44u: return ordinal==0x0342u;
              case 0x90114B54u: return ordinal==0x034Eu;
              case 0x90114B64u: return ordinal==0x0340u;
              case 0x90114B74u: return ordinal==0x034Cu;
              case 0x90114B84u: return ordinal==0x0355u;
              case 0x90114B94u: return ordinal==0x0361u;
              case 0x90114BA4u: return ordinal==0x0326u;
              case 0x90114BB4u: return ordinal==0x0320u;
              case 0x90114BC4u: return ordinal==0x0193u;
              case 0x90114BD4u: return ordinal==0x0353u;
              case 0x90114BE4u: return ordinal==0x034Fu;
              case 0x90114BF4u: return ordinal==0x0322u;
              case 0x90114C04u: return ordinal==0x035Fu;
              case 0x90114C14u: return ordinal==0x082Au;
              case 0x90114C24u: return ordinal==0x034Bu;
              case 0x90114C34u: return ordinal==0x0336u;
              case 0x90114C44u: return ordinal==0x0325u;
              case 0x90114C54u: return ordinal==0x0350u;
              case 0x90114C64u: return ordinal==0x031Eu;
              case 0x90114C74u: return ordinal==0x031Bu;
              case 0x90114C84u: return ordinal==0x0362u;
              case 0x90114C94u: return ordinal==0x0359u;
              case 0x90114CA4u: return ordinal==0x0346u;
              case 0x90114CB4u: return ordinal==0x0357u;
              case 0x90114CC4u: return ordinal==0x034Au;
              case 0x90114CD4u: return ordinal==0x01F8u;
              case 0x90114CE4u: return ordinal==0x0397u;
              case 0x90114CF4u: return ordinal==0x032Au;
              case 0x90114D04u: return ordinal==0x0388u;
              case 0x90114D14u: return ordinal==0x039Eu;
              case 0x90114D24u: return ordinal==0x035Bu;
              case 0x90114D34u: return ordinal==0x033Cu;
              case 0x90114D44u: return ordinal==0x0310u;
              case 0x90114D54u: return ordinal==0x0208u;
              case 0x90114D64u: return ordinal==0x0338u;
              case 0x90114D74u: return ordinal==0x0835u;
              case 0x90114D84u: return ordinal==0x01EBu;
              case 0x90114D94u: return ordinal==0x03B4u;
              case 0x90114DA4u: return ordinal==0x0363u;
              case 0x90114DB4u: return ordinal==0x0364u;
              case 0x90114DC4u: return ordinal==0x0372u;
              case 0x90114DD4u: return ordinal==0x043Bu;
              case 0x90114DE4u: return ordinal==0x0415u;
              case 0x90114DF4u: return ordinal==0x038Cu;
              case 0x90114E04u: return ordinal==0x03E7u;
              case 0x90114E14u: return ordinal==0x03A8u;
              case 0x90114E24u: return ordinal==0x03A9u;
              case 0x90114E34u: return ordinal==0x03B3u;
              case 0x90114E44u: return ordinal==0x03ADu;
              case 0x90114E54u: return ordinal==0x03B0u;
              case 0x90114E64u: return ordinal==0x03B1u;
              case 0x90114E74u: return ordinal==0x03B2u;
              case 0x90114E84u: return ordinal==0x039Du;
              case 0x90114E94u: return ordinal==0x03E6u;
              case 0x90114EA4u: return ordinal==0x033Fu;
              case 0x90114EB4u: return ordinal==0x03A7u;
              case 0x90114EC4u: return ordinal==0x0834u;
              case 0x90114ED4u: return ordinal==0x0885u;
              case 0x90114EE4u: return ordinal==0x084Eu;
              case 0x90114EF4u: return ordinal==0x084Bu;
              case 0x90114F04u: return ordinal==0x01EAu;
              case 0x90114F14u: return ordinal==0x084Du;
              case 0x90114F24u: return ordinal==0x0851u;
              case 0x90114F34u: return ordinal==0x01B1u;
              case 0x90114F44u: return ordinal==0x01B4u;
              case 0x90114F54u: return ordinal==0x01B2u;
              case 0x90114F64u: return ordinal==0x01B3u;
              case 0x90114F74u: return ordinal==0x01AFu;
              case 0x90114F84u: return ordinal==0x0335u;
              case 0x90114F94u: return ordinal==0x0329u;
              case 0x90114FA4u: return ordinal==0x0358u;
              case 0x90114FB4u: return ordinal==0x0332u;
              case 0x90114FC4u: return ordinal==0x043Au;
              case 0x90114FD4u: return ordinal==0x0191u;
              case 0x90114FE4u: return ordinal==0x01C5u;
              case 0x90114FF4u: return ordinal==0x0830u;
              case 0x90115004u: return ordinal==0x037Du;
              case 0x90115014u: return ordinal==0x0832u;
              case 0x90115024u: return ordinal==0x0831u;
              case 0x90115034u: return ordinal==0x082Fu;
              case 0x90115044u: return ordinal==0x0833u;
              case 0x90115054u: return ordinal==0x084Fu;
              case 0x90115064u: return ordinal==0x0489u;
              case 0x90115074u: return ordinal==0x048Au;
              case 0x901150D4u: return ordinal==0x08D0u;
              case 0x901150E4u: return ordinal==0x08D1u;
              case 0x901150F4u: return ordinal==0x08CFu;
              case 0x90115104u: return ordinal==0x08AAu;
              case 0x90115114u: return ordinal==0x0899u;
              case 0x90115124u: return ordinal==0x0898u;
              case 0x90115134u: return ordinal==0x089Du;
              case 0x90115144u: return ordinal==0x08AEu;
              case 0x90115154u: return ordinal==0x08BBu;
              case 0x90115164u: return ordinal==0x08BCu;
              case 0x90115174u: return ordinal==0x08ABu;
              case 0x90115184u: return ordinal==0x08B3u;
              case 0x90115194u: return ordinal==0x08A8u;
              case 0x901151A4u: return ordinal==0x08A7u;
              case 0x901151B4u: return ordinal==0x08C6u;
              case 0x901151C4u: return ordinal==0x08CAu;
              case 0x901151D4u: return ordinal==0x08C5u;
              case 0x901151E4u: return ordinal==0x08C4u;
              case 0x901151F4u: return ordinal==0x08CBu;
              case 0x90115204u: return ordinal==0x08CCu;
              case 0x90115214u: return ordinal==0x08ADu;
              case 0x90115224u: return ordinal==0x08ACu;
              case 0x90115234u: return ordinal==0x08AFu;
              case 0x90115244u: return ordinal==0x01F4u;
              case 0x90115254u: return ordinal==0x01F7u;
              default: return false;
            }
          }
          // Guide.PlayerFeedback.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==204800u && binary.GetEntryPoint()==0x901088A8u) {
            switch (sym.address) {
              case 0x9010E354u: return ordinal==0x024Cu;
              case 0x9010E364u: return ordinal==0x024Bu;
              case 0x9010E374u: return ordinal==0x01ECu;
              case 0x9010E384u: return ordinal==0x0196u;
              case 0x9010E394u: return ordinal==0x0245u;
              case 0x9010E3A4u: return ordinal==0x0349u;
              case 0x9010E3B4u: return ordinal==0x0199u;
              case 0x9010E3C4u: return ordinal==0x01EAu;
              case 0x9010E3D4u: return ordinal==0x033Bu;
              case 0x9010E3E4u: return ordinal==0x0342u;
              case 0x9010E3F4u: return ordinal==0x0397u;
              case 0x9010E404u: return ordinal==0x034Eu;
              case 0x9010E414u: return ordinal==0x0340u;
              case 0x9010E424u: return ordinal==0x034Cu;
              case 0x9010E434u: return ordinal==0x0355u;
              case 0x9010E444u: return ordinal==0x0361u;
              case 0x9010E454u: return ordinal==0x0326u;
              case 0x9010E464u: return ordinal==0x0320u;
              case 0x9010E474u: return ordinal==0x0193u;
              case 0x9010E484u: return ordinal==0x0353u;
              case 0x9010E494u: return ordinal==0x034Fu;
              case 0x9010E4A4u: return ordinal==0x0322u;
              case 0x9010E4B4u: return ordinal==0x035Fu;
              case 0x9010E4C4u: return ordinal==0x082Au;
              case 0x9010E4D4u: return ordinal==0x034Bu;
              case 0x9010E4E4u: return ordinal==0x0336u;
              case 0x9010E4F4u: return ordinal==0x0325u;
              case 0x9010E504u: return ordinal==0x0350u;
              case 0x9010E514u: return ordinal==0x031Eu;
              case 0x9010E524u: return ordinal==0x031Bu;
              case 0x9010E534u: return ordinal==0x0362u;
              case 0x9010E544u: return ordinal==0x03E5u;
              case 0x9010E554u: return ordinal==0x03E7u;
              case 0x9010E564u: return ordinal==0x01CBu;
              case 0x9010E574u: return ordinal==0x035Au;
              case 0x9010E584u: return ordinal==0x0359u;
              case 0x9010E594u: return ordinal==0x0357u;
              case 0x9010E5A4u: return ordinal==0x01F8u;
              case 0x9010E5B4u: return ordinal==0x02E9u;
              case 0x9010E5C4u: return ordinal==0x021Eu;
              case 0x9010E5D4u: return ordinal==0x020Au;
              case 0x9010E5E4u: return ordinal==0x0308u;
              case 0x9010E5F4u: return ordinal==0x0290u;
              case 0x9010E604u: return ordinal==0x034Au;
              case 0x9010E614u: return ordinal==0x03E4u;
              case 0x9010E624u: return ordinal==0x03E6u;
              case 0x9010E634u: return ordinal==0x033Fu;
              case 0x9010E644u: return ordinal==0x032Au;
              case 0x9010E654u: return ordinal==0x0346u;
              case 0x9010E664u: return ordinal==0x033Cu;
              case 0x9010E674u: return ordinal==0x0327u;
              case 0x9010E684u: return ordinal==0x033Au;
              case 0x9010E694u: return ordinal==0x0337u;
              case 0x9010E6A4u: return ordinal==0x0368u;
              case 0x9010E6B4u: return ordinal==0x0328u;
              case 0x9010E6C4u: return ordinal==0x0372u;
              case 0x9010E6D4u: return ordinal==0x01CFu;
              case 0x9010E6E4u: return ordinal==0x0364u;
              case 0x9010E6F4u: return ordinal==0x0414u;
              case 0x9010E704u: return ordinal==0x01FBu;
              case 0x9010E714u: return ordinal==0x0416u;
              case 0x9010E724u: return ordinal==0x0250u;
              case 0x9010E734u: return ordinal==0x0371u;
              case 0x9010E744u: return ordinal==0x0218u;
              case 0x9010E754u: return ordinal==0x01EDu;
              case 0x9010E764u: return ordinal==0x01EBu;
              case 0x9010E774u: return ordinal==0x03EEu;
              case 0x9010E784u: return ordinal==0x03EFu;
              case 0x9010E794u: return ordinal==0x01F7u;
              case 0x9010E7A4u: return ordinal==0x0419u;
              case 0x9010E7B4u: return ordinal==0x01F4u;
              case 0x9010E7C4u: return ordinal==0x042Cu;
              case 0x9010E7D4u: return ordinal==0x042Bu;
              case 0x9010E7E4u: return ordinal==0x041Bu;
              case 0x9010E7F4u: return ordinal==0x043Bu;
              case 0x9010E844u: return ordinal==0x0438u;
              case 0x9010E854u: return ordinal==0x041Eu;
              case 0x9010E864u: return ordinal==0x0447u;
              case 0x9010E874u: return ordinal==0x0282u;
              case 0x9010E884u: return ordinal==0x0001u;
              case 0x9010E894u: return ordinal==0x0070u;
              case 0x9010E8A4u: return ordinal==0x00C9u;
              case 0x9010E8B4u: return ordinal==0x00CAu;
              case 0x9010E8C4u: return ordinal==0x00CBu;
              case 0x9010E8D4u: return ordinal==0x00CCu;
              case 0x9010E8E4u: return ordinal==0x00CDu;
              case 0x9010E8F4u: return ordinal==0x00CEu;
              case 0x9010E904u: return ordinal==0x00D0u;
              case 0x9010E914u: return ordinal==0x00D1u;
              case 0x9010E924u: return ordinal==0x00D2u;
              case 0x9010E934u: return ordinal==0x00D3u;
              case 0x9010E944u: return ordinal==0x00D4u;
              case 0x9010E954u: return ordinal==0x00D5u;
              case 0x9010E964u: return ordinal==0x00D7u;
              case 0x9010E974u: return ordinal==0x00D8u;
              default: return false;
            }
          }
          // Guide.SocialPost.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==622592u && binary.GetEntryPoint()==0x90115D20u) {
            switch (sym.address) {
              case 0x9016032Cu: return ordinal==0x0362u;
              case 0x9016033Cu: return ordinal==0x0346u;
              case 0x9016034Cu: return ordinal==0x0245u;
              case 0x9016035Cu: return ordinal==0x024Cu;
              case 0x9016036Cu: return ordinal==0x01CBu;
              case 0x9016037Cu: return ordinal==0x024Bu;
              case 0x9016038Cu: return ordinal==0x034Au;
              case 0x9016039Cu: return ordinal==0x033Au;
              case 0x901603ACu: return ordinal==0x0489u;
              case 0x901603BCu: return ordinal==0x048Au;
              case 0x901603CCu: return ordinal==0x01ECu;
              case 0x901603DCu: return ordinal==0x01EBu;
              case 0x901603ECu: return ordinal==0x01EAu;
              case 0x901603FCu: return ordinal==0x01F4u;
              case 0x9016040Cu: return ordinal==0x01F7u;
              case 0x9016041Cu: return ordinal==0x043Au;
              case 0x9016042Cu: return ordinal==0x042Bu;
              case 0x9016043Cu: return ordinal==0x041Bu;
              case 0x9016045Cu: return ordinal==0x0368u;
              case 0x9016046Cu: return ordinal==0x080Du;
              case 0x9016047Cu: return ordinal==0x0347u;
              case 0x9016048Cu: return ordinal==0x0348u;
              case 0x9016049Cu: return ordinal==0x0331u;
              case 0x901604ACu: return ordinal==0x037Cu;
              case 0x901604BCu: return ordinal==0x080Eu;
              case 0x901604CCu: return ordinal==0x0379u;
              case 0x901604DCu: return ordinal==0x037Au;
              case 0x901604ECu: return ordinal==0x0807u;
              case 0x901604FCu: return ordinal==0x0325u;
              case 0x9016050Cu: return ordinal==0x0326u;
              case 0x9016051Cu: return ordinal==0x0808u;
              case 0x9016052Cu: return ordinal==0x0809u;
              case 0x9016053Cu: return ordinal==0x033Eu;
              case 0x9016054Cu: return ordinal==0x033Du;
              case 0x9016055Cu: return ordinal==0x0371u;
              case 0x9016056Cu: return ordinal==0x0341u;
              case 0x9016057Cu: return ordinal==0x080Au;
              case 0x9016058Cu: return ordinal==0x0364u;
              case 0x9016059Cu: return ordinal==0x03A6u;
              case 0x901605ACu: return ordinal==0x0398u;
              case 0x901605BCu: return ordinal==0x082Cu;
              case 0x901605CCu: return ordinal==0x039Au;
              case 0x901605DCu: return ordinal==0x082Du;
              case 0x901605ECu: return ordinal==0x037Bu;
              case 0x901605FCu: return ordinal==0x03A1u;
              case 0x9016060Cu: return ordinal==0x082Eu;
              case 0x9016061Cu: return ordinal==0x03A0u;
              case 0x9016062Cu: return ordinal==0x080Bu;
              case 0x9016063Cu: return ordinal==0x080Cu;
              case 0x9016064Cu: return ordinal==0x081Cu;
              case 0x9016065Cu: return ordinal==0x0366u;
              case 0x9016066Cu: return ordinal==0x0363u;
              case 0x9016067Cu: return ordinal==0x0837u;
              case 0x9016068Cu: return ordinal==0x080Fu;
              case 0x9016069Cu: return ordinal==0x03BAu;
              case 0x901606ACu: return ordinal==0x03B9u;
              case 0x901606BCu: return ordinal==0x0397u;
              case 0x901606CCu: return ordinal==0x0344u;
              case 0x901606DCu: return ordinal==0x033Bu;
              case 0x901606ECu: return ordinal==0x0342u;
              case 0x901606FCu: return ordinal==0x038Fu;
              case 0x9016070Cu: return ordinal==0x0810u;
              case 0x9016071Cu: return ordinal==0x0382u;
              case 0x9016072Cu: return ordinal==0x0383u;
              case 0x9016073Cu: return ordinal==0x0811u;
              case 0x9016074Cu: return ordinal==0x0381u;
              case 0x9016075Cu: return ordinal==0x0357u;
              case 0x9016076Cu: return ordinal==0x0359u;
              case 0x9016077Cu: return ordinal==0x035Au;
              case 0x9016078Cu: return ordinal==0x035Eu;
              case 0x9016079Cu: return ordinal==0x035Du;
              case 0x901607ACu: return ordinal==0x035Cu;
              case 0x901607BCu: return ordinal==0x035Bu;
              case 0x901607CCu: return ordinal==0x048Fu;
              case 0x901607DCu: return ordinal==0x039Eu;
              case 0x901607ECu: return ordinal==0x035Fu;
              case 0x901607FCu: return ordinal==0x0358u;
              case 0x9016080Cu: return ordinal==0x0812u;
              case 0x9016081Cu: return ordinal==0x0389u;
              case 0x9016082Cu: return ordinal==0x0387u;
              case 0x9016083Cu: return ordinal==0x0388u;
              case 0x9016084Cu: return ordinal==0x033Fu;
              case 0x9016085Cu: return ordinal==0x03B6u;
              case 0x9016086Cu: return ordinal==0x0394u;
              case 0x9016087Cu: return ordinal==0x0393u;
              case 0x9016088Cu: return ordinal==0x0328u;
              case 0x9016089Cu: return ordinal==0x0329u;
              case 0x901608ACu: return ordinal==0x0378u;
              case 0x901608BCu: return ordinal==0x0372u;
              case 0x901608CCu: return ordinal==0x032Au;
              case 0x901608DCu: return ordinal==0x032Bu;
              case 0x901608ECu: return ordinal==0x032Cu;
              case 0x901608FCu: return ordinal==0x032Eu;
              case 0x9016090Cu: return ordinal==0x032Fu;
              case 0x9016091Cu: return ordinal==0x0330u;
              case 0x9016092Cu: return ordinal==0x037Du;
              case 0x9016093Cu: return ordinal==0x0816u;
              case 0x9016094Cu: return ordinal==0x0334u;
              case 0x9016095Cu: return ordinal==0x0373u;
              case 0x9016096Cu: return ordinal==0x0385u;
              case 0x9016097Cu: return ordinal==0x03A5u;
              case 0x9016098Cu: return ordinal==0x0335u;
              case 0x9016099Cu: return ordinal==0x0337u;
              case 0x901609ACu: return ordinal==0x037Eu;
              case 0x901609BCu: return ordinal==0x0384u;
              case 0x901609CCu: return ordinal==0x083Fu;
              case 0x901609DCu: return ordinal==0x03E2u;
              case 0x901609ECu: return ordinal==0x0322u;
              case 0x901609FCu: return ordinal==0x0377u;
              case 0x90160A0Cu: return ordinal==0x0815u;
              case 0x90160A1Cu: return ordinal==0x03DFu;
              case 0x90160A2Cu: return ordinal==0x0817u;
              case 0x90160A3Cu: return ordinal==0x0818u;
              case 0x90160A4Cu: return ordinal==0x03B1u;
              case 0x90160A5Cu: return ordinal==0x0819u;
              case 0x90160A6Cu: return ordinal==0x081Au;
              case 0x90160A7Cu: return ordinal==0x02F2u;
              case 0x90160A8Cu: return ordinal==0x081Bu;
              case 0x90160A9Cu: return ordinal==0x01F5u;
              case 0x90160AACu: return ordinal==0x0336u;
              case 0x90160ABCu: return ordinal==0x0350u;
              case 0x90160ACCu: return ordinal==0x0196u;
              case 0x90160ADCu: return ordinal==0x040Bu;
              case 0x90160AECu: return ordinal==0x0349u;
              case 0x90160AFCu: return ordinal==0x0199u;
              case 0x90160B0Cu: return ordinal==0x0246u;
              case 0x90160B1Cu: return ordinal==0x0770u;
              case 0x90160B2Cu: return ordinal==0x09C4u;
              case 0x90160B3Cu: return ordinal==0x0270u;
              case 0x90160B4Cu: return ordinal==0x020Bu;
              case 0x90160B5Cu: return ordinal==0x0492u;
              case 0x90160B6Cu: return ordinal==0x020Au;
              case 0x90160B7Cu: return ordinal==0x0191u;
              case 0x90160B8Cu: return ordinal==0x033Cu;
              case 0x90160B9Cu: return ordinal==0x0395u;
              case 0x90160BACu: return ordinal==0x0468u;
              case 0x90160BBCu: return ordinal==0x0438u;
              case 0x90160BCCu: return ordinal==0x0416u;
              case 0x90160BDCu: return ordinal==0x041Au;
              case 0x90160BECu: return ordinal==0x0414u;
              case 0x90160BFCu: return ordinal==0x0447u;
              case 0x90160C0Cu: return ordinal==0x0441u;
              case 0x90160C1Cu: return ordinal==0x0436u;
              case 0x90160C2Cu: return ordinal==0x0415u;
              case 0x90160C3Cu: return ordinal==0x0425u;
              case 0x90160C4Cu: return ordinal==0x0420u;
              case 0x90160C5Cu: return ordinal==0x0446u;
              case 0x90160C6Cu: return ordinal==0x041Eu;
              case 0x90160C7Cu: return ordinal==0x0417u;
              case 0x90160C8Cu: return ordinal==0x03EDu;
              case 0x90160C9Cu: return ordinal==0x070Cu;
              case 0x90160CACu: return ordinal==0x02B6u;
              case 0x90160CBCu: return ordinal==0x031Bu;
              case 0x90160CCCu: return ordinal==0x038Cu;
              case 0x90160CDCu: return ordinal==0x03A7u;
              case 0x90160CECu: return ordinal==0x01CFu;
              case 0x90160CFCu: return ordinal==0x020Eu;
              case 0x90160D0Cu: return ordinal==0x0255u;
              case 0x90160D1Cu: return ordinal==0x0443u;
              case 0x90160D2Cu: return ordinal==0x0419u;
              case 0x90160D3Cu: return ordinal==0x0433u;
              case 0x90160D4Cu: return ordinal==0x0001u;
              case 0x90160D5Cu: return ordinal==0x0282u;
              case 0x90160D6Cu: return ordinal==0x0035u;
              case 0x90160EECu: return ordinal==0x020Fu;
              case 0x90160EFCu: return ordinal==0x0532u;
              case 0x90160F0Cu: return ordinal==0x01FFu;
              case 0x90160F1Cu: return ordinal==0x02C1u;
              case 0x90160F2Cu: return ordinal==0x04D0u;
              case 0x90160F3Cu: return ordinal==0x01FDu;
              case 0x90160F4Cu: return ordinal==0x01FEu;
              case 0x90160F5Cu: return ordinal==0x02CAu;
              case 0x90160F6Cu: return ordinal==0x02E9u;
              case 0x90160F7Cu: return ordinal==0x0291u;
              case 0x90160F8Cu: return ordinal==0x028Bu;
              case 0x90160F9Cu: return ordinal==0x0211u;
              case 0x90160FACu: return ordinal==0x0228u;
              case 0x90160FBCu: return ordinal==0x020Cu;
              case 0x90160FCCu: return ordinal==0x02B8u;
              case 0x90160FDCu: return ordinal==0x0220u;
              case 0x90160FECu: return ordinal==0x04A4u;
              case 0x90160FFCu: return ordinal==0x04A5u;
              case 0x9016100Cu: return ordinal==0x03D2u;
              case 0x9016101Cu: return ordinal==0x03D1u;
              case 0x9016102Cu: return ordinal==0x0839u;
              case 0x9016103Cu: return ordinal==0x01A0u;
              case 0x9016104Cu: return ordinal==0x019Fu;
              case 0x9016105Cu: return ordinal==0x01A1u;
              case 0x9016106Cu: return ordinal==0x0AA8u;
              case 0x9016107Cu: return ordinal==0x083Cu;
              case 0x9016108Cu: return ordinal==0x02ECu;
              case 0x9016109Cu: return ordinal==0x0652u;
              case 0x901610ACu: return ordinal==0x0890u;
              case 0x901610BCu: return ordinal==0x0B46u;
              case 0x901610CCu: return ordinal==0x02BEu;
              case 0x901610DCu: return ordinal==0x01F8u;
              case 0x901610ECu: return ordinal==0x023Au;
              case 0x901610FCu: return ordinal==0x0227u;
              case 0x9016110Cu: return ordinal==0x0239u;
              case 0x9016111Cu: return ordinal==0x0212u;
              case 0x9016112Cu: return ordinal==0x0210u;
              case 0x9016113Cu: return ordinal==0x0217u;
              case 0x9016114Cu: return ordinal==0x022Au;
              case 0x9016115Cu: return ordinal==0x021Au;
              case 0x9016116Cu: return ordinal==0x0232u;
              case 0x9016117Cu: return ordinal==0x0231u;
              case 0x9016118Cu: return ordinal==0x0534u;
              case 0x9016119Cu: return ordinal==0x0533u;
              case 0x901611ACu: return ordinal==0x0213u;
              case 0x901611BCu: return ordinal==0x0AFFu;
              case 0x901611CCu: return ordinal==0x0250u;
              case 0x901611DCu: return ordinal==0x0256u;
              case 0x901611ECu: return ordinal==0x081Du;
              case 0x901611FCu: return ordinal==0x081Eu;
              case 0x9016120Cu: return ordinal==0x081Fu;
              case 0x9016121Cu: return ordinal==0x0820u;
              case 0x9016122Cu: return ordinal==0x08A3u;
              case 0x9016123Cu: return ordinal==0x08A2u;
              case 0x9016124Cu: return ordinal==0x08D1u;
              case 0x9016125Cu: return ordinal==0x08CFu;
              case 0x9016126Cu: return ordinal==0x043Bu;
              case 0x9016127Cu: return ordinal==0x0444u;
              case 0x9016128Cu: return ordinal==0x0442u;
              case 0x9016129Cu: return ordinal==0x03EEu;
              case 0x901612ACu: return ordinal==0x03EFu;
              case 0x9016130Cu: return ordinal==0x0070u;
              default: return false;
            }
          }
          // Guide.NetworkStorage.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==532480u && binary.GetEntryPoint()==0x90113D50u) {
            switch (sym.address) {
              case 0x9015878Cu: return ordinal==0x09C4u;
              case 0x9015879Cu: return ordinal==0x09D9u;
              case 0x901587ACu: return ordinal==0x01F5u;
              case 0x901587BCu: return ordinal==0x024Cu;
              case 0x901587CCu: return ordinal==0x024Bu;
              case 0x901587DCu: return ordinal==0x062Eu;
              case 0x901587ECu: return ordinal==0x0621u;
              case 0x901587FCu: return ordinal==0x062Fu;
              case 0x9015880Cu: return ordinal==0x0630u;
              case 0x9015881Cu: return ordinal==0x0614u;
              case 0x9015882Cu: return ordinal==0x01A5u;
              case 0x9015883Cu: return ordinal==0x01A6u;
              case 0x9015884Cu: return ordinal==0x020Fu;
              case 0x9015885Cu: return ordinal==0x0415u;
              case 0x9015886Cu: return ordinal==0x0489u;
              case 0x9015887Cu: return ordinal==0x048Au;
              case 0x9015888Cu: return ordinal==0x01ECu;
              case 0x9015889Cu: return ordinal==0x01EBu;
              case 0x901588ACu: return ordinal==0x01EAu;
              case 0x901588BCu: return ordinal==0x01F4u;
              case 0x901588CCu: return ordinal==0x01F7u;
              case 0x901588DCu: return ordinal==0x043Au;
              case 0x901588ECu: return ordinal==0x042Bu;
              case 0x901588FCu: return ordinal==0x041Bu;
              case 0x9015897Cu: return ordinal==0x0468u;
              case 0x9015898Cu: return ordinal==0x0438u;
              case 0x9015899Cu: return ordinal==0x0416u;
              case 0x901589ACu: return ordinal==0x041Au;
              case 0x901589BCu: return ordinal==0x041Cu;
              case 0x901589CCu: return ordinal==0x0414u;
              case 0x901589DCu: return ordinal==0x0447u;
              case 0x901589ECu: return ordinal==0x0441u;
              case 0x901589FCu: return ordinal==0x043Bu;
              case 0x90158A0Cu: return ordinal==0x0532u;
              case 0x90158A1Cu: return ordinal==0x01FFu;
              case 0x90158A2Cu: return ordinal==0x02CAu;
              case 0x90158A3Cu: return ordinal==0x01FDu;
              case 0x90158A4Cu: return ordinal==0x01FEu;
              case 0x90158A5Cu: return ordinal==0x02E9u;
              case 0x90158A6Cu: return ordinal==0x0211u;
              case 0x90158A7Cu: return ordinal==0x0228u;
              case 0x90158A8Cu: return ordinal==0x020Cu;
              case 0x90158A9Cu: return ordinal==0x02B8u;
              case 0x90158AACu: return ordinal==0x0220u;
              case 0x90158ABCu: return ordinal==0x04A4u;
              case 0x90158ACCu: return ordinal==0x04A5u;
              case 0x90158ADCu: return ordinal==0x03D2u;
              case 0x90158AECu: return ordinal==0x020Au;
              case 0x90158AFCu: return ordinal==0x03D1u;
              case 0x90158B0Cu: return ordinal==0x0839u;
              case 0x90158B1Cu: return ordinal==0x0444u;
              case 0x90158B2Cu: return ordinal==0x0443u;
              case 0x90158B3Cu: return ordinal==0x01A0u;
              case 0x90158B4Cu: return ordinal==0x019Fu;
              case 0x90158B5Cu: return ordinal==0x01A1u;
              case 0x90158B6Cu: return ordinal==0x0AA8u;
              case 0x90158B7Cu: return ordinal==0x083Cu;
              case 0x90158B8Cu: return ordinal==0x02ECu;
              case 0x90158B9Cu: return ordinal==0x0652u;
              case 0x90158BACu: return ordinal==0x0890u;
              case 0x90158BBCu: return ordinal==0x0B46u;
              case 0x90158BCCu: return ordinal==0x0282u;
              case 0x90158BDCu: return ordinal==0x02BEu;
              case 0x90158BECu: return ordinal==0x0191u;
              case 0x90158BFCu: return ordinal==0x070Cu;
              case 0x90158C0Cu: return ordinal==0x0442u;
              case 0x90158C1Cu: return ordinal==0x01F8u;
              case 0x90158C2Cu: return ordinal==0x0436u;
              case 0x90158C3Cu: return ordinal==0x023Au;
              case 0x90158C4Cu: return ordinal==0x0492u;
              case 0x90158C5Cu: return ordinal==0x0227u;
              case 0x90158C6Cu: return ordinal==0x0239u;
              case 0x90158C7Cu: return ordinal==0x0212u;
              case 0x90158C8Cu: return ordinal==0x0210u;
              case 0x90158C9Cu: return ordinal==0x0217u;
              case 0x90158CACu: return ordinal==0x0255u;
              case 0x90158CBCu: return ordinal==0x022Au;
              case 0x90158CCCu: return ordinal==0x021Au;
              case 0x90158CDCu: return ordinal==0x0232u;
              case 0x90158CECu: return ordinal==0x0231u;
              case 0x90158CFCu: return ordinal==0x0534u;
              case 0x90158D0Cu: return ordinal==0x0533u;
              case 0x90158D1Cu: return ordinal==0x0213u;
              case 0x90158D2Cu: return ordinal==0x0AFFu;
              case 0x90158D3Cu: return ordinal==0x0250u;
              case 0x90158D4Cu: return ordinal==0x0256u;
              case 0x90158D5Cu: return ordinal==0x0425u;
              case 0x90158D6Cu: return ordinal==0x0420u;
              case 0x90158D7Cu: return ordinal==0x0446u;
              case 0x90158D8Cu: return ordinal==0x041Eu;
              case 0x90158D9Cu: return ordinal==0x0417u;
              case 0x90158DACu: return ordinal==0x0807u;
              case 0x90158DBCu: return ordinal==0x0325u;
              case 0x90158DCCu: return ordinal==0x0326u;
              case 0x90158DDCu: return ordinal==0x0368u;
              case 0x90158DECu: return ordinal==0x0808u;
              case 0x90158DFCu: return ordinal==0x0809u;
              case 0x90158E0Cu: return ordinal==0x033Eu;
              case 0x90158E1Cu: return ordinal==0x033Du;
              case 0x90158E2Cu: return ordinal==0x0371u;
              case 0x90158E3Cu: return ordinal==0x0341u;
              case 0x90158E4Cu: return ordinal==0x080Au;
              case 0x90158E5Cu: return ordinal==0x0364u;
              case 0x90158E6Cu: return ordinal==0x03A6u;
              case 0x90158E7Cu: return ordinal==0x0379u;
              case 0x90158E8Cu: return ordinal==0x037Au;
              case 0x90158E9Cu: return ordinal==0x0398u;
              case 0x90158EACu: return ordinal==0x082Cu;
              case 0x90158EBCu: return ordinal==0x039Au;
              case 0x90158ECCu: return ordinal==0x082Du;
              case 0x90158EDCu: return ordinal==0x037Bu;
              case 0x90158EECu: return ordinal==0x03A1u;
              case 0x90158EFCu: return ordinal==0x0347u;
              case 0x90158F0Cu: return ordinal==0x082Eu;
              case 0x90158F1Cu: return ordinal==0x037Cu;
              case 0x90158F2Cu: return ordinal==0x03A0u;
              case 0x90158F3Cu: return ordinal==0x080Bu;
              case 0x90158F4Cu: return ordinal==0x080Cu;
              case 0x90158F5Cu: return ordinal==0x081Cu;
              case 0x90158F6Cu: return ordinal==0x081Du;
              case 0x90158F7Cu: return ordinal==0x081Eu;
              case 0x90158F8Cu: return ordinal==0x081Fu;
              case 0x90158F9Cu: return ordinal==0x0820u;
              case 0x90158FACu: return ordinal==0x080Du;
              case 0x90158FBCu: return ordinal==0x0348u;
              case 0x90158FCCu: return ordinal==0x0331u;
              case 0x90158FDCu: return ordinal==0x080Eu;
              case 0x90158FECu: return ordinal==0x0366u;
              case 0x90158FFCu: return ordinal==0x0363u;
              case 0x9015900Cu: return ordinal==0x0837u;
              case 0x9015901Cu: return ordinal==0x080Fu;
              case 0x9015902Cu: return ordinal==0x03BAu;
              case 0x9015903Cu: return ordinal==0x03B9u;
              case 0x9015904Cu: return ordinal==0x0397u;
              case 0x9015905Cu: return ordinal==0x0344u;
              case 0x9015906Cu: return ordinal==0x033Bu;
              case 0x9015907Cu: return ordinal==0x0342u;
              case 0x9015908Cu: return ordinal==0x038Fu;
              case 0x9015909Cu: return ordinal==0x0810u;
              case 0x901590ACu: return ordinal==0x0382u;
              case 0x901590BCu: return ordinal==0x0383u;
              case 0x901590CCu: return ordinal==0x0811u;
              case 0x901590DCu: return ordinal==0x0381u;
              case 0x901590ECu: return ordinal==0x0357u;
              case 0x901590FCu: return ordinal==0x0359u;
              case 0x9015910Cu: return ordinal==0x035Au;
              case 0x9015911Cu: return ordinal==0x035Eu;
              case 0x9015912Cu: return ordinal==0x035Du;
              case 0x9015913Cu: return ordinal==0x035Cu;
              case 0x9015914Cu: return ordinal==0x035Bu;
              case 0x9015915Cu: return ordinal==0x048Fu;
              case 0x9015916Cu: return ordinal==0x039Eu;
              case 0x9015917Cu: return ordinal==0x035Fu;
              case 0x9015918Cu: return ordinal==0x0358u;
              case 0x9015919Cu: return ordinal==0x0812u;
              case 0x901591ACu: return ordinal==0x0389u;
              case 0x901591BCu: return ordinal==0x0387u;
              case 0x901591CCu: return ordinal==0x0388u;
              case 0x901591DCu: return ordinal==0x033Fu;
              case 0x901591ECu: return ordinal==0x03B6u;
              case 0x901591FCu: return ordinal==0x0394u;
              case 0x9015920Cu: return ordinal==0x0393u;
              case 0x9015921Cu: return ordinal==0x0328u;
              case 0x9015922Cu: return ordinal==0x0329u;
              case 0x9015923Cu: return ordinal==0x0378u;
              case 0x9015924Cu: return ordinal==0x0372u;
              case 0x9015925Cu: return ordinal==0x032Au;
              case 0x9015926Cu: return ordinal==0x032Bu;
              case 0x9015927Cu: return ordinal==0x032Cu;
              case 0x9015928Cu: return ordinal==0x032Eu;
              case 0x9015929Cu: return ordinal==0x032Fu;
              case 0x901592ACu: return ordinal==0x0330u;
              case 0x901592BCu: return ordinal==0x037Du;
              case 0x901592CCu: return ordinal==0x0816u;
              case 0x901592DCu: return ordinal==0x0334u;
              case 0x901592ECu: return ordinal==0x0373u;
              case 0x901592FCu: return ordinal==0x0385u;
              case 0x9015930Cu: return ordinal==0x03A5u;
              case 0x9015931Cu: return ordinal==0x0335u;
              case 0x9015932Cu: return ordinal==0x0337u;
              case 0x9015933Cu: return ordinal==0x037Eu;
              case 0x9015934Cu: return ordinal==0x0384u;
              case 0x9015935Cu: return ordinal==0x083Fu;
              case 0x9015936Cu: return ordinal==0x03E2u;
              case 0x9015937Cu: return ordinal==0x0322u;
              case 0x9015938Cu: return ordinal==0x0377u;
              case 0x9015939Cu: return ordinal==0x0815u;
              case 0x901593ACu: return ordinal==0x03DFu;
              case 0x901593BCu: return ordinal==0x0817u;
              case 0x901593CCu: return ordinal==0x0818u;
              case 0x901593DCu: return ordinal==0x03B1u;
              case 0x901593ECu: return ordinal==0x0819u;
              case 0x901593FCu: return ordinal==0x081Au;
              case 0x9015940Cu: return ordinal==0x02F2u;
              case 0x9015941Cu: return ordinal==0x081Bu;
              case 0x9015942Cu: return ordinal==0x0336u;
              case 0x9015943Cu: return ordinal==0x0350u;
              case 0x9015944Cu: return ordinal==0x0196u;
              case 0x9015945Cu: return ordinal==0x0245u;
              case 0x9015946Cu: return ordinal==0x040Bu;
              case 0x9015947Cu: return ordinal==0x0349u;
              case 0x9015948Cu: return ordinal==0x0199u;
              case 0x9015949Cu: return ordinal==0x0246u;
              case 0x901594ACu: return ordinal==0x0770u;
              case 0x901594BCu: return ordinal==0x03EDu;
              case 0x901594CCu: return ordinal==0x0270u;
              case 0x901594DCu: return ordinal==0x020Bu;
              case 0x901594ECu: return ordinal==0x03EEu;
              case 0x901594FCu: return ordinal==0x03EFu;
              case 0x9015950Cu: return ordinal==0x0419u;
              case 0x9015951Cu: return ordinal==0x01B1u;
              case 0x9015952Cu: return ordinal==0x01B4u;
              case 0x9015953Cu: return ordinal==0x01B2u;
              case 0x9015954Cu: return ordinal==0x025Eu;
              case 0x9015955Cu: return ordinal==0x01B3u;
              case 0x9015956Cu: return ordinal==0x025Au;
              case 0x9015957Cu: return ordinal==0x044Au;
              case 0x9015958Cu: return ordinal==0x0449u;
              case 0x9015959Cu: return ordinal==0x0271u;
              case 0x901595ACu: return ordinal==0x043Du;
              case 0x901595BCu: return ordinal==0x043Cu;
              case 0x901595CCu: return ordinal==0x01AFu;
              case 0x901595DCu: return ordinal==0x0448u;
              case 0x901595ECu: return ordinal==0x0272u;
              case 0x901595FCu: return ordinal==0x01C9u;
              case 0x9015960Cu: return ordinal==0x0418u;
              case 0x9015961Cu: return ordinal==0x021Bu;
              case 0x9015962Cu: return ordinal==0x0216u;
              case 0x9015963Cu: return ordinal==0x020Du;
              case 0x9015964Cu: return ordinal==0x022Cu;
              case 0x9015965Cu: return ordinal==0x03C3u;
              case 0x9015966Cu: return ordinal==0x0B48u;
              case 0x9015967Cu: return ordinal==0x04F0u;
              case 0x9015968Cu: return ordinal==0x0221u;
              case 0x9015969Cu: return ordinal==0x021Cu;
              case 0x901596ACu: return ordinal==0x0208u;
              case 0x901596BCu: return ordinal==0x0215u;
              case 0x901596CCu: return ordinal==0x0214u;
              case 0x901596DCu: return ordinal==0x0224u;
              case 0x901596ECu: return ordinal==0x061Du;
              case 0x901596FCu: return ordinal==0x061Eu;
              case 0x9015970Cu: return ordinal==0x061Fu;
              case 0x9015971Cu: return ordinal==0x070Bu;
              case 0x9015972Cu: return ordinal==0x070Fu;
              case 0x9015973Cu: return ordinal==0x0710u;
              case 0x9015974Cu: return ordinal==0x0711u;
              case 0x9015975Cu: return ordinal==0x0219u;
              case 0x9015976Cu: return ordinal==0x0223u;
              case 0x9015977Cu: return ordinal==0x04F7u;
              case 0x9015978Cu: return ordinal==0x04F8u;
              case 0x9015979Cu: return ordinal==0x01FBu;
              case 0x901597ACu: return ordinal==0x0B27u;
              case 0x901597BCu: return ordinal==0x0279u;
              case 0x901597CCu: return ordinal==0x0627u;
              case 0x901597DCu: return ordinal==0x0277u;
              case 0x901597ECu: return ordinal==0x04CFu;
              case 0x901597FCu: return ordinal==0x0276u;
              case 0x9015980Cu: return ordinal==0x0629u;
              case 0x9015981Cu: return ordinal==0x0625u;
              case 0x9015982Cu: return ordinal==0x0626u;
              case 0x9015983Cu: return ordinal==0x0433u;
              case 0x9015984Cu: return ordinal==0x0001u;
              case 0x9015985Cu: return ordinal==0x0002u;
              case 0x9015986Cu: return ordinal==0x0035u;
              case 0x90159A0Cu: return ordinal==0x0070u;
              default: return false;
            }
          }
          // Guide.MP.Download.xex
          if (binary.GetBaseAddress()==0x90100000u && binary.GetImageSize()==978944u && binary.GetEntryPoint()==0x9011AC08u) {
            switch (sym.address) {
              case 0x901882D0u: return ordinal==0x09D7u;
              case 0x901882E0u: return ordinal==0x09D8u;
              case 0x901882F0u: return ordinal==0x024Cu;
              case 0x90188300u: return ordinal==0x024Bu;
              case 0x90188310u: return ordinal==0x0489u;
              case 0x90188320u: return ordinal==0x048Au;
              case 0x90188330u: return ordinal==0x01ECu;
              case 0x90188340u: return ordinal==0x01EDu;
              case 0x90188350u: return ordinal==0x01EBu;
              case 0x90188360u: return ordinal==0x01EAu;
              case 0x90188370u: return ordinal==0x0468u;
              case 0x90188380u: return ordinal==0x0438u;
              case 0x90188390u: return ordinal==0x0416u;
              case 0x901883A0u: return ordinal==0x041Bu;
              case 0x901883B0u: return ordinal==0x041Au;
              case 0x901883C0u: return ordinal==0x0414u;
              case 0x901883D0u: return ordinal==0x0447u;
              case 0x901883E0u: return ordinal==0x0441u;
              case 0x901883F0u: return ordinal==0x020Fu;
              case 0x90188400u: return ordinal==0x043Bu;
              case 0x90188410u: return ordinal==0x0532u;
              case 0x90188420u: return ordinal==0x0639u;
              case 0x90188430u: return ordinal==0x0250u;
              case 0x90188440u: return ordinal==0x025Du;
              case 0x90188450u: return ordinal==0x01FFu;
              case 0x90188460u: return ordinal==0x02C1u;
              case 0x90188470u: return ordinal==0x04D0u;
              case 0x90188480u: return ordinal==0x01FDu;
              case 0x90188490u: return ordinal==0x01FEu;
              case 0x901884A0u: return ordinal==0x02CAu;
              case 0x901884B0u: return ordinal==0x02E9u;
              case 0x901884C0u: return ordinal==0x02CBu;
              case 0x901884D0u: return ordinal==0x0470u;
              case 0x901884E0u: return ordinal==0x04ACu;
              case 0x901884F0u: return ordinal==0x0291u;
              case 0x90188500u: return ordinal==0x028Bu;
              case 0x90188510u: return ordinal==0x043Au;
              case 0x90188520u: return ordinal==0x0534u;
              case 0x90188530u: return ordinal==0x0533u;
              case 0x90188540u: return ordinal==0x0213u;
              case 0x90188550u: return ordinal==0x01F7u;
              case 0x90188560u: return ordinal==0x0AFFu;
              case 0x90188570u: return ordinal==0x0211u;
              case 0x90188580u: return ordinal==0x0212u;
              case 0x90188590u: return ordinal==0x0210u;
              case 0x901885A0u: return ordinal==0x0217u;
              case 0x901885B0u: return ordinal==0x0255u;
              case 0x901885C0u: return ordinal==0x0227u;
              case 0x901885D0u: return ordinal==0x022Au;
              case 0x901885E0u: return ordinal==0x021Au;
              case 0x901885F0u: return ordinal==0x0232u;
              case 0x90188600u: return ordinal==0x0231u;
              case 0x90188610u: return ordinal==0x0228u;
              case 0x90188620u: return ordinal==0x020Cu;
              case 0x90188630u: return ordinal==0x02B8u;
              case 0x90188640u: return ordinal==0x0220u;
              case 0x90188650u: return ordinal==0x04A4u;
              case 0x90188660u: return ordinal==0x04A5u;
              case 0x90188670u: return ordinal==0x03D2u;
              case 0x90188680u: return ordinal==0x020Au;
              case 0x90188690u: return ordinal==0x03D1u;
              case 0x901886A0u: return ordinal==0x0839u;
              case 0x901886B0u: return ordinal==0x0444u;
              case 0x901886C0u: return ordinal==0x0443u;
              case 0x901886D0u: return ordinal==0x0415u;
              case 0x901886E0u: return ordinal==0x01A0u;
              case 0x901886F0u: return ordinal==0x019Fu;
              case 0x90188700u: return ordinal==0x01A1u;
              case 0x90188710u: return ordinal==0x0AA8u;
              case 0x90188720u: return ordinal==0x083Cu;
              case 0x90188730u: return ordinal==0x02ECu;
              case 0x90188740u: return ordinal==0x0652u;
              case 0x90188750u: return ordinal==0x0890u;
              case 0x90188760u: return ordinal==0x0B46u;
              case 0x90188770u: return ordinal==0x0282u;
              case 0x90188780u: return ordinal==0x01F4u;
              case 0x90188790u: return ordinal==0x02BEu;
              case 0x901887A0u: return ordinal==0x0191u;
              case 0x901887B0u: return ordinal==0x070Cu;
              case 0x901887C0u: return ordinal==0x0442u;
              case 0x901887D0u: return ordinal==0x01F8u;
              case 0x901887E0u: return ordinal==0x0436u;
              case 0x901887F0u: return ordinal==0x023Au;
              case 0x90188800u: return ordinal==0x0492u;
              case 0x90188810u: return ordinal==0x0239u;
              case 0x90188820u: return ordinal==0x0256u;
              case 0x90188830u: return ordinal==0x0425u;
              case 0x90188840u: return ordinal==0x0420u;
              case 0x90188850u: return ordinal==0x042Bu;
              case 0x90188860u: return ordinal==0x0446u;
              case 0x90188870u: return ordinal==0x041Eu;
              case 0x90188880u: return ordinal==0x0417u;
              case 0x90188890u: return ordinal==0x0807u;
              case 0x901888A0u: return ordinal==0x0325u;
              case 0x901888B0u: return ordinal==0x0326u;
              case 0x901888C0u: return ordinal==0x0368u;
              case 0x901888D0u: return ordinal==0x0808u;
              case 0x901888E0u: return ordinal==0x0809u;
              case 0x901888F0u: return ordinal==0x033Eu;
              case 0x90188900u: return ordinal==0x033Du;
              case 0x90188910u: return ordinal==0x0371u;
              case 0x90188920u: return ordinal==0x0341u;
              case 0x90188930u: return ordinal==0x080Au;
              case 0x90188940u: return ordinal==0x0364u;
              case 0x90188950u: return ordinal==0x03A6u;
              case 0x90188960u: return ordinal==0x0379u;
              case 0x90188970u: return ordinal==0x037Au;
              case 0x90188980u: return ordinal==0x0398u;
              case 0x90188990u: return ordinal==0x082Cu;
              case 0x901889A0u: return ordinal==0x039Au;
              case 0x901889B0u: return ordinal==0x082Du;
              case 0x901889C0u: return ordinal==0x037Bu;
              case 0x901889D0u: return ordinal==0x03A1u;
              case 0x901889E0u: return ordinal==0x0347u;
              case 0x901889F0u: return ordinal==0x082Eu;
              case 0x90188A00u: return ordinal==0x037Cu;
              case 0x90188A10u: return ordinal==0x03A0u;
              case 0x90188A20u: return ordinal==0x080Bu;
              case 0x90188A30u: return ordinal==0x080Cu;
              case 0x90188A40u: return ordinal==0x081Cu;
              case 0x90188A50u: return ordinal==0x080Du;
              case 0x90188A60u: return ordinal==0x0348u;
              case 0x90188A70u: return ordinal==0x0331u;
              case 0x90188A80u: return ordinal==0x080Eu;
              case 0x90188A90u: return ordinal==0x0366u;
              case 0x90188AA0u: return ordinal==0x0363u;
              case 0x90188AB0u: return ordinal==0x0837u;
              case 0x90188AC0u: return ordinal==0x080Fu;
              case 0x90188AD0u: return ordinal==0x03BAu;
              case 0x90188AE0u: return ordinal==0x03B9u;
              case 0x90188AF0u: return ordinal==0x0397u;
              case 0x90188B00u: return ordinal==0x0344u;
              case 0x90188B10u: return ordinal==0x033Bu;
              case 0x90188B20u: return ordinal==0x0342u;
              case 0x90188B30u: return ordinal==0x038Fu;
              case 0x90188B40u: return ordinal==0x0810u;
              case 0x90188B50u: return ordinal==0x0382u;
              case 0x90188B60u: return ordinal==0x0383u;
              case 0x90188B70u: return ordinal==0x0811u;
              case 0x90188B80u: return ordinal==0x0381u;
              case 0x90188B90u: return ordinal==0x0357u;
              case 0x90188BA0u: return ordinal==0x0359u;
              case 0x90188BB0u: return ordinal==0x035Au;
              case 0x90188BC0u: return ordinal==0x035Eu;
              case 0x90188BD0u: return ordinal==0x035Du;
              case 0x90188BE0u: return ordinal==0x035Cu;
              case 0x90188BF0u: return ordinal==0x035Bu;
              case 0x90188C00u: return ordinal==0x048Fu;
              case 0x90188C10u: return ordinal==0x039Eu;
              case 0x90188C20u: return ordinal==0x035Fu;
              case 0x90188C30u: return ordinal==0x0358u;
              case 0x90188C40u: return ordinal==0x0812u;
              case 0x90188C50u: return ordinal==0x0389u;
              case 0x90188C60u: return ordinal==0x0387u;
              case 0x90188C70u: return ordinal==0x0388u;
              case 0x90188C80u: return ordinal==0x033Fu;
              case 0x90188C90u: return ordinal==0x03B6u;
              case 0x90188CA0u: return ordinal==0x0394u;
              case 0x90188CB0u: return ordinal==0x0393u;
              case 0x90188CC0u: return ordinal==0x0328u;
              case 0x90188CD0u: return ordinal==0x0329u;
              case 0x90188CE0u: return ordinal==0x0378u;
              case 0x90188CF0u: return ordinal==0x0372u;
              case 0x90188D00u: return ordinal==0x032Au;
              case 0x90188D10u: return ordinal==0x032Bu;
              case 0x90188D20u: return ordinal==0x032Cu;
              case 0x90188D30u: return ordinal==0x032Eu;
              case 0x90188D40u: return ordinal==0x032Fu;
              case 0x90188D50u: return ordinal==0x0330u;
              case 0x90188D60u: return ordinal==0x037Du;
              case 0x90188D70u: return ordinal==0x0816u;
              case 0x90188D80u: return ordinal==0x0334u;
              case 0x90188D90u: return ordinal==0x0373u;
              case 0x90188DA0u: return ordinal==0x0385u;
              case 0x90188DB0u: return ordinal==0x03A5u;
              case 0x90188DC0u: return ordinal==0x0335u;
              case 0x90188DD0u: return ordinal==0x0337u;
              case 0x90188DE0u: return ordinal==0x037Eu;
              case 0x90188DF0u: return ordinal==0x0384u;
              case 0x90188E00u: return ordinal==0x083Fu;
              case 0x90188E10u: return ordinal==0x03E2u;
              case 0x90188E20u: return ordinal==0x0322u;
              case 0x90188E30u: return ordinal==0x0377u;
              case 0x90188E40u: return ordinal==0x0815u;
              case 0x90188E50u: return ordinal==0x03DFu;
              case 0x90188E60u: return ordinal==0x0817u;
              case 0x90188E70u: return ordinal==0x0818u;
              case 0x90188E80u: return ordinal==0x03B1u;
              case 0x90188E90u: return ordinal==0x0819u;
              case 0x90188EA0u: return ordinal==0x081Au;
              case 0x90188EB0u: return ordinal==0x02F2u;
              case 0x90188EC0u: return ordinal==0x081Bu;
              case 0x90188ED0u: return ordinal==0x01CFu;
              case 0x90188EE0u: return ordinal==0x01CEu;
              case 0x90188EF0u: return ordinal==0x062Bu;
              case 0x90188F00u: return ordinal==0x026Cu;
              case 0x90188F10u: return ordinal==0x0270u;
              case 0x90188F20u: return ordinal==0x0276u;
              case 0x90188F30u: return ordinal==0x04B2u;
              case 0x90188F40u: return ordinal==0x01A5u;
              case 0x90188F50u: return ordinal==0x01A6u;
              case 0x90188F60u: return ordinal==0x02E2u;
              case 0x90188F70u: return ordinal==0x05F4u;
              case 0x90188F80u: return ordinal==0x02E1u;
              case 0x90188F90u: return ordinal==0x0279u;
              case 0x90188FA0u: return ordinal==0x01F5u;
              case 0x90188FB0u: return ordinal==0x0336u;
              case 0x90188FC0u: return ordinal==0x0350u;
              case 0x90188FD0u: return ordinal==0x0196u;
              case 0x90188FE0u: return ordinal==0x0245u;
              case 0x90188FF0u: return ordinal==0x040Bu;
              case 0x90189000u: return ordinal==0x0349u;
              case 0x90189010u: return ordinal==0x0199u;
              case 0x90189020u: return ordinal==0x0246u;
              case 0x90189030u: return ordinal==0x0770u;
              case 0x90189040u: return ordinal==0x09C4u;
              case 0x90189050u: return ordinal==0x03EDu;
              case 0x90189060u: return ordinal==0x020Bu;
              case 0x90189070u: return ordinal==0x09CEu;
              case 0x90189080u: return ordinal==0x09DCu;
              case 0x90189090u: return ordinal==0x09CAu;
              case 0x901890A0u: return ordinal==0x01CBu;
              case 0x901890B0u: return ordinal==0x0280u;
              case 0x901890C0u: return ordinal==0x028Eu;
              case 0x901890D0u: return ordinal==0x0463u;
              case 0x901890E0u: return ordinal==0x013Cu;
              case 0x901890F0u: return ordinal==0x01FBu;
              case 0x90189100u: return ordinal==0x02EEu;
              case 0x90189110u: return ordinal==0x09D9u;
              case 0x90189120u: return ordinal==0x09C5u;
              case 0x90189130u: return ordinal==0x09CCu;
              case 0x90189140u: return ordinal==0x09CDu;
              case 0x90189150u: return ordinal==0x09C6u;
              case 0x90189160u: return ordinal==0x09D0u;
              case 0x90189170u: return ordinal==0x09C8u;
              case 0x90189180u: return ordinal==0x09C9u;
              case 0x90189190u: return ordinal==0x09E2u;
              case 0x901891A0u: return ordinal==0x09E3u;
              case 0x901891B0u: return ordinal==0x09DDu;
              case 0x901891C0u: return ordinal==0x09CBu;
              case 0x901891D0u: return ordinal==0x09D6u;
              case 0x901891E0u: return ordinal==0x09DAu;
              case 0x901891F0u: return ordinal==0x09DBu;
              case 0x90189200u: return ordinal==0x09DEu;
              case 0x90189210u: return ordinal==0x04EBu;
              case 0x90189220u: return ordinal==0x04FEu;
              case 0x90189230u: return ordinal==0x09D5u;
              case 0x90189240u: return ordinal==0x09D4u;
              case 0x90189250u: return ordinal==0x09C7u;
              case 0x90189260u: return ordinal==0x025Au;
              case 0x90189270u: return ordinal==0x0271u;
              case 0x90189280u: return ordinal==0x0543u;
              case 0x90189290u: return ordinal==0x0545u;
              case 0x901892A0u: return ordinal==0x06A8u;
              case 0x901892B0u: return ordinal==0x053Bu;
              case 0x901892C0u: return ordinal==0x053Fu;
              case 0x901892D0u: return ordinal==0x0135u;
              case 0x901892E0u: return ordinal==0x039Fu;
              case 0x901892F0u: return ordinal==0x03CCu;
              case 0x90189300u: return ordinal==0x053Cu;
              case 0x90189310u: return ordinal==0x02D5u;
              case 0x90189320u: return ordinal==0x01E8u;
              case 0x90189330u: return ordinal==0x076Fu;
              case 0x90189340u: return ordinal==0x07DBu;
              case 0x90189350u: return ordinal==0x0244u;
              case 0x90189360u: return ordinal==0x0299u;
              case 0x90189370u: return ordinal==0x03C9u;
              case 0x90189380u: return ordinal==0x058Bu;
              case 0x90189390u: return ordinal==0x0235u;
              case 0x901893A0u: return ordinal==0x04D4u;
              case 0x901893B0u: return ordinal==0x04D6u;
              case 0x901893C0u: return ordinal==0x04ECu;
              case 0x901893D0u: return ordinal==0x04D7u;
              case 0x901893E0u: return ordinal==0x04D5u;
              case 0x901893F0u: return ordinal==0x01C2u;
              case 0x90189400u: return ordinal==0x01B1u;
              case 0x90189410u: return ordinal==0x01B4u;
              case 0x90189420u: return ordinal==0x01B2u;
              case 0x90189430u: return ordinal==0x01B3u;
              case 0x90189440u: return ordinal==0x043Cu;
              case 0x90189450u: return ordinal==0x01AFu;
              case 0x90189460u: return ordinal==0x0419u;
              case 0x90189470u: return ordinal==0x0433u;
              case 0x90189480u: return ordinal==0x0035u;
              case 0x90189490u: return ordinal==0x00DBu;
              case 0x901894A0u: return ordinal==0x03EEu;
              case 0x901894B0u: return ordinal==0x03EFu;
              case 0x901894C0u: return ordinal==0x0218u;
              case 0x901894D0u: return ordinal==0x042Cu;
              case 0x90189710u: return ordinal==0x0097u;
              case 0x90189720u: return ordinal==0x0098u;
              case 0x90189730u: return ordinal==0x0099u;
              case 0x90189740u: return ordinal==0x081Du;
              case 0x90189750u: return ordinal==0x081Eu;
              case 0x90189760u: return ordinal==0x081Fu;
              case 0x90189770u: return ordinal==0x0820u;
              case 0x90189780u: return ordinal==0x0001u;
              case 0x90189790u: return ordinal==0x0002u;
              case 0x901897A0u: return ordinal==0x0070u;
              case 0x901897B0u: return ordinal==0x00C9u;
              case 0x901897C0u: return ordinal==0x00CAu;
              case 0x901897D0u: return ordinal==0x00CBu;
              case 0x901897E0u: return ordinal==0x00CCu;
              case 0x901897F0u: return ordinal==0x00CDu;
              case 0x90189800u: return ordinal==0x00CEu;
              case 0x90189810u: return ordinal==0x00D0u;
              case 0x90189820u: return ordinal==0x00D1u;
              case 0x90189830u: return ordinal==0x00D2u;
              case 0x90189840u: return ordinal==0x00D3u;
              case 0x90189850u: return ordinal==0x00D4u;
              case 0x90189860u: return ordinal==0x00D7u;
              case 0x90189870u: return ordinal==0x00D8u;
              default: return false;
            }
          }
          // AvatarEditor.xex
          if (binary.GetBaseAddress()==0x92000000u && binary.GetImageSize()==54738944u && binary.GetEntryPoint()==0x920FEDB0u) {
            switch (sym.address) {
              case 0x92310AA4u: return ordinal==0x03D1u;
              case 0x92310AB4u: return ordinal==0x02ECu;
              case 0x92310AC4u: return ordinal==0x03D2u;
              case 0x92310AD4u: return ordinal==0x09C4u;
              case 0x92310AE4u: return ordinal==0x021Fu;
              case 0x92310AF4u: return ordinal==0x0220u;
              case 0x92310B04u: return ordinal==0x01A6u;
              case 0x92310B14u: return ordinal==0x0802u;
              case 0x92310B24u: return ordinal==0x0210u;
              case 0x92310B34u: return ordinal==0x020Au;
              case 0x92310B44u: return ordinal==0x01A8u;
              case 0x92310B54u: return ordinal==0x01F8u;
              case 0x92310B64u: return ordinal==0x01FBu;
              case 0x92310B74u: return ordinal==0x02C7u;
              case 0x92310B84u: return ordinal==0x0476u;
              case 0x92310B94u: return ordinal==0x0291u;
              case 0x92310BA4u: return ordinal==0x028Cu;
              case 0x92310BB4u: return ordinal==0x021Bu;
              case 0x92310BC4u: return ordinal==0x0356u;
              case 0x92310BD4u: return ordinal==0x028Bu;
              case 0x92310BE4u: return ordinal==0x025Au;
              case 0x92310BF4u: return ordinal==0x0269u;
              case 0x92310C04u: return ordinal==0x0219u;
              case 0x92310C14u: return ordinal==0x021Au;
              case 0x92310C24u: return ordinal==0x0280u;
              case 0x92310C34u: return ordinal==0x0190u;
              case 0x92310C44u: return ordinal==0x0191u;
              case 0x92310C54u: return ordinal==0x0198u;
              case 0x92310C64u: return ordinal==0x02C1u;
              case 0x92310C74u: return ordinal==0x02CBu;
              case 0x92310C84u: return ordinal==0x02CAu;
              case 0x92310C94u: return ordinal==0x0470u;
              case 0x92310CA4u: return ordinal==0x0259u;
              case 0x92310CB4u: return ordinal==0x025Bu;
              case 0x92310CC4u: return ordinal==0x0267u;
              case 0x92310CD4u: return ordinal==0x025Cu;
              case 0x92310CE4u: return ordinal==0x025Du;
              case 0x92310CF4u: return ordinal==0x01F7u;
              case 0x92310D04u: return ordinal==0x0250u;
              case 0x92310D14u: return ordinal==0x020Eu;
              case 0x92310D24u: return ordinal==0x0282u;
              case 0x92310D34u: return ordinal==0x02F0u;
              case 0x92310D44u: return ordinal==0x01A4u;
              case 0x92310D54u: return ordinal==0x01F6u;
              case 0x92310D64u: return ordinal==0x01F4u;
              case 0x92310D74u: return ordinal==0x0885u;
              case 0x92310D84u: return ordinal==0x0227u;
              case 0x92310D94u: return ordinal==0x02DCu;
              case 0x92310DA4u: return ordinal==0x03CBu;
              case 0x92310DB4u: return ordinal==0x01A9u;
              case 0x92310DC4u: return ordinal==0x03CCu;
              case 0x92311274u: return ordinal==0x01E5u;
              case 0x92311284u: return ordinal==0x050Eu;
              case 0x92311294u: return ordinal==0x058Du;
              case 0x923112A4u: return ordinal==0x058Cu;
              case 0x923112B4u: return ordinal==0x0835u;
              case 0x923112C4u: return ordinal==0x05F5u;
              case 0x923112D4u: return ordinal==0x05F3u;
              case 0x923112E4u: return ordinal==0x0708u;
              case 0x923112F4u: return ordinal==0x0276u;
              case 0x92311304u: return ordinal==0x05E4u;
              case 0x92311314u: return ordinal==0x04C1u;
              case 0x92311324u: return ordinal==0x01A5u;
              case 0x92311334u: return ordinal==0x087Au;
              case 0x92311344u: return ordinal==0x0207u;
              case 0x92311354u: return ordinal==0x01E8u;
              case 0x92311364u: return ordinal==0x046Du;
              case 0x92311374u: return ordinal==0x0640u;
              case 0x92311384u: return ordinal==0x0B31u;
              case 0x92311394u: return ordinal==0x0B30u;
              case 0x923113A4u: return ordinal==0x0B2Du;
              case 0x923113B4u: return ordinal==0x0B2Cu;
              case 0x923113C4u: return ordinal==0x01FCu;
              case 0x923113D4u: return ordinal==0x05E7u;
              case 0x923113E4u: return ordinal==0x05F1u;
              case 0x923113F4u: return ordinal==0x05E1u;
              case 0x92311404u: return ordinal==0x05E2u;
              case 0x92311414u: return ordinal==0x05DDu;
              case 0x92311424u: return ordinal==0x05DCu;
              case 0x92311434u: return ordinal==0x05DEu;
              case 0x92311444u: return ordinal==0x05EBu;
              case 0x92311454u: return ordinal==0x05E3u;
              case 0x92311464u: return ordinal==0x05E0u;
              case 0x92311474u: return ordinal==0x0890u;
              case 0x92311484u: return ordinal==0x0646u;
              case 0x92311494u: return ordinal==0x0582u;
              case 0x923114A4u: return ordinal==0x0581u;
              case 0x923114B4u: return ordinal==0x0580u;
              case 0x923114C4u: return ordinal==0x0583u;
              case 0x923114D4u: return ordinal==0x05FAu;
              case 0x923114E4u: return ordinal==0x05F9u;
              case 0x923114F4u: return ordinal==0x057Fu;
              case 0x92311504u: return ordinal==0x070Du;
              case 0x92311514u: return ordinal==0x01CFu;
              case 0x92311524u: return ordinal==0x0235u;
              case 0x92311534u: return ordinal==0x0033u;
              case 0x92311544u: return ordinal==0x0034u;
              case 0x92311554u: return ordinal==0x0035u;
              case 0x92311564u: return ordinal==0x00C9u;
              case 0x92311574u: return ordinal==0x00CAu;
              case 0x92311584u: return ordinal==0x00CBu;
              case 0x92311594u: return ordinal==0x00CCu;
              case 0x923115A4u: return ordinal==0x00CDu;
              case 0x923115B4u: return ordinal==0x00CEu;
              case 0x923115C4u: return ordinal==0x00D0u;
              case 0x923115D4u: return ordinal==0x00D1u;
              case 0x923115E4u: return ordinal==0x00D2u;
              case 0x923115F4u: return ordinal==0x00D3u;
              case 0x92311604u: return ordinal==0x00D4u;
              case 0x92311614u: return ordinal==0x00D6u;
              case 0x92311624u: return ordinal==0x00D7u;
              case 0x92311634u: return ordinal==0x00D8u;
              case 0x92311644u: return ordinal==0x01ECu;
              case 0x92311654u: return ordinal==0x01EAu;
              case 0x92311664u: return ordinal==0x0135u;
              case 0x92311674u: return ordinal==0x0218u;
              case 0x92311684u: return ordinal==0x058Au;
              case 0x92311694u: return ordinal==0x022Au;
              case 0x923116A4u: return ordinal==0x02FCu;
              case 0x923116B4u: return ordinal==0x02FBu;
              case 0x923116C4u: return ordinal==0x02F1u;
              case 0x923116D4u: return ordinal==0x0836u;
              case 0x923116E4u: return ordinal==0x053Bu;
              case 0x923116F4u: return ordinal==0x02AEu;
              case 0x92311704u: return ordinal==0x0270u;
              case 0x92311714u: return ordinal==0x09D9u;
              case 0x92311724u: return ordinal==0x0271u;
              case 0x92311734u: return ordinal==0x0686u;
              case 0x92311744u: return ordinal==0x07E1u;
              case 0x92311754u: return ordinal==0x0869u;
              case 0x92311764u: return ordinal==0x0873u;
              case 0x92311774u: return ordinal==0x0232u;
              case 0x92311784u: return ordinal==0x0231u;
              case 0x92311794u: return ordinal==0x0870u;
              case 0x923117A4u: return ordinal==0x0895u;
              case 0x923117B4u: return ordinal==0x0883u;
              case 0x923117C4u: return ordinal==0x0881u;
              case 0x923117D4u: return ordinal==0x0880u;
              case 0x923117E4u: return ordinal==0x0865u;
              case 0x923117F4u: return ordinal==0x086Du;
              case 0x92311804u: return ordinal==0x0482u;
              case 0x92311814u: return ordinal==0x0483u;
              case 0x92311824u: return ordinal==0x0485u;
              case 0x92311834u: return ordinal==0x0484u;
              case 0x92311844u: return ordinal==0x086Au;
              case 0x92311854u: return ordinal==0x0211u;
              case 0x92311864u: return ordinal==0x02B5u;
              case 0x92311874u: return ordinal==0x02B7u;
              case 0x92311884u: return ordinal==0x02B4u;
              case 0x92311894u: return ordinal==0x0849u;
              case 0x923118A4u: return ordinal==0x084Au;
              case 0x923118B4u: return ordinal==0x0863u;
              case 0x92311D84u: return ordinal==0x053Cu;
              case 0x92311D94u: return ordinal==0x0709u;
              case 0x92311DA4u: return ordinal==0x0255u;
              case 0x92311DB4u: return ordinal==0x0B4Au;
              case 0x92311DC4u: return ordinal==0x076Fu;
              case 0x92311DD4u: return ordinal==0x05E9u;
              case 0x92311DE4u: return ordinal==0x05EAu;
              case 0x92311DF4u: return ordinal==0x05E8u;
              case 0x92311E04u: return ordinal==0x05F7u;
              case 0x92311E14u: return ordinal==0x04FFu;
              case 0x92311E24u: return ordinal==0x0610u;
              case 0x92311E34u: return ordinal==0x026Eu;
              case 0x92311E44u: return ordinal==0x0492u;
              case 0x92311E54u: return ordinal==0x0613u;
              case 0x92311E64u: return ordinal==0x07DEu;
              case 0x92311E74u: return ordinal==0x0894u;
              case 0x92311E84u: return ordinal==0x0892u;
              case 0x92311E94u: return ordinal==0x07DFu;
              case 0x92311EA4u: return ordinal==0x0001u;
              case 0x92311EB4u: return ordinal==0x0002u;
              case 0x92311EC4u: return ordinal==0x00DBu;
              case 0x92311F84u: return ordinal==0x070Cu;
              default: return false;
            }
          }
          return false;
        }();
        if (!exact)
          return Err(ErrorCategory::kValidation, "Unverified system extended partition XAM import");
        resolved_name=std::format("sub_{:X}", sym.address);
        state.module_imports[sym.address]={lib_name,ordinal};
        module_import_count++;
      } else if (metro_retail_function_import) {
        resolved_name = std::format("sub_{:X}", sym.address);
        state.module_imports[sym.address] = {lib_name, ordinal};
        module_import_count++;
      } else if (exp) {
        if (exp->type == kernel::ExportType::kFunction) {
          resolved_name = "__imp__" + std::string(exp->name);
          resolved_count++;
        } else {
          variable_count++;
          continue;
        }
      }

      if (resolved_name.empty() && !export_module) {
        if (sym.address == 0) {
          continue;
        }
        resolved_name = std::format("sub_{:X}", sym.address);
        state.module_imports[sym.address] = {lib_name, ordinal};
        module_import_count++;
      } else if (resolved_name.empty() && binary.GetBaseAddress() == 0x92000000 &&
                 lib_name == "xam" &&
             ((ordinal == 0x0546 && sym.address == 0x9293C8BC) ||
             (ordinal == 0x0547 && sym.address == 0x9293C89C) ||
             (ordinal == 0x0548 && sym.address == 0x9293C8AC) ||
             (ordinal == 0x0549 && sym.address == 0x9293C88C) ||
             (ordinal == 0x054B && sym.address == 0x9293CE6C))) {
        // Metro 17559: preserve verified retail XAM import bindings.
        // The ordinary module resolver is deliberately fatal if XAM is not loaded.
        resolved_name = std::format("sub_{:X}", sym.address);
        state.module_imports[sym.address] = {lib_name, ordinal};
        module_import_count++;
      } else if (resolved_name.empty()) {
        REXCG_ERROR("Cannot resolve ordinal {} from {}", ordinal, lib_name);
        resolved_name = std::format("sub_{:X}", sym.address);
        unresolved_count++;
      }

      auto* node = graph.AddImportFunction(sym.address, resolved_name,
                                           GetImportThunkSize(binary, sym.address));
      if (exp && kernel::IsNoReturnExport(*export_module, ordinal)) {
        graph.DeclareNoReturn(sym.address);
      }
      if (node && node->CanDiscover()) {
        node->DiscoverAsImport();
        if (node->CanSeal()) {
          node->Seal();
        }
      }
      import_count++;
    }

    REXCG_TRACE(
        "Analyze: loaded {} imports ({} resolved, {} from other modules, {} unresolved, "
        "{} variables skipped)",
        import_count, resolved_count, module_import_count, unresolved_count, variable_count);
  }

  for (const auto& run : state.millicode_runs) {
    const u32 tail_bytes = static_cast<u32>(GetTailWords(run.type).size()) * kWordBytes;
    for (u32 i = 0; i < run.count; ++i) {
      const u32 addr = run.head + i * run.stride;
      const u32 reg = run.first + i;
      graph.AddFunction(addr, (run.count - i) * run.stride + tail_bytes, FunctionAuthority::kHelper,
                        true);
      graph.SetFunctionName(addr, std::format("{}{}", GetMillicodePrefix(run.type), reg));
      graph.SetFunctionMillicode(addr, MillicodeEntry{run.type, reg});
    }
  }

  if (config.longjmp_address != 0) {
    graph.DeclareNoReturn(config.longjmp_address);
  }

  size_t config_funcs = 0, config_chunks = 0;
  for (const auto& [address, cfg] : config.functions) {
    if (const auto* existing = graph.GetFunction(address); existing && existing->GetMillicode()) {
      return Err(ErrorCategory::kValidation,
                 std::format("function 0x{:08X} is millicode, which no config entry may replace",
                             address));
    }
    u32 size = cfg.GetSize(address);
    std::string name = cfg.name.empty() ? std::format("sub_{:08X}", address) : cfg.name;
    auto* node = graph.AddFunction(address, size, FunctionAuthority::kConfig, true);
    graph.SetFunctionName(address, name);
    if (node && cfg.share_registers) {
      node->SetSharesRegisters(true);
    }
    config_funcs++;

    if (cfg.IsChunk()) {
      graph.RegisterChunk(address, size);
      config_chunks++;
    }
  }
  if (config_funcs > 0) {
    REXCG_DEBUG("Analyze: {} CONFIG functions, {} chunks", config_funcs, config_chunks);
  }

  u32 pdata_addr = binary.GetExceptionDirectoryAddress();
  u32 pdata_size = binary.GetExceptionDirectorySize();

  if (pdata_size == 0) {
    return Err(ErrorCategory::kFormat, "Exception DataDirectory not found (size=0)");
  }

  auto* pdata_section = binary.FindSection(pdata_addr);
  if (!pdata_section) {
    return Err(ErrorCategory::kFormat,
               std::format("Cannot find section containing PDATA at 0x{:08X}", pdata_addr));
  }

  u32 offset_in_section = pdata_addr - pdata_section->base_address;
  const u8* pdata_data = pdata_section->data + offset_in_section;

  REXCG_TRACE("Analyze: PDATA base=0x{:08X}, size={}", pdata_addr, pdata_size);

  size_t count = pdata_size / sizeof(RuntimeFunctionWords);
  auto* entries = reinterpret_cast<const RuntimeFunctionWords*>(pdata_data);

  size_t pdata_added = 0;
  for (size_t i = 0; i < count; i++) {
    const u32 begin_addr = entries[i].begin;
    const auto fn = rex::ppc::DecodeRuntimeFunction(begin_addr, entries[i].word);

    if (fn.type == rex::ppc::RuntimeFunctionType::kSaveMillicode ||
        fn.type == rex::ppc::RuntimeFunctionType::kRestoreMillicode) {
      const auto* helper = graph.GetFunction(begin_addr);
      const bool restore = fn.type == rex::ppc::RuntimeFunctionType::kRestoreMillicode;
      if (!helper || !helper->GetMillicode() ||
          IsSaveType(helper->GetMillicode()->type) == restore) {
        return Err(ErrorCategory::kValidation,
                   std::format("pdata entry 0x{:08X} is a {} millicode helper but no such helper "
                               "run has an entry there",
                               begin_addr, restore ? "restore" : "save"));
      }
      continue;
    }

    u32 size = fn.length * 4;
    if (size == 0)
      size = 4;

    if (graph.GetFunction(begin_addr) != nullptr) {
      continue;
    }

    const bool has_handler = fn.type == rex::ppc::RuntimeFunctionType::kHandler;
    std::optional<ParsedException> ex_info;
    Prolog prolog_info;
    if (has_handler) {
      prolog_info = ScanProlog(binary, begin_addr, fn.prologue);

      ex_info = ParseExceptionInfo(binary, ctx.GetLimits(), begin_addr);
      if (ex_info) {
        if (ex_info->max_address > begin_addr + size) {
          size = ex_info->max_address - begin_addr + 4;
        }
        state.invalid_instructions[begin_addr - 8] = 8;

        for (u32 addr : ex_info->discovered_funcs) {
          eh_discovered_funcs.push_back(addr);
        }

        if (ex_info->info.IsSEH()) {
          auto& seh_info = std::get<SEHExceptionInfo>(ex_info->info.data);
          seh_info.frame_size = prolog_info.frame_size;

          if (!prolog_info.valid && !seh_info.scopes.empty()) {
            REXCG_WARN("SEH function 0x{:08X}: could not determine frame size from prolog",
                       begin_addr);
          }

          for (u32 target : prolog_info.call_targets) {
            const auto* callee = graph.GetFunction(target);
            if (!callee || !callee->GetMillicode() || !IsSaveType(callee->GetMillicode()->type))
              continue;
            if (u32 restore = FindRestoreHelper(state, *callee->GetMillicode()))
              seh_info.restore_helpers.push_back(restore);
          }
        }
      }
    }

    graph.AddFunction(begin_addr, size, FunctionAuthority::kPData, true);
    graph.SetFunctionHasExceptionHandler(begin_addr, has_handler);

    if (ex_info && ex_info->info.HasInfo()) {
      if (auto* seh = ex_info->info.AsSEH()) {
        for (const auto& scope : seh->scopes) {
          if (scope.try_start != 0)
            graph.AddLabelToFunction(begin_addr, scope.try_start);
          if (scope.try_end != 0)
            graph.AddLabelToFunction(begin_addr, scope.try_end);
          if (scope.filter != 0 && scope.handler != 0) {
            graph.AddLabelToFunction(begin_addr, scope.handler);
          }
        }
      } else if (auto* cxx = ex_info->info.AsCxx()) {
        for (const auto& entry : cxx->ip_to_state_map) {
          if (entry.ip != 0)
            graph.AddLabelToFunction(begin_addr, entry.ip);
        }
      }
      graph.SetFunctionExceptionInfo(begin_addr, std::move(ex_info->info));
    }

    ctx.scan.pdata_sizes[begin_addr] = size;
    pdata_added++;
  }

  REXCG_TRACE("Analyze: added {} functions from PDATA", pdata_added);

  size_t eh_funcs_queued = 0;
  for (u32 addr : eh_discovered_funcs) {
    if (graph.GetFunction(addr) != nullptr)
      continue;
    if (graph.IsImport(addr))
      continue;

    graph.AddFunction(addr, 0, FunctionAuthority::kDiscovered, true);
    eh_funcs_queued++;
  }

  if (eh_funcs_queued > 0) {
    REXCG_TRACE("Analyze: queued {} functions from exception handling", eh_funcs_queued);
  }

  return Ok();
}

}  // anonymous namespace

namespace detail {

[[nodiscard]] Result<void> RegisterFunctions(CodegenContext& ctx, IProgressReporter* reporter) {
  (void)reporter;
  return RegisterEntryPoints(ctx);
}

}  // namespace detail

}  // namespace rex::codegen
