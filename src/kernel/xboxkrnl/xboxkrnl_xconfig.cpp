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

#include <rex/memory/mapped_ptr.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <array>
#include <cctype>
#include <cstring>
#include <mutex>
#include <optional>
#include <string>
#include <vector>
#include <filesystem>
#include <format>
#include <fstream>
#include <random>
#include <span>
#include <rex/path_settings.h>
#include <rex/kernel/kernel_settings.h>
#include <rex/logging/log_category.h>
#include <rex/ppc/hook.h>
#include <rex/types.h>
#include <rex/kernel/object/module_object.h>
#include <rex/kernel/types/status.h>
#include "kernel/stub_log.h"
#include "kernel/kernel.h"
#include "kernel/settings_access.h"

namespace rex::kernel::xboxkrnl {

namespace {

using MacAddress = std::array<u8, 6>;

std::optional<MacAddress> ParseMacAddress(std::string_view text) {
  std::string digits;
  for (char c : text)
    if (std::isxdigit(static_cast<unsigned char>(c))) digits.push_back(c);
    else if (c != ':' && c != '-' && !std::isspace(static_cast<unsigned char>(c))) return std::nullopt;
  if (digits.size() != 12) return std::nullopt;
  MacAddress mac{};
  for (size_t i = 0; i < 6; ++i)
    mac[i] = static_cast<u8>(std::stoul(digits.substr(i * 2, 2), nullptr, 16));
  if (mac[0] & 1) return std::nullopt;  // a station address is never a group address
  return mac;
}

// The hosted console's Ethernet address (XConfig secured setting 0x0001): the kernel.mac_address
// setting, else the one kept in <user root>/mac_address, generated the first time as a locally
// administered address. There is no factory key vault to read it from.
std::optional<MacAddress> HostMacAddress() {
  static std::mutex mutex;
  static std::optional<MacAddress> cached;
  std::lock_guard lock(mutex);
  if (cached) return cached;
  const std::string configured = kernel::GetCurrentState().GetKernelSettings().mac_address.Get();
  if (!configured.empty()) {
    cached = ParseMacAddress(configured);
    if (!cached) REXKRNL_ERROR("kernel.mac_address '{}' is not an Ethernet station address", configured);
    return cached;
  }
  const std::filesystem::path file = REX_PATHS().user_root.Get() / "mac_address";
  if (std::ifstream in(file); in) {
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    cached = ParseMacAddress(text);
    if (!cached) REXKRNL_ERROR("{} does not hold an Ethernet station address", file.string());
    return cached;
  }
  std::random_device entropy;
  MacAddress mac{};
  for (auto& b : mac) b = static_cast<u8>(entropy());
  mac[0] = static_cast<u8>((mac[0] & 0xFC) | 0x02);  // locally administered, individual
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  std::ofstream out(file, std::ios::trunc);
  out << std::format("{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}\n", mac[0], mac[1], mac[2], mac[3],
                     mac[4], mac[5]);
  if (!out.flush()) {
    REXKRNL_ERROR("Ethernet address could not be kept in {}", file.string());
    return std::nullopt;
  }
  cached = mac;
  return cached;
}

// The flash sectors XNet keeps in XConfig: the network settings (category 5, XnpLoadConfigParams)
// and the machine account XMACS issued (category 4, XnpLoadMachineAccount), 0x1EC bytes each.
// The hosted console keeps them in <user root>/xconfig; a sector never written reads as zeros,
// as on a console that was never configured.
constexpr u16 kXNetSectorSize = 0x1EC;

bool IsXNetSector(u16 category, u16 setting) {
  return (category == 4 || category == 5) && setting == 1;
}

std::filesystem::path XNetSectorPath(u16 category) {
  return REX_PATHS().user_root.Get() / "xconfig" / std::format("category{}.bin", category);
}

std::mutex g_sector_mutex;

std::vector<u8> ReadXNetSector(u16 category) {
  std::lock_guard lock(g_sector_mutex);
  std::vector<u8> sector(kXNetSectorSize, 0);
  if (std::ifstream in(XNetSectorPath(category), std::ios::binary); in) {
    in.read(reinterpret_cast<char*>(sector.data()), sector.size());
    if (in.gcount() != static_cast<std::streamsize>(sector.size())) {
      REXKRNL_ERROR("XConfig category {} sector is truncated; it reads as never written", category);
      std::fill(sector.begin(), sector.end(), u8{0});
    }
  }
  return sector;
}

bool WriteXNetSector(u16 category, std::span<const u8> sector) {
  std::lock_guard lock(g_sector_mutex);
  const auto path = XNetSectorPath(category);
  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(sector.data()), sector.size());
  if (!out.flush()) {
    REXKRNL_ERROR("XConfig category {} sector could not be kept in {}", category, path.string());
    return false;
  }
  REXKRNL_INFO("XConfig category {} sector saved", category);
  return true;
}

// Flag words the system software reads and changes with ExReadModifyWriteXConfigSettingUlong:
// the user retail flags (category 3, setting 0x0C; XAM and the dashboard test 0x40 for a
// completed OOBE and 0x04 for an accepted Microsoft user notice, without which XAM turns a Live
// logon into an offline one), the console retail extended flags (7, 0x0B) and the parental
// control flags (3, 0x0F, one byte; 0 places no limit on Live access). They are kept in
// <user root>/xconfig so the original code's changes last. The hosted console starts as one its
// owner set up: OOBE completed and the notice accepted, no extended flags, no parental limits.
struct FlagWord {
  u16 category{};
  u16 setting{};
  u16 bytes{};
  u32 initial{};
};

std::optional<FlagWord> LookupFlagWord(u16 category, u16 setting) {
  if (category == 3 && setting == 0x0C) return FlagWord{3, 0x0C, 4, 0x44};
  if (category == 3 && setting == 0x0F) return FlagWord{3, 0x0F, 1, 0};
  if (category == 7 && setting == 0x0B) return FlagWord{7, 0x0B, 4, 0};
  return std::nullopt;
}

std::filesystem::path FlagWordPath(const FlagWord& word) {
  return REX_PATHS().user_root.Get() / "xconfig" /
         std::format("category{}-setting{:02X}.bin", word.category, word.setting);
}

std::mutex g_flag_mutex;

u32 ReadFlagWordLocked(const FlagWord& word) {
  std::array<u8, 4> raw{};
  if (std::ifstream in(FlagWordPath(word), std::ios::binary); in) {
    in.read(reinterpret_cast<char*>(raw.data()), word.bytes);
    if (in.gcount() == word.bytes) {
      u32 value = 0;
      for (u16 i = 0; i < word.bytes; ++i) value = (value << 8) | raw[i];
      return value;
    }
    REXKRNL_ERROR("XConfig category {} setting 0x{:02X} is truncated; it reads as its initial value",
                  word.category, word.setting);
  }
  return word.initial;
}

bool WriteFlagWordLocked(const FlagWord& word, u32 value) {
  const auto path = FlagWordPath(word);
  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);
  std::array<u8, 4> raw{};
  for (u16 i = 0; i < word.bytes; ++i)
    raw[i] = static_cast<u8>(value >> (8 * (word.bytes - 1 - i)));
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(raw.data()), word.bytes);
  if (!out.flush()) {
    REXKRNL_ERROR("XConfig category {} setting 0x{:02X} could not be kept in {}", word.category,
                  word.setting, path.string());
    return false;
  }
  return true;
}

u32 ReadFlagWord(const FlagWord& word) {
  std::lock_guard lock(g_flag_mutex);
  return ReadFlagWordLocked(word);
}

struct ConsolePreference {
  rex::Setting<u32>* setting{};
  u16 bytes{};
};

ConsolePreference LookupConsolePreference(u16 selector) {
  auto& config = kernel::GetCurrentState().GetKernelSettings();
  switch (selector) {
    case 0x01: return {&config.console_screensaver, 2};
    case 0x02: return {&config.console_auto_shutdown, 2};
    case 0x04: return {&config.console_camera_flags, 4};
    case 0x07: return {&config.console_keyboard_layout, 2};
    case 0x12: return {&config.console_captions, 1};
    case 0x13: return {&config.console_caption_flags, 4};
    default: return {};
  }
}

bool ValidPreference(u16 selector, u32 value) {
  switch (selector) {
    case 0x01: return value == 0x000A || value == 0x1000;
    case 0x02: return value == 0 || value == 0x003C || value == 0x0168;
    case 0x07: return value <= 0xFFFF;
    case 0x12: return value <= 1;
    case 0x04:
    case 0x13: return true; // opaque user preference flags, not hardware access
    default: return false;
  }
}
}  // namespace


/**
 * Reads a console configuration setting.
 *
 * Category 0x0002 (secured) supports settings 0x0001 (Ethernet address, see HostMacAddress) and
 * 0x0002 (AV region), reported as 0x1000 (USA/Canada).
 * Category 0x0003 (user) supports the settings
 * - 0x0001 to 0x0007 (time zone), reported as 0
 * - 0x0009 (language)
 * - 0x000A (video flags)
 * - 0x000B (audio flags)
 * - 0x000C (retail flags) and 0x000F (parental control flags), see FlagWord
 * - 0x000E (country)
 * - 0x0019 (PC flags), reported as 0x03 (XBLAllowed | XBLMembershipCreationAllowed)
 *
 * @param category The setting category.
 * @param setting The setting within the category.
 * @param buffer Receives the value, may be null to query the size.
 * @param buffer_size The size of buffer in bytes.
 * @param required_size Receives the size of the value in bytes, may be null.
 * @return X_STATUS_SUCCESS, or an error status for an unknown category or setting or a bad buffer.
 */
X_STATUS ExGetXConfigSetting(u16 category, u16 setting, void* buffer, u16 buffer_size,
                             u16* required_size) {
  u16 setting_size = 0;
  alignas(u32) u8 value[kXNetSectorSize];

  if (const auto word = LookupFlagWord(category, setting)) {
    setting_size = word->bytes;
    const u32 flags = ReadFlagWord(*word);
    if (word->bytes == 1) value[0] = static_cast<u8>(flags);
    else memory::store<be_u32>(value, flags);
  } else switch (category) {
    case 0x0004:
    case 0x0005:
      if (setting != 1) {
        REXKRNL_WARN("METRO_XCONFIG unsupported category=0x{:04X} setting=0x{:04X}", category, setting);
        return X_STATUS_INVALID_PARAMETER_2;
      }
      setting_size = kXNetSectorSize;
      if (buffer) std::memcpy(value, ReadXNetSector(category).data(), kXNetSectorSize);
      break;
    case 0x0002:
      switch (setting) {
        case 0x0001: {
          const auto mac = HostMacAddress();
          if (!mac) return X_STATUS_UNSUCCESSFUL;
          setting_size = 6;
          std::memcpy(value, mac->data(), 6);
          break;
        }
        case 0x0002:
          setting_size = 4;
          memory::store<be_u32>(value, 0x00001000);
          break;
        default:
          REX_KERNEL_STUB("XConfig SECURED setting 0x{:04X}", setting);
          return X_STATUS_INVALID_PARAMETER_2;
      }
      break;
    case 0x0003:
      switch (setting) {
        case 0x0001:
        case 0x0002:
        case 0x0003:
        case 0x0004:
        case 0x0005:
        case 0x0006:
        case 0x0007:
          setting_size = 4;
          memory::store<be_u32>(value, 0);
          break;
        case 0x0009:
          setting_size = 4;
          memory::store<be_u32>(value, static_cast<u32>(kernel::GetCurrent().GetUserLanguage()));
          break;
        case 0x000A:
          setting_size = 4;
          memory::store<be_u32>(value, 0x00040000);
          break;
        case 0x000B:
          setting_size = 4;
          memory::store<be_u32>(value, 0x00010001);
          break;
        case 0x000E:
          setting_size = 1;
          value[0] =
              static_cast<u8>(kernel::GetCurrentState().GetKernelSettings().user_country.Get());
          break;
        case 0x0019:
          setting_size = 1;
          value[0] = 0x03;
          break;
        default:
          REX_KERNEL_STUB("XConfig USER setting 0x{:04X}", setting);
          return X_STATUS_INVALID_PARAMETER_2;
      }
      break;
    case 0x0007: {
      const auto pref = LookupConsolePreference(setting);
      if (!pref.setting) {
        REXKRNL_WARN("METRO_XCONFIG unsupported console setting=0x{:04X}", setting);
        return X_STATUS_INVALID_PARAMETER_2;
      }
      const u32 observed = pref.setting->Get();
      if (!ValidPreference(setting, observed)) {
        REXKRNL_WARN("METRO_XCONFIG invalid hosted preference setting=0x{:04X}", setting);
        return X_STATUS_INVALID_PARAMETER_2;
      }
      setting_size = pref.bytes;
      if (pref.bytes == 1) value[0] = static_cast<u8>(observed);
      else if (pref.bytes == 2) memory::store<be_u16>(value, static_cast<u16>(observed));
      else memory::store<be_u32>(value, observed);
      break;
    }
    default:
      REXKRNL_WARN("METRO_XCONFIG unsupported category=0x{:04X} setting=0x{:04X}", category, setting);
      return X_STATUS_INVALID_PARAMETER_1;
  }

  if (buffer) {
    if (buffer_size < setting_size) {
      return X_STATUS_BUFFER_TOO_SMALL;
    }
    std::memcpy(buffer, value, setting_size);
  } else {
    if (buffer_size) {
      return X_STATUS_INVALID_PARAMETER_3;
    }
  }

  if (required_size) {
    *required_size = setting_size;
  }

  return X_STATUS_SUCCESS;
}

u32 ExGetXConfigSetting_entry(u16 category, u16 setting, u32 buffer, u16 buffer_size,
                              u32 required_size_ptr) {
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  // Validate the optional size output before any mutation, even on errors.
  if (required_size_ptr && !guest.GetWritableSpan(required_size_ptr, sizeof(be_u16)))
    return X_STATUS_ACCESS_VIOLATION;
  std::array<u8, kXNetSectorSize> bytes{};
  u16 required_size = 0;
  X_STATUS result = ExGetXConfigSetting(category, setting,
                                       buffer ? bytes.data() : nullptr,
                                       buffer_size, &required_size);
  if (result == X_STATUS_SUCCESS && buffer && required_size) {
    if (required_size > bytes.size() || !guest.GetWritableSpan(buffer, required_size))
      return X_STATUS_ACCESS_VIOLATION;
    if (required_size_ptr &&
        u64{buffer} < u64{required_size_ptr} + sizeof(be_u16) &&
        u64{required_size_ptr} < u64{buffer} + required_size)
      return X_STATUS_INVALID_PARAMETER;
    if (!guest.CopyTo(buffer, std::as_bytes(std::span(bytes).first(required_size))))
      return X_STATUS_ACCESS_VIOLATION;
  }
  if (required_size_ptr && !guest.Store(required_size_ptr, be_u16{required_size}))
    return X_STATUS_ACCESS_VIOLATION;
  return result;
}

u32 ExSetXConfigSetting_entry(u16 category, u16 setting, u32 buffer, u32 buffer_size) {
  // XNet's two sectors and the six supported non-security user preferences can be written.
  // Unknown categories/keys fail explicitly instead of accepting a no-op.
  if (IsXNetSector(category, setting)) {
    if (buffer_size != kXNetSectorSize) return X_STATUS_INVALID_PARAMETER;
    auto bytes = kernel::GetCurrent().GetGuestMemory().GetReadOnlySpan(buffer, kXNetSectorSize);
    if (!bytes) return X_STATUS_ACCESS_VIOLATION;
    std::vector<u8> sector(kXNetSectorSize);
    std::memcpy(sector.data(), bytes->data(), kXNetSectorSize);
    return WriteXNetSector(category, sector) ? X_STATUS_SUCCESS : X_STATUS_UNSUCCESSFUL;
  }
  if (const auto word = LookupFlagWord(category, setting)) {
    if (buffer_size != word->bytes) return X_STATUS_INVALID_PARAMETER;
    if (!buffer) return X_STATUS_INVALID_PARAMETER_3;
    auto bytes = kernel::GetCurrent().GetGuestMemory().GetReadOnlySpan(buffer, word->bytes);
    if (!bytes) return X_STATUS_ACCESS_VIOLATION;
    u32 value = 0;
    for (auto byte : *bytes) value = (value << 8) | std::to_integer<u8>(byte);
    std::lock_guard lock(g_flag_mutex);
    return WriteFlagWordLocked(*word, value) ? X_STATUS_SUCCESS : X_STATUS_UNSUCCESSFUL;
  }
  if (category != 7) return X_STATUS_INVALID_PARAMETER_1;
  const auto pref = LookupConsolePreference(setting);
  if (!pref.setting) return X_STATUS_INVALID_PARAMETER_2;
  if (buffer_size != pref.bytes) return X_STATUS_INVALID_PARAMETER;
  if (!buffer) return X_STATUS_INVALID_PARAMETER_3;
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  auto bytes = guest.GetReadOnlySpan(buffer, pref.bytes);
  if (!bytes) return X_STATUS_ACCESS_VIOLATION;
  u32 value = 0;
  for (auto byte : *bytes) value = (value << 8) | std::to_integer<u8>(byte);
  if (!ValidPreference(setting, value)) return X_STATUS_INVALID_PARAMETER;
  if (!pref.setting->Set(value)) return X_STATUS_INVALID_PARAMETER;
  return X_STATUS_SUCCESS;
}

// Reads a 4-byte flag setting, keeps the bits in and_mask and adds or_mask, as the kernel's
// ExReadModifyWriteXConfigSettingUlong does. Only the flag words above can be changed this way.
u32 ExReadModifyWriteXConfigSettingUlong_entry(u16 category, u16 setting, u32 and_mask,
                                               u32 or_mask) {
  const auto word = LookupFlagWord(category, setting);
  if (!word) {
    REXKRNL_WARN("METRO_XCONFIG unsupported flag word category=0x{:04X} setting=0x{:04X}",
                 category, setting);
    return X_STATUS_INVALID_PARAMETER_2;
  }
  if (word->bytes != 4) return X_STATUS_INVALID_PARAMETER;
  std::lock_guard lock(g_flag_mutex);
  const u32 value = (ReadFlagWordLocked(*word) & and_mask) | or_mask;
  return WriteFlagWordLocked(*word, value) ? X_STATUS_SUCCESS : X_STATUS_UNSUCCESSFUL;
}

}  // namespace rex::kernel::xboxkrnl

REX_EXPORT(__imp__ExReadModifyWriteXConfigSettingUlong,
           rex::kernel::xboxkrnl::ExReadModifyWriteXConfigSettingUlong_entry)
REX_EXPORT(__imp__ExGetXConfigSetting, rex::kernel::xboxkrnl::ExGetXConfigSetting_entry)
REX_EXPORT(__imp__ExSetXConfigSetting, rex::kernel::xboxkrnl::ExSetXConfigSetting_entry)
