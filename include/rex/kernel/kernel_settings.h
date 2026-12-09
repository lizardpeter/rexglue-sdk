/**
 * @file        kernel/kernel_settings.h
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <string>

#include <rex/platform.h>
#include <rex/setting.h>
#include <rex/types.h>

namespace rex::kernel {

class REX_KERNEL_API KernelSettings final : public SettingOwner {
 public:
  REX_SETTING(bool, headless, false, "System dialogs answer at once without showing");
  REX_SETTING(u32, user_language, 1, "XLanguage ID, 0 follows the host language", kUntilLaunch);
  REX_SETTING(u32, user_country, 103, "Console country code", kUntilLaunch);
  REX_SETTING(u32, license_mask, 0, "Content license mask", kUntilLaunch);
  REX_SETTING(std::string, command_line, "", "Arguments the title sees after default.xex",
              kUntilLaunch);


  // User-controlled console preferences exposed to original XAM. These
  // describe the hosted title, not a physical console's flash contents.
  REX_SETTING(u32, console_screensaver, 0x1000, "XConfig screensaver preference");
  REX_SETTING(u32, console_auto_shutdown, 0, "XConfig idle shutdown preference");
  REX_SETTING(u32, console_camera_flags, 1, "XConfig camera preferences");
  REX_SETTING(u32, console_keyboard_layout, 0, "XConfig keyboard layout preference");
  REX_SETTING(u32, console_captions, 0, "XConfig closed captions preference");
  REX_SETTING(u32, console_caption_flags, 0, "XConfig closed caption style flags");
  // The hosted console's identity (XeKeysGetConsoleID), which XAM records in the packages it
  // creates. Not read from any physical console's key vault.
  REX_SETTING(std::string, console_id, "",
              "Console ID as 10 hex digits; empty uses one generated once and kept in the user root",
              kUntilLaunch);

  KernelSettings();
};

}  // namespace rex::kernel
