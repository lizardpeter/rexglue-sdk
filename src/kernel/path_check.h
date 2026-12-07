/**
 * @file        kernel/path_check.h
 * @brief       Character checks for NT paths
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 */

#pragma once

#include <algorithm>
#include <cctype>
#include <string_view>
#include <string>
#include <string_view>

#include <rex/types.h>

namespace rex::kernel {

/** What a path names, which decides the characters it may hold. */
enum class PathUse : u8 {
  kExisting, /**< A path being opened, which may hold a semicolon and an equals sign. */
  kPattern,  /**< A search pattern, which may hold * and ?. */
  kNewName,  /**< A name being given, which reserves the semicolon and the equals sign. */
};

/**
 * Reports whether a path holds only characters a file name may use. A * must be followed by a
 * dot, because some titles loop forever otherwise.
 *
 * @param use What the path names.
 * @return True when every character is allowed.
 */
inline bool IsValidPath(std::string_view path, PathUse use) {
  bool got_asterisk = false;
  for (const char c : path) {
    if (c <= 31 || c >= 127) {
      return false;
    }
    if (got_asterisk) {
      if (c != '.') {
        return false;
      }
      got_asterisk = false;
    }
    switch (c) {
      case '"':
      case '+':
      case ',':
      case '<':
      case '>':
      case '|':
        return false;
      case ';':
      case '=':
        if (use == PathUse::kNewName) {
          return false;
        }
        break;
      case '*':
        if (use != PathUse::kPattern) {
          return false;
        }
        got_asterisk = true;
        break;
      case '?':
        if (use != PathUse::kPattern) {
          return false;
        }
        break;
      default:
        break;
    }
  }
  return true;
}

/**
 * Removes the DOS device directory prefix from a path: \\??\\ (the title's) or \\System??\\
 * (the system process's, where XAM links the drives it opens packages through, such as
 * _rand<hex>: for a new profile). The host keeps one drive namespace, so both name the same
 * links.
 *
 * @param path The path a title passed to an export.
 * @return The path without the prefix.
 */
inline std::string StripDosDevicePrefix(std::string path) {
  constexpr std::string_view kSystem = "\\System??\\";
  if (path.starts_with("\\??\\")) {
    path.erase(0, 4);
  } else if (path.size() >= kSystem.size() &&
             std::equal(kSystem.begin(), kSystem.end(), path.begin(), [](char a, char b) {
               return std::tolower(static_cast<unsigned char>(a)) ==
                      std::tolower(static_cast<unsigned char>(b));
             })) {
    path.erase(0, kSystem.size());
  }
  return path;
}

}  // namespace rex::kernel
