/**
 * @file        filesystem/xex.h
 * @brief       XEX image reader and PE image parsing
 *
 * @copyright   Copyright (c) 2026 Tom Clay <tomc@tctechstuff.com>
 *              All rights reserved.
 *
 * @license     BSD 3-Clause License
 *              See LICENSE file in the project root for full license text.
 *
 * @remarks     Derived from Xenia's kernel/util/xex_module.cc (Ben Vanik, 2020).
 *
 * @modified    Tom Clay, 2026 - Adapted for ReXGlue runtime
 * @remarks     Parts derived from Xenia (Ben Vanik, 2013).
 */

#pragma once

#include <array>
#include <optional>
#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>

#include <rex/platform.h>
#include <rex/result.h>
#include <rex/types.h>
#include <rex/utility.h>
#include <rex/assert.h>
#include <rex/kernel/types/xex.h>

namespace rex::filesystem {

/** Characteristics bits of a PE section header. */
enum PESectionFlags : u32 {
  kPESectionContainsCode = 0x00000020,       /**< IMAGE_SCN_CNT_CODE. The section holds code. */
  kPESectionContainsDataInit = 0x00000040,   /**< IMAGE_SCN_CNT_INITIALIZED_DATA. */
  kPESectionContainsDataUninit = 0x00000080, /**< IMAGE_SCN_CNT_UNINITIALIZED_DATA. */
  kPESectionMemoryExecute = 0x20000000,      /**< IMAGE_SCN_MEM_EXECUTE. */
  kPESectionMemoryRead = 0x40000000,         /**< IMAGE_SCN_MEM_READ. The section is readable. */
  kPESectionMemoryWrite = 0x80000000,        /**< IMAGE_SCN_MEM_WRITE. */
};

class PESection {
 public:
  char name[9];    /**< Section name from the 8 byte PE name plus a terminator. */
  u32 raw_address; /**< File offset of the section data (PointerToRawData). */
  u32 raw_size;    /**< Size of the section data in the file (SizeOfRawData). */
  u32 address;     /**< Image relative address of the section when loaded (VirtualAddress). */
  u32 size;        /**< Size of the section in memory (VirtualSize). */
  u32 flags;       /**< kPESection* flag bits. */
};

struct PEExport {
  const char* name;
  u32 ordinal;

  u64 addr;
};

struct PEInfo {
  std::vector<PESection> sections; /**< Sections with `address` holding the RVA. */
  u32 exception_directory_rva = 0;
  u32 exception_directory_size = 0;
  u32 time_date_stamp = 0; /**< Linker timestamp in Unix seconds. */
  u32 header_size = 0;     /**< Header bytes, capped at the lowest section address. */
};

}  // namespace rex::filesystem

namespace rex::filesystem {

/** AES key that decrypts the image key of an XEX. */
enum class XEXKey : u8 {
  kRetail,
  kDevKit,
  kRetailXEX1, /**< Retail key of the XEX1 era. */
  kDevKitXEX1, /**< Devkit key of the XEX1 era. */
};

struct XEXPageRange {
  kernel::XEXSectionType type = kernel::kXEXSectionCode;
  u32 page_count = 0;
};

/** Security info of an XEX1 or XEX2 image. */
struct XEXSecurityInfo {
  std::array<u8, 0x100> rsa_signature{};
  std::array<u8, 0x10> aes_key{}; /**< Image key, encrypted with the retail or devkit key. */
  u32 image_size = 0;             /**< Image size the security info stores. */
  u32 image_flags = 0;            /**< `XEXImageFlags` bits. */
  u32 export_table = 0;           /**< Guest address of the export table, 0 for none. */
  u32 load_address = 0;
  std::vector<XEXPageRange> pages; /**< Page descriptors in image order. */
};

struct XEXImportLibrary {
  std::string name; /**< Library file name as the header stores it. */
  u32 id = 0;
  kernel::XEXVersion version{};
  kernel::XEXVersion min_version{};
  std::vector<u32> records; /**< Guest addresses of the import records. */
};

struct XEXOptHeaderEntry {
  u32 index = 0;
  u32 value = 0; /**< Value itself or an offset from the header start. */
};

/** Parsed XEX header, security info and import libraries. Create one with IFileSystemFactory. */
class IXEXImage {
 public:
  virtual ~IXEXImage() = default;

  /**
   * Returns the byte swapped XEX header.
   */
  virtual const kernel::XEXHeader& GetHeader() const = 0;

  virtual std::span<const u8> GetHeaderBytes() const = 0;

  /**
   * Returns the data of an optional header whose key low byte is not 0 or 1, or null when absent.
   */
  template <typename T>
  const T* GetOptHeader(kernel::XEXHeaderKey key) const {
    return static_cast<const T*>(FindOptHeader(key));
  }

  /**
   * Returns the value of an optional header whose key low byte is 0 or 1, or nothing when absent.
   */
  virtual std::optional<u32> GetOptHeaderValue(kernel::XEXHeaderKey key) const = 0;

  virtual const XEXSecurityInfo& GetSecurity() const = 0;

  virtual std::span<const XEXImportLibrary> GetImports() const = 0;

  virtual std::vector<u32> GetAlternateTitleIDs() const = 0;

  virtual bool IsPatch() const = 0;

  /** Returns the key Decode selected. Retail before a successful Decode. */
  virtual XEXKey GetKey() const = 0;

  /** Returns the image size from the page descriptors. */
  virtual u32 GetImageSize() const = 0;

  /**
   * Decrypts and decompresses the image, trying the keys in XEXKey order.
   *
   * @param file The whole file the image was parsed from.
   * @param image Receives the image. Bytes past the decoded data are 0.
   * @return Ok when a key yields a PE image, else the last error.
   */
  [[nodiscard]] virtual Result<void> Decode(std::span<const u8> file, std::span<u8> image) = 0;

  /**
   * Returns this image with the header delta of a patch applied.
   *
   * @param patch A patch image from the same factory.
   */
  [[nodiscard]] virtual Result<std::unique_ptr<IXEXImage>> ApplyHeaderDelta(
      const IXEXImage& patch) const = 0;

  /**
   * Applies the image delta of a patch to a decoded image.
   *
   * @param patch The patch image ApplyHeaderDelta used.
   * @param image The decoded image, sized for the larger of the old and new images.
   * @return Ok, or a Crypto or Compression error.
   */
  [[nodiscard]] virtual Result<void> ApplyImageDelta(const IXEXImage& patch,
                                                     std::span<u8> image) const = 0;

 protected:
  virtual const void* FindOptHeader(kernel::XEXHeaderKey key) const = 0;
};


// Exact original 17559 HUD skin layout. Normal compressed-block verification
// still applies; no entry point, imports, exports or code pages are accepted.
inline bool IsMetroHudSkinResource(const IXEXImage& xex, std::span<const u8> bytes) {
  using namespace rex::kernel;
  constexpr u32 base = 0x90F90000, size = 233472;
  const auto& sec = xex.GetSecurity();
  const auto header = xex.GetHeaderBytes();
  if (xex.IsPatch() || sec.load_address != base || sec.image_size != size ||
      xex.GetImageSize() != size || bytes.size() != size || header.size() != 4096 ||
      sec.export_table || !xex.GetImports().empty() ||
      xex.GetOptHeaderValue(kXEXHeaderEntryPoint).value_or(0) ||
      xex.GetOptHeaderValue(kXEXHeaderImageBaseAddress).value_or(base) != base ||
      xex.GetOptHeader<XEXOptDataDirectory>(kXEXHeaderExportsByName))
    return false;
  // The original image audit recovered four read-only 4 KiB page runs.
  constexpr u32 page_counts[] = {16,16,16,9};
  if (sec.pages.size()!=4 || !(sec.image_flags & kXEXImagePageSize4KB)) return false;
  for (size_t i=0;i<4;++i)
    if (sec.pages[i].type != kXEXSectionReadOnlyData ||
        sec.pages[i].page_count != page_counts[i]) return false;
  const auto* format = xex.GetOptHeader<XEXOptFileFormatInfo>(kXEXHeaderFileFormatInfo);
  const auto* info = xex.GetOptHeader<XEXOptResourceInfo>(kXEXHeaderResourceInfo);
  if (!format || reinterpret_cast<const u8*>(format) != header.data()+704 ||
      static_cast<u16>(format->encryption_type) != kXEXEncryptionNone ||
      static_cast<u16>(format->compression_type) != kXEXCompressionNormal ||
      !info || reinterpret_cast<const u8*>(info) != header.data()+668 ||
      static_cast<u32>(info->size) != 36)
    return false;
  constexpr u8 expected[] = {
    's','k','i','n',0,0,0,0, 0x90,0xF9,0x00,0x00, 0x00,0x01,0x28,0x4B,
    'x','a','m',0,0,0,0,0, 0x90,0xFA,0x28,0x80, 0x00,0x02,0x61,0xA5
  };
  for (size_t i=0;i<sizeof(expected);++i)
    if (header[672+i]!=expected[i]) return false;
  for (const size_t off : {size_t{0},size_t{0x12880}})
    if (bytes[off]!='X' || bytes[off+1]!='U' || bytes[off+2]!='I' || bytes[off+3]!='Z')
      return false;
  return true;
}

}  // namespace rex::filesystem
