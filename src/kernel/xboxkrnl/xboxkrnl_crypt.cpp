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
#include <array>
#include <cstring>
#include <vector>
#include <cctype>
#include <string>
#include <optional>
#include <span>
#include <mutex>
#include <fstream>
#include <format>
#include <filesystem>

#include <rex/logging/log_category.h>
#include <rex/memory/mapped_ptr.h>
#include <rex/platform.h>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#if REX_PLATFORM_WIN32
#include <windows.h>
#include <bcrypt.h>
#elif REX_PLATFORM_LINUX
#include <sys/random.h>
#elif REX_PLATFORM_MAC
#include <stdlib.h>
#endif
#include <rex/ppc/hook.h>
#include <rex/types.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/kernel_settings.h>
#include <rex/path_settings.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/types/thread.h>
#include <rex/kernel/types/status.h>
#include "kernel/argument_check.h"
#include "kernel/stub_log.h"

#include "kernel/title_state.h"
#include "kernel/kernel.h"
#include "excrypt.h"

extern "C" {
#include "rijndael.h"
}

namespace rex::kernel::xboxkrnl {

struct XECRYPT_RC4_STATE {
  u8 s[256];
  u8 i;
  u8 j;
};
REX_STATIC_ASSERT_SIZE(XECRYPT_RC4_STATE, 0x102);

void ToHost(const XECRYPT_RC4_STATE& title, EXCRYPT_RC4_STATE& host) {
  std::copy(std::begin(title.s), std::end(title.s), host.S);
  host.i = title.i;
  host.j = title.j;
}

void ToGuest(const EXCRYPT_RC4_STATE& host, XECRYPT_RC4_STATE& title) {
  std::copy(std::begin(host.S), std::end(host.S), title.s);
  title.i = host.i;
  title.j = host.j;
}

void XeCryptRc4Key_entry(GuestPtrT<XECRYPT_RC4_STATE> rc4_ctx, MappedVoid key, u32 key_size) {
  EXCRYPT_RC4_STATE state;
  ExCryptRc4Key(&state, key.As<const u8*>(), key_size);
  ToGuest(state, *rc4_ctx);
}

void XeCryptRc4Ecb_entry(GuestPtrT<XECRYPT_RC4_STATE> rc4_ctx, MappedVoid data, u32 size) {
  EXCRYPT_RC4_STATE state;
  ToHost(*rc4_ctx, state);
  ExCryptRc4Ecb(&state, data.As<u8*>(), size);
  ToGuest(state, *rc4_ctx);
}

void XeCryptRc4_entry(MappedVoid key, u32 key_size, MappedVoid data, u32 size) {
  ExCryptRc4(key.As<const u8*>(), key_size, data.As<u8*>(), size);
}

struct XECRYPT_SHA_STATE {
  be_u32 count;
  be_u32 state[5];
  u8 buffer[64];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_SHA_STATE, 0x58);

struct XECRYPT_SHA256_STATE {
  be_u32 count;
  be_u32 state[8];
  u8 buffer[64];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_SHA256_STATE, 0x64);

/** SHA-384 and SHA-512 state in guest memory. */
struct XECRYPT_SHA512_STATE {
  be_u32 count;
  u32 reserved;
  be_u64 state[8];
  u8 buffer[128];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_SHA512_STATE, 0xC8);

/** HMAC-SHA state in guest memory, the inner and the outer SHA-1 state. */
struct XECRYPT_HMACSHA_STATE {
  XECRYPT_SHA_STATE sha[2];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_HMACSHA_STATE, 0xB0);

template <typename GuestState, typename HostState>
  requires requires(HostState host) {
    host.state;
    host.buffer;
  }
void ToHost(const GuestState& title, HostState& host) {
  host.count = title.count;
  std::copy(std::begin(title.state), std::end(title.state), host.state);
  std::copy(std::begin(title.buffer), std::end(title.buffer), host.buffer);
}

template <typename HostState, typename GuestState>
  requires requires(HostState host) {
    host.state;
    host.buffer;
  }
void ToGuest(const HostState& host, GuestState& title) {
  title.count = host.count;
  std::copy(std::begin(host.state), std::end(host.state), title.state);
  std::copy_n(host.buffer, host.count % sizeof(host.buffer), title.buffer);
}

void ToHost(const XECRYPT_SHA256_STATE& title, EXCRYPT_SHA256_STATE& host) {
  host.count = title.count * 8;
  std::copy(std::begin(title.state), std::end(title.state), host.hash);
  std::memcpy(host.wbuf, title.buffer, sizeof(title.buffer));
}

void ToGuest(const EXCRYPT_SHA256_STATE& host, XECRYPT_SHA256_STATE& title) {
  title.count = host.count / 8;
  std::copy(std::begin(host.hash), std::end(host.hash), title.state);
  std::memcpy(title.buffer, host.wbuf, title.count % sizeof(title.buffer));
}

void ToHost(const XECRYPT_SHA512_STATE& title, EXCRYPT_SHA512_STATE& host) {
  host.count = u64{title.count} * 8;
  std::copy(std::begin(title.state), std::end(title.state), host.hash);
  std::memcpy(host.wbuf, title.buffer, sizeof(title.buffer));
}

void ToGuest(const EXCRYPT_SHA512_STATE& host, XECRYPT_SHA512_STATE& title) {
  title.count = static_cast<u32>(host.count / 8);
  std::copy(std::begin(host.hash), std::end(host.hash), title.state);
  std::memcpy(title.buffer, host.wbuf, title.count % sizeof(title.buffer));
}

void ToHost(const XECRYPT_HMACSHA_STATE& title, EXCRYPT_HMACSHA_STATE& host) {
  ToHost(title.sha[0], host.ShaState[0]);
  ToHost(title.sha[1], host.ShaState[1]);
}

void ToGuest(const EXCRYPT_HMACSHA_STATE& host, XECRYPT_HMACSHA_STATE& title) {
  ToGuest(host.ShaState[0], title.sha[0]);
  ToGuest(host.ShaState[1], title.sha[1]);
}

void XeCryptShaInit_entry(GuestPtrT<XECRYPT_SHA_STATE> sha_state) {
  EXCRYPT_SHA_STATE state{};
  ExCryptShaInit(&state);
  ToGuest(state, *sha_state);
}

void XeCryptShaUpdate_entry(GuestPtrT<XECRYPT_SHA_STATE> sha_state, MappedVoid input,
                            u32 input_size) {
  EXCRYPT_SHA_STATE state;
  ToHost(*sha_state, state);
  ExCryptShaUpdate(&state, input.As<const u8*>(), input_size);
  ToGuest(state, *sha_state);
}

void XeCryptShaFinal_entry(GuestPtrT<XECRYPT_SHA_STATE> sha_state, MappedVoid out, u32 out_size) {
  EXCRYPT_SHA_STATE state;
  ToHost(*sha_state, state);
  ExCryptShaFinal(&state, out.As<u8*>(), out_size);
  ToGuest(state, *sha_state);
}

void XeCryptSha_entry(MappedVoid input_1, u32 input_1_size, MappedVoid input_2, u32 input_2_size,
                      MappedVoid input_3, u32 input_3_size, MappedVoid output, u32 output_size) {
  ExCryptSha(input_1.As<const u8*>(), input_1_size, input_2.As<const u8*>(), input_2_size,
             input_3.As<const u8*>(), input_3_size, output.As<u8*>(), output_size);
}

void XeCryptSha256Init_entry(GuestPtrT<XECRYPT_SHA256_STATE> sha_state) {
  EXCRYPT_SHA256_STATE state{};
  ExCryptSha256Init(&state);
  ToGuest(state, *sha_state);
}

void XeCryptSha256Update_entry(GuestPtrT<XECRYPT_SHA256_STATE> sha_state, MappedVoid input,
                               u32 input_size) {
  EXCRYPT_SHA256_STATE state;
  ToHost(*sha_state, state);
  ExCryptSha256Update(&state, input.As<const u8*>(), input_size);
  ToGuest(state, *sha_state);
}

void XeCryptSha256Final_entry(GuestPtrT<XECRYPT_SHA256_STATE> sha_state, MappedVoid out,
                              u32 out_size) {
  EXCRYPT_SHA256_STATE state;
  ToHost(*sha_state, state);
  ExCryptSha256Final(&state, out.As<u8*>(), out_size);
  ToGuest(state, *sha_state);
}

void XeCryptSha256_entry(MappedVoid input_1, u32 input_1_size, MappedVoid input_2, u32 input_2_size,
                         MappedVoid input_3, u32 input_3_size, MappedVoid output, u32 output_size) {
  ExCryptSha256(input_1.As<const u8*>(), input_1_size, input_2.As<const u8*>(), input_2_size,
                input_3.As<const u8*>(), input_3_size, output.As<u8*>(), output_size);
}

void XeCryptSha384Init_entry(GuestPtrT<XECRYPT_SHA512_STATE> sha_state) {
  EXCRYPT_SHA384_STATE state{};
  ExCryptSha384Init(&state);
  ToGuest(state, *sha_state);
}

void XeCryptSha384Update_entry(GuestPtrT<XECRYPT_SHA512_STATE> sha_state, MappedVoid input,
                               u32 input_size) {
  EXCRYPT_SHA384_STATE state;
  ToHost(*sha_state, state);
  ExCryptSha384Update(&state, input.As<const u8*>(), input_size);
  ToGuest(state, *sha_state);
}

void XeCryptSha384Final_entry(GuestPtrT<XECRYPT_SHA512_STATE> sha_state, MappedVoid out,
                              u32 out_size) {
  EXCRYPT_SHA384_STATE state;
  ToHost(*sha_state, state);
  ExCryptSha384Final(&state, out.As<u8*>(), out_size);
  ToGuest(state, *sha_state);
}

void XeCryptSha384_entry(MappedVoid input_1, u32 input_1_size, MappedVoid input_2, u32 input_2_size,
                         MappedVoid input_3, u32 input_3_size, MappedVoid output, u32 output_size) {
  ExCryptSha384(input_1.As<const u8*>(), input_1_size, input_2.As<const u8*>(), input_2_size,
                input_3.As<const u8*>(), input_3_size, output.As<u8*>(), output_size);
}

void XeCryptSha512Init_entry(GuestPtrT<XECRYPT_SHA512_STATE> sha_state) {
  EXCRYPT_SHA512_STATE state{};
  ExCryptSha512Init(&state);
  ToGuest(state, *sha_state);
}

void XeCryptSha512Update_entry(GuestPtrT<XECRYPT_SHA512_STATE> sha_state, MappedVoid input,
                               u32 input_size) {
  EXCRYPT_SHA512_STATE state;
  ToHost(*sha_state, state);
  ExCryptSha512Update(&state, input.As<const u8*>(), input_size);
  ToGuest(state, *sha_state);
}

void XeCryptSha512Final_entry(GuestPtrT<XECRYPT_SHA512_STATE> sha_state, MappedVoid out,
                              u32 out_size) {
  EXCRYPT_SHA512_STATE state;
  ToHost(*sha_state, state);
  ExCryptSha512Final(&state, out.As<u8*>(), out_size);
  ToGuest(state, *sha_state);
}

void XeCryptSha512_entry(MappedVoid input_1, u32 input_1_size, MappedVoid input_2, u32 input_2_size,
                         MappedVoid input_3, u32 input_3_size, MappedVoid output, u32 output_size) {
  ExCryptSha512(input_1.As<const u8*>(), input_1_size, input_2.As<const u8*>(), input_2_size,
                input_3.As<const u8*>(), input_3_size, output.As<u8*>(), output_size);
}

/**
 * Byte swaps quadwords from qw_inp into qw_out.
 *
 * @param qw_out Receives the swapped quadwords.
 */
void XeCryptBnQw_SwapDwQwLeBe_entry(GuestPtrT<u64> qw_inp, GuestPtrT<u64> qw_out, u32 size) {
  memory::copy_and_swap<u64>(qw_out, qw_inp, size);
}

/** RSA key header, followed by the modulus and any private key data. */
struct XECRYPT_RSA {
  be_u32 size; /**< Modulus size in 8 byte units. */
  be_u32 public_exponent;
  be_u64 pad_8;
};
REX_STATIC_ASSERT_SIZE(XECRYPT_RSA, 0x10);

namespace {

using Number = std::vector<u64>;

constexpr u32 kBignumMaxDigits = 0x40;

Number LoadNumber(const be_u64* source, u32 count) {
  Number number(count);
  for (u32 i = 0; i < count; ++i) {
    number[i] = source[i];
  }
  return number;
}

void StoreNumber(const Number& number, be_u64* destination) {
  for (u32 i = 0; i < number.size(); ++i) {
    destination[i] = number[i];
  }
}

/**
 * Compares two numbers from the top quadword down.
 *
 * @return 1 when first is greater, -1 when it is less, otherwise 0.
 */
i32 CompareNumbers(const Number& first, const Number& second) {
  const auto order = std::lexicographical_compare_three_way(first.rbegin(), first.rend(),
                                                            second.rbegin(), second.rend());
  return order > 0 ? 1 : (order < 0 ? -1 : 0);
}

/**
 * Subtracts amount from value in place.
 *
 * @param value The minuend, receives the difference.
 * @param amount The subtrahend.
 * @return True when the subtraction borrowed.
 */
bool SubtractNumber(Number& value, const Number& amount) {
  u64 borrow = 0;
  for (size_t i = 0; i < value.size(); ++i) {
    const u64 before = value[i];
    value[i] = before - amount[i] - borrow;
    borrow = (before < amount[i] || (before == amount[i] && borrow)) ? 1 : 0;
  }
  return borrow != 0;
}

/**
 * Returns first * second * R^-1 modulo the odd modulus, with R = 2^(64 * size).
 *
 * @param first The first factor.
 * @param second The second factor.
 * @param modulus The odd modulus.
 * @param inverse The inverse of the low modulus quadword modulo 2^64.
 */
Number MontgomeryMultiply(const Number& first, const Number& second, const Number& modulus,
                          u64 inverse) {
  using U128 = unsigned __int128;
  const size_t size = modulus.size();
  const u64 negated_inverse = 0 - inverse;
  Number accumulator(size + 2, 0);
  for (size_t i = 0; i < size; ++i) {
    u64 carry = 0;
    for (size_t j = 0; j < size; ++j) {
      const U128 sum = U128{accumulator[j]} + U128{first[j]} * second[i] + carry;
      accumulator[j] = static_cast<u64>(sum);
      carry = static_cast<u64>(sum >> 64);
    }
    const U128 top = U128{accumulator[size]} + carry;
    accumulator[size] = static_cast<u64>(top);
    accumulator[size + 1] = static_cast<u64>(top >> 64);

    const u64 factor = accumulator[0] * negated_inverse;
    carry = static_cast<u64>((U128{accumulator[0]} + U128{factor} * modulus[0]) >> 64);
    for (size_t j = 1; j < size; ++j) {
      const U128 sum = U128{accumulator[j]} + U128{factor} * modulus[j] + carry;
      accumulator[j - 1] = static_cast<u64>(sum);
      carry = static_cast<u64>(sum >> 64);
    }
    const U128 high = U128{accumulator[size]} + carry;
    accumulator[size - 1] = static_cast<u64>(high);
    accumulator[size] = accumulator[size + 1] + static_cast<u64>(high >> 64);
  }
  const bool overflow = accumulator[size] != 0;
  accumulator.resize(size);
  if (overflow || CompareNumbers(accumulator, modulus) >= 0) {
    SubtractNumber(accumulator, modulus);
  }
  return accumulator;
}

constexpr u32 kRsaMinDigits = 2;

/**
 * Adds amount to value in place.
 *
 * @param value The first addend, receives the sum.
 * @param amount The second addend.
 * @return True when the sum carried out of the top quadword.
 */
bool AddNumber(Number& value, const Number& amount) {
  u64 carry = 0;
  for (size_t i = 0; i < value.size(); ++i) {
    const u64 sum = value[i] + amount[i] + carry;
    carry = (sum < value[i] || (sum == value[i] && carry)) ? 1 : 0;
    value[i] = sum;
  }
  return carry != 0;
}

Number ReduceNumber(const Number& value, const Number& modulus) {
  Number remainder(modulus.size(), 0);
  for (size_t bit = value.size() * 64; bit-- > 0;) {
    u64 carry = (value[bit / 64] >> (bit % 64)) & 1;
    for (u64& word : remainder) {
      const u64 next = word >> 63;
      word = (word << 1) | carry;
      carry = next;
    }
    if (carry || CompareNumbers(remainder, modulus) >= 0) {
      SubtractNumber(remainder, modulus);
    }
  }
  return remainder;
}

/** Modular arithmetic for an odd modulus in Montgomery form. */
class Montgomery {
 public:
  explicit Montgomery(Number modulus)
      : modulus_(std::move(modulus)), inverse_(ExCryptBnQwNeModInv(modulus_[0])) {
    Number radix_squared(modulus_.size() * 2 + 1, 0);
    radix_squared.back() = 1;
    radix_squared_ = ReduceNumber(radix_squared, modulus_);
  }

  Number Multiply(const Number& first, const Number& second) const {
    return MontgomeryMultiply(first, second, modulus_, inverse_);
  }

  Number Power(const Number& base, const Number& exponent) const {
    const Number base_form = Multiply(base, radix_squared_);
    Number one(modulus_.size(), 0);
    one[0] = 1;
    Number result = Multiply(one, radix_squared_);
    for (size_t bit = exponent.size() * 64; bit-- > 0;) {
      result = Multiply(result, result);
      if ((exponent[bit / 64] >> (bit % 64)) & 1) {
        result = Multiply(result, base_form);
      }
    }
    return Multiply(result, one);
  }

  Number MultiplyModulo(const Number& first, const Number& second) const {
    return Multiply(Multiply(first, second), radix_squared_);
  }

 private:
  Number modulus_;
  u64 inverse_;
  Number radix_squared_;
};

bool IsRsaSizeValid(const XECRYPT_RSA& rsa) {
  return rsa.size >= kRsaMinDigits && rsa.size <= kBignumMaxDigits;
}

}  // namespace

/**
 * Applies the RSA public key to qw_a.
 *
 * @param qw_a The input quadwords, least significant first.
 * @param qw_b Receives the result, left untouched on failure.
 * @param rsa The key, a header followed by the modulus.
 * @return 1 on success, 0 when the modulus size is not 2 to 64 quadwords, the modulus is even or
 * the input is not below the modulus.
 */
u32 XeCryptBnQwNeRsaPubCrypt_entry(MappedU64 qw_a, MappedU64 qw_b, GuestPtrT<XECRYPT_RSA> rsa) {
  if (!IsRsaSizeValid(*rsa)) {
    return 0;
  }
  const u32 digits = rsa->size;
  const Number modulus = LoadNumber(reinterpret_cast<const be_u64*>(&rsa[1]), digits);
  const Number input = LoadNumber(qw_a, digits);
  if (!(modulus[0] & 1) || CompareNumbers(input, modulus) >= 0) {
    return 0;
  }
  const Montgomery context(modulus);
  StoreNumber(context.Power(input, Number{u32{rsa->public_exponent}}), qw_b);
  return 1;
}

/**
 * Applies the RSA private key to qw_a through the Chinese remainder theorem. An input not below the
 * modulus still produces a result.
 *
 * @param qw_a The input quadwords, least significant first.
 * @param qw_b Receives the result.
 * @param rsa The key, a header then the modulus, p, q, dp, dq and qinv.
 * @return 1 on success, otherwise 0.
 */
u32 XeCryptBnQwNeRsaPrvCrypt_entry(MappedU64 qw_a, MappedU64 qw_b, GuestPtrT<XECRYPT_RSA> rsa) {
  if (!IsRsaSizeValid(*rsa) || rsa->size % 2 != 0) {
    return 0;
  }
  const u32 digits = rsa->size;
  const u32 half = digits / 2;
  const be_u64* fields = reinterpret_cast<const be_u64*>(&rsa[1]);
  const Number modulus = LoadNumber(fields, digits);
  const Number prime_p = LoadNumber(fields + digits, half);
  const Number prime_q = LoadNumber(fields + digits + half, half);
  const Number exponent_p = LoadNumber(fields + digits + static_cast<size_t>(half) * 2, half);
  const Number exponent_q = LoadNumber(fields + digits + static_cast<size_t>(half) * 3, half);
  const Number coefficient = LoadNumber(fields + digits + static_cast<size_t>(half) * 4, half);
  if (!(modulus[0] & 1) || !(prime_p[0] & 1) || !(prime_q[0] & 1)) {
    return 0;
  }
  const Number input = LoadNumber(qw_a, digits);
  const Montgomery context_n(modulus);
  const Montgomery context_p(prime_p);
  const Montgomery context_q(prime_q);

  const Number residue_p = context_p.Power(ReduceNumber(input, prime_p), exponent_p);
  Number residue_q = context_q.Power(ReduceNumber(input, prime_q), exponent_q);
  Number difference = residue_p;
  Number residue_q_in_p = ReduceNumber(residue_q, prime_p);
  if (SubtractNumber(difference, residue_q_in_p)) {
    AddNumber(difference, prime_p);
  }
  const Number factor = context_p.MultiplyModulo(difference, ReduceNumber(coefficient, prime_p));

  Number factor_wide = factor;
  factor_wide.resize(digits, 0);
  Number prime_q_wide = prime_q;
  prime_q_wide.resize(digits, 0);
  Number result = context_n.MultiplyModulo(factor_wide, prime_q_wide);
  residue_q.resize(digits, 0);
  AddNumber(result, residue_q);
  StoreNumber(result, qw_b);
  return 1;
}

namespace {

// The kernel's default Diffie-Hellman group (2015 kernel data 8005DDE8): the 768-bit Oakley
// group 1 prime of RFC 2409, as quadwords from the least significant, and generator 2.
constexpr u64 kOakleyGroup1[12] = {
    0xFFFFFFFFFFFFFFFFull, 0xF44C42E9A63A3620ull, 0xE485B576625E7EC6ull, 0x4FE1356D6D51C245ull,
    0x302B0A6DF25F1437ull, 0xEF9519B3CD3A431Bull, 0x514A08798E3404DDull, 0x020BBEA63B139B22ull,
    0x29024E088A67CC74ull, 0xC4C6628B80DC1CD1ull, 0xC90FDAA22168C234ull, 0xFFFFFFFFFFFFFFFFull};

Number LoadDwLe(std::span<const std::byte> bytes) {
  Number number(bytes.size() / 8, 0);
  for (size_t i = 0; i < number.size(); ++i)
    for (size_t b = 0; b < 8; ++b)
      number[i] |= u64{std::to_integer<u8>(bytes[i * 8 + b])} << (8 * b);
  return number;
}

}  // namespace

/**
 * Raises a base to an exponent modulo a Diffie-Hellman group prime (2015 kernel 80150A38).
 * Numbers are little-endian byte strings of the group's size.
 *
 * @param base The base, or null for the group's generator.
 * @param exponent The exponent.
 * @param output Receives the result.
 * @param group The group: a big-endian size in quadwords (12 or 16), four bytes of padding, the
 *     prime and the generator as quadword arrays; null for the default 768-bit Oakley group 1.
 * @return 1 on success, 0 for an unsupported group or a bad address.
 */
struct DhGroup {
  Number modulus;
  Number generator;
};

// Reads a Diffie-Hellman group (null for the default Oakley group 1); none for an unsupported
// size or a bad address.
std::optional<DhGroup> LoadDhGroup(u32 group) {
  DhGroup result{Number(std::begin(kOakleyGroup1), std::end(kOakleyGroup1)), Number(12, 0)};
  result.generator[0] = 2;
  if (!group) return result;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const auto size = memory.Load<be_u32>(group);
  if (!size) return std::nullopt;
  const u32 digits = *size;
  if (digits != 12 && digits != 16) return std::nullopt;
  auto fields = memory.GetReadOnlySpan(group + 8, digits * 16);
  if (!fields) return std::nullopt;
  result.modulus.assign(digits, 0);
  result.generator.assign(digits, 0);
  for (u32 i = 0; i < digits * 2; ++i) {
    u64 word = 0;
    for (u32 b = 0; b < 8; ++b) word = word << 8 | std::to_integer<u8>((*fields)[i * 8 + b]);
    (i < digits ? result.modulus[i] : result.generator[i - digits]) = word;
  }
  return result;
}

std::optional<Number> LoadDwLeValue(u32 address, size_t digits) {
  auto bytes = kernel::GetCurrent().GetGuestMemory().GetReadOnlySpan(address, digits * 8);
  if (!bytes) return std::nullopt;
  return LoadDwLe(*bytes);
}

/**
 * Whether a Diffie-Hellman public value is unusable (2015 kernel 80150AF8): anything but
 * 1 < value < prime - 1.
 *
 * @param value The value, little-endian, the group's size.
 * @param group The group, or null for the default 768-bit group.
 * @return 1 when the value is invalid or the group unsupported, otherwise 0.
 */
u32 XeCryptBnDwLeDhInvalBase_entry(u32 value, u32 group) {
  const auto dh = LoadDhGroup(group);
  if (!dh) return 1;
  const auto number = LoadDwLeValue(value, dh->modulus.size());
  if (!number) return 1;
  Number one(dh->modulus.size(), 0), limit = dh->modulus;
  one[0] = 1;
  SubtractNumber(limit, one);
  return CompareNumbers(*number, one) > 0 && CompareNumbers(*number, limit) < 0 ? 0 : 1;
}

/**
 * Whether a Diffie-Hellman value is the group's generator (2015 kernel 80150BC8).
 *
 * @return 1 when it is, 0 otherwise or for an unsupported group.
 */
u32 XeCryptBnDwLeDhEqualBase_entry(u32 value, u32 group) {
  const auto dh = LoadDhGroup(group);
  if (!dh) return 0;
  const auto number = LoadDwLeValue(value, dh->modulus.size());
  return number && CompareNumbers(*number, dh->generator) == 0 ? 1 : 0;
}

u32 XeCryptBnDwLeDhModExp_entry(u32 base, u32 exponent, u32 output, u32 group) {
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const auto dh = LoadDhGroup(group);
  if (!dh) return 0;
  const Number& modulus = dh->modulus;
  const Number& generator = dh->generator;
  const u32 digits = static_cast<u32>(modulus.size());
  if (!(modulus[0] & 1)) return 0;
  const u32 bytes = digits * 8;
  auto exponent_bytes = memory.GetReadOnlySpan(exponent, bytes);
  auto out = memory.GetWritableSpan(output, bytes);
  if (!exponent_bytes || !out) return 0;
  Number value = generator;
  if (base) {
    auto base_bytes = memory.GetReadOnlySpan(base, bytes);
    if (!base_bytes) return 0;
    value = LoadDwLe(*base_bytes);
  }
  const Montgomery context(modulus);
  const Number result = context.Power(ReduceNumber(value, modulus), LoadDwLe(*exponent_bytes));
  for (u32 i = 0; i < digits; ++i)
    for (u32 b = 0; b < 8; ++b)
      (*out)[i * 8 + b] = static_cast<std::byte>(result[i] >> (8 * b));
  return 1;
}

/**
 * Verifies a PKCS1 signature block against a hash.
 *
 * @param hash The 20 byte hash.
 * @param sig The signature block.
 * @param size The block size in bytes, 39 to 512.
 * @return 1 when the block is the PKCS1 block of the hash, otherwise 0.
 */
u32 XeCryptBnDwLePkcs1Verify_entry(MappedVoid hash, MappedVoid sig, u32 size) {
  return ExCryptBnDwLePkcs1Verify(hash.As<const u8*>(), sig.As<const u8*>(), size) ? 1 : 0;
}

struct XECRYPT_MD5_STATE {
  be_u32 count;
  be_u32 state[4];
  u8 buffer[64];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_MD5_STATE, 0x54);

/** HMAC-MD5 state in guest memory, the inner and the outer MD5 state. */
struct XECRYPT_HMACMD5_STATE {
  XECRYPT_MD5_STATE md5[2];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_HMACMD5_STATE, 0xA8);

constexpr u32 kMD5DigestSize = 16;

void ToHost(const XECRYPT_HMACMD5_STATE& title, EXCRYPT_HMACMD5_STATE& host) {
  ToHost(title.md5[0], host.Md5State[0]);
  ToHost(title.md5[1], host.Md5State[1]);
}

void ToGuest(const EXCRYPT_HMACMD5_STATE& host, XECRYPT_HMACMD5_STATE& title) {
  ToGuest(host.Md5State[0], title.md5[0]);
  ToGuest(host.Md5State[1], title.md5[1]);
}

/**
 * Pads and finishes an MD5 state.
 *
 * @return The 16 byte digest.
 */
std::array<u8, kMD5DigestSize> FinishMD5(EXCRYPT_MD5_STATE& state) {
  static constexpr std::array<u8, 64> kPadding = {0x80};
  const u64 bit_count = u64{state.count} * 8;
  const u32 padding_size = 1 + (119 - state.count % 64) % 64;
  ExCryptMd5Update(&state, kPadding.data(), padding_size);
  std::array<u8, 8> length;
  for (u32 i = 0; i < length.size(); ++i) {
    length[i] = static_cast<u8>(bit_count >> (8 * i));
  }
  ExCryptMd5Update(&state, length.data(), length.size());
  std::array<u8, kMD5DigestSize> digest;
  for (u32 i = 0; i < digest.size(); ++i) {
    digest[i] = static_cast<u8>(state.state[i / 4] >> (8 * (i % 4)));
  }
  return digest;
}

void FinishHmacMd5(EXCRYPT_HMACMD5_STATE& state, u8* output, u32 output_size) {
  const auto inner = FinishMD5(state.Md5State[0]);
  ExCryptMd5Update(&state.Md5State[1], inner.data(), inner.size());
  const auto digest = FinishMD5(state.Md5State[1]);
  std::copy_n(digest.begin(), std::min<size_t>(output_size, digest.size()), output);
}

void XeCryptMd5Init_entry(GuestPtrT<XECRYPT_MD5_STATE> md5_state) {
  EXCRYPT_MD5_STATE state{};
  ExCryptMd5Init(&state);
  ToGuest(state, *md5_state);
}

void XeCryptMd5Update_entry(GuestPtrT<XECRYPT_MD5_STATE> md5_state, MappedVoid input,
                            u32 input_size) {
  EXCRYPT_MD5_STATE state;
  ToHost(*md5_state, state);
  ExCryptMd5Update(&state, input.As<const u8*>(), input_size);
  ToGuest(state, *md5_state);
}

void XeCryptMd5Final_entry(GuestPtrT<XECRYPT_MD5_STATE> md5_state, MappedVoid out, u32 out_size) {
  EXCRYPT_MD5_STATE state;
  ToHost(*md5_state, state);
  const auto digest = FinishMD5(state);
  std::copy_n(digest.begin(), std::min<size_t>(out_size, digest.size()), out.As<u8*>());
  ToGuest(state, *md5_state);
}

void XeCryptMd5_entry(MappedVoid input_1, u32 input_1_size, MappedVoid input_2, u32 input_2_size,
                      MappedVoid input_3, u32 input_3_size, MappedVoid output, u32 output_size) {
  EXCRYPT_MD5_STATE state{};
  ExCryptMd5Init(&state);
  for (const auto& [input, size] :
       {std::pair{input_1, input_1_size}, std::pair{input_2, input_2_size},
        std::pair{input_3, input_3_size}}) {
    if (input) {
      ExCryptMd5Update(&state, input.As<const u8*>(), size);
    }
  }
  const auto digest = FinishMD5(state);
  std::copy_n(digest.begin(), std::min<size_t>(output_size, digest.size()), output.As<u8*>());
}

void XeCryptHmacMd5Init_entry(GuestPtrT<XECRYPT_HMACMD5_STATE> hmac_state, MappedVoid key,
                              u32 key_size) {
  EXCRYPT_HMACMD5_STATE state{};
  ExCryptHmacMd5Init(&state, key.As<const u8*>(), key_size);
  ToGuest(state, *hmac_state);
}

void XeCryptHmacMd5Update_entry(GuestPtrT<XECRYPT_HMACMD5_STATE> hmac_state, MappedVoid input,
                                u32 input_size) {
  EXCRYPT_HMACMD5_STATE state;
  ToHost(*hmac_state, state);
  ExCryptHmacMd5Update(&state, input.As<const u8*>(), input_size);
  ToGuest(state, *hmac_state);
}

void XeCryptHmacMd5Final_entry(GuestPtrT<XECRYPT_HMACMD5_STATE> hmac_state, MappedVoid out,
                               u32 out_size) {
  EXCRYPT_HMACMD5_STATE state;
  ToHost(*hmac_state, state);
  FinishHmacMd5(state, out.As<u8*>(), out_size);
  ToGuest(state, *hmac_state);
}

void XeCryptHmacMd5_entry(MappedVoid key, u32 key_size, MappedVoid inp_1, u32 inp_1_size,
                          MappedVoid inp_2, u32 inp_2_size, MappedVoid inp_3, u32 inp_3_size,
                          MappedVoid out, u32 out_size) {
  EXCRYPT_HMACMD5_STATE state{};
  ExCryptHmacMd5Init(&state, key.As<const u8*>(), key_size);
  for (const auto& [input, size] :
       {std::pair{inp_1, inp_1_size}, std::pair{inp_2, inp_2_size}, std::pair{inp_3, inp_3_size}}) {
    if (input) {
      ExCryptHmacMd5Update(&state, input.As<const u8*>(), size);
    }
  }
  FinishHmacMd5(state, out.As<u8*>(), out_size);
}

constexpr u32 kPkcs1MinSize = 39;
constexpr u32 kPkcs1MaxSize = 512;

/**
 * Writes a PKCS1 padded SHA1 hash in the little endian order of the bignum exports.
 *
 * @param hash The 20 byte SHA1 hash.
 * @param format 0 for the standard digest info, 1 for the short form, 2 for no digest info.
 * @param output_sig Receives the padded block.
 * @param output_sig_size The size of the block in bytes, 39 to 512. Anything else writes nothing.
 */
void XeCryptBnDwLePkcs1Format_entry(MappedVoid hash, u32 format, MappedVoid output_sig,
                                    u32 output_sig_size) {
  if (output_sig_size < kPkcs1MinSize || output_sig_size > kPkcs1MaxSize) {
    return;
  }
  ExCryptBnDwLePkcs1Format(hash.As<const u8*>(), format, output_sig.As<u8*>(), output_sig_size);
}

/**
 * Builds the 256 byte masked signature block of a 20 byte SHA1 hash and a 10 byte salt.
 *
 * @param sig Receives the block.
 * @param hash The 20 byte SHA1 hash.
 * @param salt The 10 byte salt.
 */
void XeCryptBnQwBeSigFormat_entry(MappedVoid sig, MappedVoid hash, MappedVoid salt) {
  ExCryptBnQwBeSigFormat(sig.As<EXCRYPT_SIG*>(), hash.As<const u8*>(), salt.As<const u8*>());
}

constexpr u32 kSigDigits = 0x20;

/**
 * Prepares the formatted block of a SHA1 hash and a 10 byte salt for signing (retail 801117A0).
 * Verification raises the signature with Montgomery products alone, which divides by the radix
 * R = 2^2048 once per product, so the block is multiplied by R^(e-1) here. The caller then applies
 * the private key (XeCryptBnQwNeRsaPrvCrypt); this routine does not.
 *
 * @param sig Receives the 256 byte block to sign.
 * @param hash The 20 byte SHA1 hash.
 * @param salt The 10 byte salt.
 * @param rsa The key, a header followed by the modulus.
 * @return 1 on success, 0 when the key is not 32 quadwords with an exponent of 3 or 65537 or the
 * block is not below the modulus.
 */
u32 XeCryptBnQwBeSigCreate_entry(MappedVoid sig, MappedVoid hash, MappedVoid salt,
                                 GuestPtrT<XECRYPT_RSA> rsa) {
  const u32 exponent = rsa->public_exponent;
  if (rsa->size != kSigDigits || (exponent != 3 && exponent != 0x10001)) {
    return 0;
  }
  EXCRYPT_SIG formatted;
  ExCryptBnQwBeSigFormat(&formatted, hash.As<const u8*>(), salt.As<const u8*>());
  std::array<be_u64, kSigDigits> words{};
  std::memcpy(words.data(), &formatted, sizeof(words));
  const Number block = LoadNumber(words.data(), kSigDigits);
  const Number modulus = LoadNumber(reinterpret_cast<const be_u64*>(&rsa[1]), kSigDigits);
  if (!(modulus[0] & 1) || CompareNumbers(block, modulus) >= 0) {
    return 0;
  }
  const Montgomery context(modulus);
  Number two(kSigDigits, 0);
  two[0] = 2;
  const Number radix_power{u64{exponent - 1} << 11};
  StoreNumber(context.MultiplyModulo(context.Power(two, radix_power), block),
              sig.As<be_u64*>());
  return 1;
}

/**
 * Verifies a signature against the formatted block of a SHA1 hash and a 10 byte salt.
 *
 * @param sig The 256 byte signature.
 * @param hash The 20 byte SHA1 hash.
 * @param salt The 10 byte salt.
 * @param rsa The public key, a header followed by the modulus.
 * @return 1 when the signature matches, 0 when the key is not 32 quadwords with an exponent of 3
 * or 65537, the public operation fails or the blocks differ.
 */
// The check itself on host bytes: a 256-byte signature, 20-byte hash, 10-byte salt and a key
// (header and 32-quadword modulus).
bool BnQwBeSigVerify(const u8* sig, const u8* hash, const u8* salt, const u8* key) {
  // This Xbox signature format is not ordinary RSA or PKCS1. The public
  // signature is already in the Montgomery representation expected by
  // the original repeated-square/multiply verification procedure.
  XECRYPT_RSA header{};
  std::memcpy(&header,key,sizeof(header));
  const u32 exponent=header.public_exponent;
  if (header.size!=kSigDigits || (exponent!=3 && exponent!=0x10001)) return false;
  std::array<be_u64,kSigDigits> key_words{},sig_words{},recovered{};
  std::memcpy(key_words.data(),key+sizeof(header),256);
  std::memcpy(sig_words.data(),sig,256);
  const Number modulus=LoadNumber(key_words.data(),kSigDigits);
  const Number input=LoadNumber(sig_words.data(),kSigDigits);
  if (!(modulus[0]&1) || !(modulus.back()>>63) || CompareNumbers(input,modulus)>=0)
    return false;
  const Montgomery context(modulus);
  Number value=input;
  // For e=2^k+1: k squarings followed by multiplication by the
  // original encoded signature. Do not convert into or out of this
  // representation as the ordinary RSA Power() helper does.
  for (u32 bits=exponent>>1;bits;bits>>=1)
    value=context.Multiply(value,value);
  value=context.Multiply(value,input);
  StoreNumber(value,recovered.data());
  EXCRYPT_SIG expected;
  ExCryptBnQwBeSigFormat(&expected,hash,salt);
  return std::memcmp(recovered.data(),&expected,sizeof(expected))==0;
}

u32 XeCryptBnQwBeSigVerify_entry(u32 sig_address, u32 hash_address, u32 salt_address,
                                 u32 key_address) {
  auto& memory=::rex::kernel::GetCurrent().GetGuestMemory();
  if (!sig_address || !hash_address || !salt_address || !key_address) return 0;
  const auto sig=memory.GetReadOnlySpan(sig_address,256);
  const auto hash=memory.GetReadOnlySpan(hash_address,20);
  const auto salt=memory.GetReadOnlySpan(salt_address,10);
  const auto key=memory.GetReadOnlySpan(key_address,272);
  if (!sig || !hash || !salt || !key) return 0;
  return BnQwBeSigVerify(reinterpret_cast<const u8*>(sig->data()),
                         reinterpret_cast<const u8*>(hash->data()),
                         reinterpret_cast<const u8*>(salt->data()),
                         reinterpret_cast<const u8*>(key->data()))
             ? 1
             : 0;
}

namespace {

// The system's entropy source; false when it fails.
bool FillSystemEntropy(u8* output, size_t size) {
  size_t remaining = size;
  while (remaining) {
    const size_t chunk = std::min(remaining, size_t{256 * 1024});
#if REX_PLATFORM_WIN32
    if (BCryptGenRandom(nullptr, output, static_cast<ULONG>(chunk),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
      return false;
    }
    const size_t done = chunk;
#elif REX_PLATFORM_LINUX
    // A large request may be interrupted or only partially completed.
    // Retry EINTR and continue from the actual number of bytes written.
    ssize_t count;
    do { count = getrandom(output, chunk, 0); } while (count < 0 && errno == EINTR);
    if (count <= 0 || static_cast<size_t>(count) > chunk) {
      return false;
    }
    const size_t done = static_cast<size_t>(count);
#elif REX_PLATFORM_MAC
    arc4random_buf(output, chunk);
    const size_t done = chunk;
#else
#error No approved system entropy provider
#endif
    output += done;
    remaining -= done;
  }
  return true;
}

}  // namespace

void XeCryptRandom_entry(u32 address, u32 buf_size) {
  // Original export is void: zero bytes is a no-op. Never report fake
  // entropy, silently truncate a request, or substitute deterministic data.
  if (!buf_size) return;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  auto bytes = memory.GetWritableSpan(address, buf_size);
  if (!address || !bytes) {
    REXKRNL_ERROR("XeCryptRandom: invalid guest output extent");
    std::abort();
  }
  if (!FillSystemEntropy(reinterpret_cast<u8*>(bytes->data()), bytes->size())) {
    REXKRNL_ERROR("XeCryptRandom: system entropy failure");
    std::abort();
  }
  if (std::getenv("X360_METRO_GUIDE_TRACE")) {
    static std::atomic<unsigned> samples{0};
    const auto count = samples.fetch_add(1, std::memory_order_relaxed) + 1;
    if (count <= 8 || (count & (count - 1)) == 0)
      REXKRNL_INFO("METRO_ENTROPY successful_requests={} bytes={}", count, buf_size);
  }
}

/** DES state in guest memory, 16 round keys of 8 bytes each. */
struct XECRYPT_DES_STATE {
  u8 keytab[16][8];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_DES_STATE, 0x80);

struct XECRYPT_DES3_STATE {
  XECRYPT_DES_STATE des_state[3];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_DES3_STATE, 0x180);

/** AES 128 state in guest memory, the encryption and the decryption key schedules. */
struct XECRYPT_AES_STATE {
  u8 keytabenc[11][4][4];
  u8 keytabdec[11][4][4];
};
REX_STATIC_ASSERT_SIZE(XECRYPT_AES_STATE, 0x160);

/** AES key schedule in guest memory, the words of EXCRYPT_AES_SCHEDULE in big endian. */
struct AESSchedule {
  be_u32 words[sizeof(EXCRYPT_AES_SCHEDULE) / sizeof(u32)];
};
REX_STATIC_ASSERT_SIZE(AESSchedule, 0x1D4);

/** Maps each title round key bit to its ExCrypt round key bit, -1 where the title bit stays 0. */
constexpr std::array<i8, 64> kDESRoundKeyBits = {
    -1, -1, 11, 10, 9,  8,  7,  6,  -1, -1, 23, 22, 21, 20, 19, 18, -1, -1, 35, 34, 33, 32,
    31, 30, -1, -1, 47, 46, 45, 44, 43, 42, 15, 14, 13, 12, -1, -1, 5,  4,  27, 26, 25, 24,
    -1, -1, 17, 16, 39, 38, 37, 36, -1, -1, 29, 28, 3,  2,  1,  0,  -1, -1, 41, 40,
};

void ToHost(const XECRYPT_DES_STATE& title, EXCRYPT_DES_STATE& host) {
  for (u32 round = 0; round < 16; ++round) {
    u64 key = 0;
    for (u32 bit = 0; bit < 64; ++bit) {
      if (kDESRoundKeyBits[bit] >= 0 && (title.keytab[round][bit / 8] >> (bit % 8)) & 1) {
        key |= u64{1} << kDESRoundKeyBits[bit];
      }
    }
    host.keytab[round] = key;
  }
}

void ToGuest(const EXCRYPT_DES_STATE& host, XECRYPT_DES_STATE& title) {
  for (u32 round = 0; round < 16; ++round) {
    for (u32 byte = 0; byte < 8; ++byte) {
      u8 value = 0;
      for (u32 bit = 0; bit < 8; ++bit) {
        const i8 source = kDESRoundKeyBits[byte * 8 + bit];
        if (source >= 0 && (host.keytab[round] >> source) & 1) {
          value |= static_cast<u8>(1 << bit);
        }
      }
      title.keytab[round][byte] = value;
    }
  }
}

void ToHost(const XECRYPT_DES3_STATE& title, EXCRYPT_DES3_STATE& host) {
  for (u32 i = 0; i < 3; ++i) {
    ToHost(title.des_state[i], host.des_state[i]);
  }
}

void ToGuest(const EXCRYPT_DES3_STATE& host, XECRYPT_DES3_STATE& title) {
  for (u32 i = 0; i < 3; ++i) {
    ToGuest(host.des_state[i], title.des_state[i]);
  }
}

void ToHost(const XECRYPT_AES_STATE& title, EXCRYPT_AES_STATE& host) {
  ExCryptAesKey(&host, &title.keytabenc[0][0][0]);
}

void ToHost(const AESSchedule& title, EXCRYPT_AES_SCHEDULE& host) {
  std::array<u32, std::size(title.words)> words;
  std::transform(std::begin(title.words), std::end(title.words), words.begin(),
                 [](const be_u32& word) { return static_cast<u32>(word); });
  std::memcpy(&host, words.data(), sizeof(host));
}

void ToGuest(const EXCRYPT_AES_SCHEDULE& host, AESSchedule& title) {
  std::array<u32, std::size(title.words)> words;
  std::memcpy(words.data(), &host, sizeof(host));
  std::copy(words.begin(), words.end(), std::begin(title.words));
}

/**
 * Fills the encryption and decryption key schedules of a guest AES state.
 *
 * @param key The 16 byte key.
 * @param title Receives the schedules.
 */
void FillAESState(const u8* key, XECRYPT_AES_STATE& title) {
  u32 encryption[RKLENGTH(128)];
  u32 decryption[RKLENGTH(128)];
  rijndaelSetupEncrypt(encryption, key, 128);
  std::copy(std::begin(encryption), std::end(encryption), decryption);
  rijndaelSetupDecrypt(decryption, key, 128);
  for (u32 round = 0; round < 11; ++round) {
    for (u32 column = 0; column < 4; ++column) {
      for (u32 row = 0; row < 4; ++row) {
        const u32 shift = 24 - 8 * row;
        title.keytabenc[round][column][row] =
            static_cast<u8>(encryption[round * 4 + column] >> shift);
        title.keytabdec[round][column][row] =
            static_cast<u8>(decryption[(10 - round) * 4 + column] >> shift);
      }
    }
  }
}

/**
 * Sets bit 0 of each byte so its parity is odd.
 *
 * @param out_ptr Receives the adjusted bytes.
 */
void XeCryptDesParity_entry(MappedVoid inp, u32 inp_size, MappedVoid out_ptr) {
  std::vector<u8> key(inp.As<const u8*>(), inp.As<const u8*>() + inp_size);
  std::ranges::transform(key, key.begin(), [](u8 byte) { return static_cast<u8>(byte & 0xFE); });
  ExCryptDesParity(key.data(), inp_size, out_ptr.As<u8*>());
}

void XeCryptDesKey_entry(GuestPtrT<XECRYPT_DES_STATE> state_ptr, MappedU64 key) {
  const u64 key_block = *key;
  EXCRYPT_DES_STATE state;
  ExCryptDesKey(&state, reinterpret_cast<const u8*>(&key_block));
  ToGuest(state, *state_ptr);
}

void XeCryptDesEcb_entry(GuestPtrT<XECRYPT_DES_STATE> state_ptr, MappedU64 inp, MappedU64 out,
                         u32 encrypt) {
  EXCRYPT_DES_STATE state;
  ToHost(*state_ptr, state);
  const u64 block = *inp;
  u64 result = 0;
  ExCryptDesEcb(&state, reinterpret_cast<const u8*>(&block), reinterpret_cast<u8*>(&result),
                static_cast<u8>(encrypt != 0));
  *out = result;
}

void XeCryptDesCbc_entry(GuestPtrT<XECRYPT_DES_STATE> state_ptr, MappedU64 inp, u32 inp_size,
                         MappedU64 out, MappedU64 feed, u32 encrypt) {
  REX_ASSERT(inp_size % 8 == 0);

  EXCRYPT_DES_STATE state;
  ToHost(*state_ptr, state);
  const u32 blocks = inp_size / 8;
  std::vector<u64> input(blocks);
  std::vector<u64> output(blocks);
  for (u32 i = 0; i < blocks; ++i) {
    input[i] = inp[i];
  }
  u64 last_block = *feed;
  ExCryptDesCbc(&state, reinterpret_cast<const u8*>(input.data()), blocks * 8,
                reinterpret_cast<u8*>(output.data()), reinterpret_cast<u8*>(&last_block),
                static_cast<u8>(encrypt != 0));
  for (u32 i = 0; i < blocks; ++i) {
    out[i] = output[i];
  }
  *feed = last_block;
}

void XeCryptDes3Key_entry(GuestPtrT<XECRYPT_DES3_STATE> state_ptr, MappedU64 key) {
  const u64 keys[3] = {key[0], key[1], key[2]};
  EXCRYPT_DES3_STATE state;
  ExCryptDes3Key(&state, keys);
  ToGuest(state, *state_ptr);
}

void XeCryptDes3Ecb_entry(GuestPtrT<XECRYPT_DES3_STATE> state_ptr, MappedU64 inp, MappedU64 out,
                          u32 encrypt) {
  EXCRYPT_DES3_STATE state;
  ToHost(*state_ptr, state);
  const u64 block = *inp;
  u64 result = 0;
  ExCryptDes3Ecb(&state, reinterpret_cast<const u8*>(&block), reinterpret_cast<u8*>(&result),
                 static_cast<u8>(encrypt != 0));
  *out = result;
}

void XeCryptDes3Cbc_entry(GuestPtrT<XECRYPT_DES3_STATE> state_ptr, MappedU64 inp, u32 inp_size,
                          MappedU64 out, MappedU64 feed, u32 encrypt) {
  REX_ASSERT(inp_size % 8 == 0);

  EXCRYPT_DES3_STATE state;
  ToHost(*state_ptr, state);
  const u32 blocks = inp_size / 8;
  std::vector<u64> input(blocks);
  std::vector<u64> output(blocks);
  for (u32 i = 0; i < blocks; ++i) {
    input[i] = inp[i];
  }
  u64 last_block = *feed;
  ExCryptDes3Cbc(&state, reinterpret_cast<const u8*>(input.data()), blocks * 8,
                 reinterpret_cast<u8*>(output.data()), reinterpret_cast<u8*>(&last_block),
                 static_cast<u8>(encrypt != 0));
  for (u32 i = 0; i < blocks; ++i) {
    out[i] = output[i];
  }
  *feed = last_block;
}

/**
 * Expands a 16 byte AES 128 key into the encryption and decryption key schedules.
 *
 * @param state_ptr Receives the schedules.
 * @param key The 16 byte key.
 */
void XeCryptAesKey_entry(GuestPtrT<XECRYPT_AES_STATE> state_ptr, MappedVoid key) {
  FillAESState(key.As<const u8*>(), *state_ptr);
}

void XeCryptAesEcb_entry(GuestPtrT<XECRYPT_AES_STATE> state_ptr, MappedVoid inp_ptr,
                         MappedVoid out_ptr, u32 encrypt) {
  alignas(16) EXCRYPT_AES_STATE state;
  ToHost(*state_ptr, state);
  ExCryptAesEcb(&state, inp_ptr.As<const u8*>(), out_ptr.As<u8*>(), static_cast<u8>(encrypt != 0));
}

void XeCryptAesCbc_entry(GuestPtrT<XECRYPT_AES_STATE> state_ptr, MappedVoid inp_ptr, u32 inp_size,
                         MappedVoid out_ptr, MappedVoid feed_ptr, u32 encrypt) {
  alignas(16) EXCRYPT_AES_STATE state;
  ToHost(*state_ptr, state);
  ExCryptAesCbc(&state, inp_ptr.As<const u8*>(), inp_size, out_ptr.As<u8*>(), feed_ptr.As<u8*>(),
                static_cast<u8>(encrypt != 0));
}

/**
 * Builds an AES key schedule, leaving it untouched for a key size other than 16, 24 or 32 bytes.
 *
 * @param key_size The key size in bytes.
 * @param schedule_ptr Receives the schedule.
 */
void XeCryptAesCreateKeySchedule_entry(MappedVoid key, u32 key_size,
                                       GuestPtrT<AESSchedule> schedule_ptr) {
  if (key_size != 0x10 && key_size != 0x18 && key_size != 0x20) {
    return;
  }
  alignas(16) EXCRYPT_AES_SCHEDULE schedule;
  ToHost(*schedule_ptr, schedule);
  std::array<u32, sizeof(schedule.keytab) / sizeof(u32)> words;
  std::memcpy(words.data(), schedule.keytab, sizeof(schedule.keytab));
  const u32 num_rounds = (key_size >> 2) + 5;
  const int key_bits = static_cast<int>(key_size * 8);
  u32* decryption = words.data() + (static_cast<size_t>(num_rounds) + 1) * 4;
  rijndaelSetupEncrypt(words.data(), key.As<const u8*>(), key_bits);
  std::memmove(decryption, words.data(), (static_cast<size_t>(num_rounds) + 2) * 0x10);
  rijndaelSetupDecrypt(decryption, key.As<const u8*>(), key_bits);
  std::memcpy(schedule.keytab, words.data(), sizeof(schedule.keytab));
  schedule.num_rounds = num_rounds;
  ToGuest(schedule, *schedule_ptr);
}

void XeCryptAesEncryptOne_entry(GuestPtrT<AESSchedule> schedule_ptr, MappedVoid inp_ptr,
                                MappedVoid out_ptr) {
  alignas(16) EXCRYPT_AES_SCHEDULE schedule;
  ToHost(*schedule_ptr, schedule);
  ExCryptAesEncryptOne(&schedule, inp_ptr.As<const u8*>(), out_ptr.As<u8*>());
}

void XeCryptAesDecryptOne_entry(GuestPtrT<AESSchedule> schedule_ptr, MappedVoid inp_ptr,
                                MappedVoid out_ptr) {
  alignas(16) EXCRYPT_AES_SCHEDULE schedule;
  ToHost(*schedule_ptr, schedule);
  ExCryptAesDecryptOne(&schedule, inp_ptr.As<const u8*>(), out_ptr.As<u8*>());
}

void XeCryptAesCbcEncrypt_entry(GuestPtrT<AESSchedule> schedule_ptr, MappedVoid inp_ptr,
                                u32 inp_size, MappedVoid out_ptr, MappedVoid feed_ptr) {
  alignas(16) EXCRYPT_AES_SCHEDULE schedule;
  ToHost(*schedule_ptr, schedule);
  ExCryptAesCbcEncrypt(&schedule, inp_ptr.As<const u8*>(), inp_size, out_ptr.As<u8*>(),
                       feed_ptr.As<u8*>());
}

void XeCryptAesCbcDecrypt_entry(GuestPtrT<AESSchedule> schedule_ptr, MappedVoid inp_ptr,
                                u32 inp_size, MappedVoid out_ptr, MappedVoid feed_ptr) {
  alignas(16) EXCRYPT_AES_SCHEDULE schedule;
  ToHost(*schedule_ptr, schedule);
  ExCryptAesCbcDecrypt(&schedule, inp_ptr.As<const u8*>(), inp_size, out_ptr.As<u8*>(),
                       feed_ptr.As<u8*>());
}

/**
 * Returns a pointer into the elliptic curve table for a curve ID. It returns 0 for a valid ID, 4
 * for an ID past the table, and 1 when out_ptr is null.
 *
 * @param curve_id Range 0 to 14.
 * @param out_ptr Receives the table pointer, or 0 for an ID past the table.
 */
u32 XeCryptEccGetCurveParameters_entry(u32 curve_id, GuestPtrT<be_u32> out_ptr) {
  if (!out_ptr) {
    return 1;
  }
  constexpr u32 kCurveCount = 15;
  if (curve_id >= kCurveCount) {
    *out_ptr = 0;
    return 4;
  }
  *out_ptr = kernel::GetCurrentState().GetKernelGlobals() +
             static_cast<u32>(offsetof(kernel::KernelGuestGlobals, ecc_curves)) + 4 * curve_id;
  return 0;
}

void XeCryptBnDw_Zero_entry(MappedVoid data, u32 dwords) {
  ExCryptBnDw_Zero(data.As<u32*>(), dwords);
}

void XeCryptBnDw_Copy_entry(MappedVoid source, MappedVoid dest, u32 dwords) {
  ExCryptBnDw_Copy(source.As<const u32*>(), dest.As<u32*>(), dwords);
}

void XeCryptBnDw_SwapLeBe_entry(MappedVoid source, MappedVoid dest, u32 dwords) {
  ExCryptBnDw_SwapLeBe(source.As<const u32*>(), dest.As<u32*>(), dwords);
}

void XeCryptBnQw_Zero_entry(MappedVoid data, u32 qwords) {
  ExCryptBnQw_Zero(data.As<u64*>(), qwords);
}

void XeCryptBnQw_Copy_entry(MappedVoid source, MappedVoid dest, u32 qwords) {
  ExCryptBnQw_Copy(source.As<const u64*>(), dest.As<u64*>(), qwords);
}

void XeCryptBnQw_SwapLeBe_entry(MappedVoid source, MappedVoid dest, u32 qwords) {
  ExCryptBnQw_SwapLeBe(source.As<const u64*>(), dest.As<u64*>(), qwords);
}

void XeCryptBnQw_SwapDwQw_entry(MappedVoid source, MappedVoid dest, u32 qwords) {
  ExCryptBnQw_SwapDwQw(source.As<const u64*>(), dest.As<u64*>(), qwords);
}

/**
 * Compares two numbers of num_qwords quadwords.
 *
 * @param num_qwords The number of quadwords in each.
 * @return 1 when input1 is greater, -1 when it is less, otherwise 0.
 */
i32 XeCryptBnQwNeCompare_entry(MappedU64 input1, MappedU64 input2, u32 num_qwords) {
  return CompareNumbers(LoadNumber(input1, num_qwords), LoadNumber(input2, num_qwords));
}

/**
 * Computes A * B * R^-1 modulo the odd modulus, with R = 2^(64 * modulus_size).
 *
 * @param input_a The first factor.
 * @param input_b The second factor.
 * @param output_c Receives the product.
 * @param inverse The inverse of the low modulus quadword modulo 2^64.
 * @param modulus The odd modulus.
 * @param modulus_size The modulus size in quadwords, 1 to 64.
 */
void XeCryptBnQwNeModMul_entry(MappedU64 input_a, MappedU64 input_b, MappedU64 output_c,
                               u64 inverse, MappedU64 modulus, u32 modulus_size) {
  if (modulus_size == 0 || modulus_size > kBignumMaxDigits) {
    return;
  }
  StoreNumber(
      MontgomeryMultiply(LoadNumber(input_a, modulus_size), LoadNumber(input_b, modulus_size),
                         LoadNumber(modulus, modulus_size), inverse),
      output_c);
}

u64 XeCryptBnQwNeModInv_entry(u64 input) {
  return ExCryptBnQwNeModInv(input);
}

void XeCryptParveEcb_entry(MappedVoid key, MappedVoid sbox, MappedVoid input, MappedVoid output) {
  ExCryptParveEcb(key.As<const u8*>(), sbox.As<const u8*>(), input.As<const u8*>(),
                  output.As<u8*>());
}

void XeCryptParveCbcMac_entry(MappedVoid key, MappedVoid sbox, MappedVoid iv, MappedVoid input,
                              u32 input_size, MappedVoid output) {
  ExCryptParveCbcMac(key.As<const u8*>(), sbox.As<const u8*>(), iv.As<const u8*>(),
                     input.As<const u8*>(), input_size, output.As<u8*>());
}

void XeCryptChainAndSumMac_entry(MappedU32 cd, MappedU32 ab, MappedU32 input, u32 input_dwords,
                                 MappedU32 output) {
  const u32 cd_words[2] = {cd[0], cd[1]};
  const u32 ab_words[2] = {ab[0], ab[1]};
  std::vector<u32> words(input_dwords);
  for (u32 i = 0; i < input_dwords; ++i) {
    words[i] = input[i];
  }
  u32 result[2];
  ExCryptChainAndSumMac(cd_words, ab_words, words.data(), input_dwords, result);
  output[0] = result[0];
  output[1] = result[1];
}

void XeCryptRotSumSha_entry(MappedVoid input_1, u32 input_1_size, MappedVoid input_2,
                            u32 input_2_size, MappedVoid output, u32 output_size) {
  ExCryptRotSumSha(input_1.As<const u8*>(), input_1_size, input_2.As<const u8*>(), input_2_size,
                   output.As<u8*>(), output_size);
}

void XeCryptHmacShaInit_entry(GuestPtrT<XECRYPT_HMACSHA_STATE> hmac_state, MappedVoid key,
                              u32 key_size) {
  EXCRYPT_HMACSHA_STATE state{};
  ExCryptHmacShaInit(&state, key.As<const u8*>(), key_size);
  ToGuest(state, *hmac_state);
}

void XeCryptHmacShaUpdate_entry(GuestPtrT<XECRYPT_HMACSHA_STATE> hmac_state, MappedVoid input,
                                u32 input_size) {
  EXCRYPT_HMACSHA_STATE state;
  ToHost(*hmac_state, state);
  ExCryptHmacShaUpdate(&state, input.As<const u8*>(), input_size);
  ToGuest(state, *hmac_state);
}

void XeCryptHmacShaFinal_entry(GuestPtrT<XECRYPT_HMACSHA_STATE> hmac_state, MappedVoid out,
                               u32 out_size) {
  EXCRYPT_HMACSHA_STATE state;
  ToHost(*hmac_state, state);
  ExCryptHmacShaFinal(&state, out.As<u8*>(), out_size);
  ToGuest(state, *hmac_state);
}

void XeCryptHmacSha_entry(MappedVoid key, u32 key_size, MappedVoid inp_1, u32 inp_1_size,
                          MappedVoid inp_2, u32 inp_2_size, MappedVoid inp_3, u32 inp_3_size,
                          MappedVoid out, u32 out_size) {
  ExCryptHmacSha(key.As<const u8*>(), key_size, inp_1.As<const u8*>(), inp_1_size,
                 inp_2.As<const u8*>(), inp_2_size, inp_3.As<const u8*>(), inp_3_size,
                 out.As<u8*>(), out_size);
}

/**
 * Checks the first compare_size bytes (at most 20) of an HMAC SHA digest.
 *
 * @param key_size The key size in bytes.
 * @param inp_1 The first input.
 * @param inp_1_size The first input size in bytes.
 * @param inp_2 The second input.
 * @param inp_2_size The second input size in bytes.
 * @param inp_3 The third input.
 * @param inp_3_size The third input size in bytes.
 * @param compare The digest to compare against.
 * @param compare_size The number of bytes to compare.
 * @return 1 when the bytes match, otherwise 0.
 */
u32 XeCryptHmacShaVerify_entry(MappedVoid key, u32 key_size, MappedVoid inp_1, u32 inp_1_size,
                               MappedVoid inp_2, u32 inp_2_size, MappedVoid inp_3, u32 inp_3_size,
                               MappedVoid compare, u32 compare_size) {
  return ExCryptHmacShaVerify(key.As<const u8*>(), key_size, inp_1.As<const u8*>(), inp_1_size,
                              inp_2.As<const u8*>(), inp_2_size, inp_3.As<const u8*>(), inp_3_size,
                              compare.As<const u8*>(), compare_size)
             ? 1
             : 0;
}

/** Retail key 0x19. */
static const u8 kKey19[] = {0xE1, 0xBC, 0x15, 0x9C, 0x73, 0xB1, 0xEA, 0xE9,
                            0xAB, 0x31, 0x70, 0xF3, 0xAD, 0x47, 0xEB, 0xF3};

// Key vault key 0x17 is the console's own 16-byte secret: XNet keeps the machine account sealed
// with it (HMAC-SHA keyed by 0x17, then RC4) and XeKeysObfuscate binds data to the console with
// it. The hosted console has no key vault, so it keeps its own secret in <user root>/console_key,
// generated from system entropy the first time, as the console ID is.
std::optional<std::array<u8, 16>> HostConsoleKey() {
  auto& state = kernel::GetCurrentState();
  std::lock_guard lock(state.console_key_mutex);
  auto& cached = state.console_key;
  if (cached) return cached;
  const std::filesystem::path file = REX_PATHS().user_root.Get() / "console_key";
  if (std::ifstream in(file); in) {
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.pop_back();
    std::array<u8, 16> key{};
    bool valid = text.size() == 32;
    for (size_t i = 0; valid && i < 32; ++i) {
      const char c = text[i];
      const int digit = c >= '0' && c <= '9' ? c - '0'
                        : c >= 'A' && c <= 'F' ? c - 'A' + 10
                        : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
      if (digit < 0) valid = false;
      else key[i / 2] = static_cast<u8>(key[i / 2] << 4 | digit);
    }
    if (!valid) {
      REXKRNL_ERROR("{} does not hold 32 hex digits", file.string());
      return std::nullopt;
    }
    cached = key;
    return cached;
  }
  std::array<u8, 16> key{};
  if (!FillSystemEntropy(key.data(), key.size())) {
    REXKRNL_ERROR("console key: system entropy failure");
    return std::nullopt;
  }
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  std::ofstream out(file, std::ios::trunc);
  for (u8 byte : key) out << std::format("{:02X}", byte);
  out << '\n';
  if (!out.flush()) {
    REXKRNL_ERROR("console key could not be kept in {}", file.string());
    return std::nullopt;
  }
  REXKRNL_INFO("generated the console key in {}", file.string());
  cached = key;
  return cached;
}

u32 XeKeysHmacSha_entry(u32 key_num, MappedVoid inp_1, u32 inp_1_size, MappedVoid inp_2,
                        u32 inp_2_size, MappedVoid inp_3, u32 inp_3_size, MappedVoid out,
                        u32 out_size) {
  const u8* key = nullptr;
  std::optional<std::array<u8, 16>> console_key;
  if (key_num == 0x19) {
    key = kKey19;
  } else if (key_num == 0x17) {
    console_key = HostConsoleKey();
    if (console_key) key = console_key->data();
  }

  if (key) {
    XeCryptHmacSha_entry(MappedVoid::FromHost(const_cast<u8*>(key)), 0x10, inp_1, inp_1_size, inp_2,
                         inp_2_size, inp_3, inp_3_size, out, out_size);

    return X_STATUS_SUCCESS;
  }

  return X_STATUS_UNSUCCESSFUL;
}

namespace {

// The key XeKeysObfuscate uses: key vault key 0x19 when roaming (the same on every retail
// console), 0x17 otherwise (this console's own key).
std::optional<std::array<u8, 16>> ObfuscationKey(u32 roaming) {
  if (!roaming) return HostConsoleKey();
  std::array<u8, 16> key{};
  std::memcpy(key.data(), kKey19, key.size());
  return key;
}

}  // namespace

/**
 * Retail 80109628. Output: a 16-byte truncated HMAC-SHA1 of confounder and data, an 8-byte random
 * confounder, then the data; the confounder and data are RC4 encrypted with the truncated
 * HMAC-SHA1 of that hash.
 */
u32 XeKeysObfuscate_entry(u32 roaming, u32 input, u32 input_size, u32 output, u32 output_size) {
  const auto key_bytes = ObfuscationKey(roaming);
  if (!key_bytes) return X_STATUS_UNSUCCESSFUL;
  const u8* key = key_bytes->data();
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const u64 total = u64{input_size} + 0x18;
  auto in = memory.GetReadOnlySpan(input, input_size);
  auto out = memory.GetWritableSpan(output, static_cast<u32>(total));
  auto size = memory.GetWritableSpan(output_size, sizeof(be_u32));
  if (total > 0xFFFFFFFFull || !in || !out || !size) return X_STATUS_ACCESS_VIOLATION;
  auto* bytes = reinterpret_cast<u8*>(out->data());
  std::memmove(bytes + 0x18, in->data(), input_size);
  (void)memory.Store(output_size, be_u32{static_cast<u32>(total)});
  if (!FillSystemEntropy(bytes + 0x10, 8)) return X_STATUS_UNSUCCESSFUL;
  ExCryptHmacSha(key, 0x10, bytes + 0x10, static_cast<u32>(total - 0x10), nullptr, 0, nullptr, 0,
                 bytes, 0x10);
  u8 rc4_key[0x10];
  ExCryptHmacSha(key, 0x10, bytes, 0x10, nullptr, 0, nullptr, 0, rc4_key, sizeof(rc4_key));
  ExCryptRc4(rc4_key, sizeof(rc4_key), bytes + 0x10, static_cast<u32>(total - 0x10));
  return X_STATUS_SUCCESS;
}

/** Retail 801096F8: the inverse; returns TRUE only when the hash matches. */
u32 XeKeysUnObfuscate_entry(u32 roaming, u32 input, u32 input_size, u32 output, u32 output_size) {
  if (input_size < 0x18) return 0;
  const auto key_bytes = ObfuscationKey(roaming);
  if (!key_bytes) return 0;
  const u8* key = key_bytes->data();
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const u32 data_size = input_size - 0x18;
  auto in = memory.GetReadOnlySpan(input, input_size);
  auto out = memory.GetWritableSpan(output, data_size);
  if (!in || !out || !memory.GetWritableSpan(output_size, sizeof(be_u32))) return 0;
  std::array<u8, 0x18> head{};
  std::memcpy(head.data(), in->data(), head.size());
  auto* data = reinterpret_cast<u8*>(out->data());
  std::memmove(data, reinterpret_cast<const u8*>(in->data()) + 0x18, data_size);
  (void)memory.Store(output_size, be_u32{data_size});
  u8 rc4_key[0x10];
  ExCryptHmacSha(key, 0x10, head.data(), 0x10, nullptr, 0, nullptr, 0, rc4_key, sizeof(rc4_key));
  EXCRYPT_RC4_STATE rc4;
  ExCryptRc4Key(&rc4, rc4_key, sizeof(rc4_key));
  ExCryptRc4Ecb(&rc4, head.data() + 0x10, 8);
  ExCryptRc4Ecb(&rc4, data, data_size);
  u8 digest[0x10];
  ExCryptHmacSha(key, 0x10, head.data() + 0x10, 8, data, data_size, nullptr, 0, digest,
                 sizeof(digest));
  return std::memcmp(digest, head.data(), sizeof(digest)) == 0 ? 1 : 0;
}

static const u8 kKeyObfuscationKey[16] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

static void UnobscureKey(const u8* obscured_key, u8* key) {
  alignas(16) EXCRYPT_AES_STATE aes;
  ExCryptAesKey(&aes, kKeyObfuscationKey);
  ExCryptAesEcb(&aes, obscured_key, key, 0);
}

u32 XeKeysAesCbcUsingKey_entry(MappedVoid obscured_key, MappedVoid inp_ptr, u32 inp_size,
                               MappedVoid out_ptr, MappedVoid feed_ptr, u32 encrypt) {
  u8 key[16];
  UnobscureKey(obscured_key.As<const u8*>(), key);

  alignas(16) EXCRYPT_AES_STATE aes;
  ExCryptAesKey(&aes, key);
  ExCryptAesCbc(&aes, inp_ptr.As<const u8*>(), inp_size, out_ptr.As<u8*>(), feed_ptr.As<u8*>(),
                static_cast<u8>(encrypt != 0));

  return X_STATUS_SUCCESS;
}

u32 XeKeysObscureKey_entry(MappedVoid input, MappedVoid output) {
  alignas(16) EXCRYPT_AES_STATE aes;
  ExCryptAesKey(&aes, kKeyObfuscationKey);
  ExCryptAesEcb(&aes, input.As<const u8*>(), output.As<u8*>(), 1);

  return X_STATUS_SUCCESS;
}

u32 XeKeysHmacShaUsingKey_entry(MappedVoid obscured_key, MappedVoid inp_1, u32 inp_1_size,
                                MappedVoid inp_2, u32 inp_2_size, MappedVoid inp_3, u32 inp_3_size,
                                MappedVoid out, u32 out_size) {
  REX_KERNEL_REQUIRE_NONNULL(obscured_key);

  u8 key[16];
  UnobscureKey(obscured_key.As<const u8*>(), key);

  XeCryptHmacSha_entry(MappedVoid::FromHost(key), 0x10, inp_1, inp_1_size, inp_2, inp_2_size, inp_3,
                       inp_3_size, out, out_size);
  return X_STATUS_SUCCESS;
}

namespace {

#include "kernel/xboxkrnl/hosted_keys.inc"

// Retail key 0x3C, Microsoft's master public key, which signs real console certificates. Public;
// copied from the 17559 hypervisor's constant key table (HV + 0x11318, 8000:7F64), where
// XeKeysGetKey reads it.
constexpr std::array<u8,0x110> MetroMasterPublicKey{{
    0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xDD, 0x5F, 0x49, 0x6F, 0x99, 0x4D, 0x37, 0xBB, 0xE4, 0x5B, 0x98, 0xF2, 0x5D, 0xA6, 0xB8, 0x43,
    0xBE, 0xD3, 0x10, 0xFD, 0x3C, 0xA4, 0xD4, 0xAC, 0xE6, 0x92, 0x3A, 0x79, 0xDB, 0x3B, 0x63, 0xAF,
    0x38, 0xCD, 0xA0, 0xE5, 0x85, 0x72, 0x01, 0xF9, 0x0E, 0x5F, 0x5A, 0x5B, 0x08, 0x4B, 0xAD, 0xE2,
    0xA0, 0x2A, 0x42, 0x33, 0x85, 0x34, 0x53, 0x83, 0x1E, 0xE5, 0x5B, 0x8F, 0xBF, 0x35, 0x8E, 0x63,
    0xD8, 0x28, 0x8C, 0xFF, 0x03, 0xDC, 0xC4, 0x35, 0x02, 0xE4, 0x0D, 0x1A, 0xC1, 0x36, 0x9F, 0xBB,
    0x90, 0xED, 0xDE, 0x4E, 0xEC, 0x86, 0x10, 0x3F, 0xE4, 0x1F, 0xFD, 0x96, 0xD9, 0x3A, 0x78, 0x25,
    0x38, 0xE1, 0xD3, 0x8B, 0x1F, 0x96, 0xBD, 0x84, 0xF6, 0x5E, 0x2A, 0x56, 0xBA, 0xD0, 0xA8, 0x24,
    0xE5, 0x02, 0x8F, 0x3C, 0xA1, 0x9A, 0xEB, 0x93, 0x59, 0xD7, 0x1B, 0x99, 0xDA, 0xC4, 0xDF, 0x7B,
    0xD0, 0xC1, 0x9A, 0x12, 0xCC, 0x3A, 0x17, 0xBF, 0x6E, 0x4D, 0x78, 0x87, 0xD4, 0x2A, 0x7F, 0x6B,
    0x9E, 0x2F, 0xCD, 0x8D, 0x4E, 0xF5, 0xCE, 0xC2, 0xA0, 0x5A, 0xA3, 0x0F, 0x9F, 0xAD, 0xFE, 0x12,
    0x65, 0x74, 0x20, 0x6F, 0xF2, 0x5C, 0x52, 0xE4, 0xB0, 0xC1, 0x3C, 0x25, 0x0D, 0xAE, 0xD1, 0x82,
    0x7C, 0x60, 0xD7, 0x44, 0xE5, 0xCD, 0x8B, 0xEA, 0x6C, 0x80, 0xB5, 0x1B, 0x7A, 0x0C, 0x02, 0xCE,
    0x0C, 0x24, 0x51, 0x3D, 0x39, 0x36, 0x4A, 0x3F, 0xD3, 0x12, 0xCF, 0x83, 0x8D, 0x81, 0x56, 0x00,
    0xB4, 0x64, 0x79, 0x86, 0xEA, 0xEC, 0xB6, 0xDE, 0x8A, 0x35, 0x7B, 0xAB, 0x35, 0x4E, 0xBB, 0x87,
    0xEA, 0x1D, 0x47, 0x8C, 0xE1, 0xF3, 0x90, 0x13, 0x27, 0x97, 0x55, 0x82, 0x07, 0xF2, 0xF3, 0xAA,
    0xF9, 0x53, 0x47, 0x8F, 0x74, 0xA3, 0x8E, 0x7B, 0xAE, 0xB8, 0xFC, 0x77, 0xCB, 0xFB, 0xAB, 0x8A
}};

std::optional<std::array<u8, 5>> HostConsoleId();

constexpr u32 kCertificateSize = 0x1A8;
constexpr u32 kConsoleTypeRetail = 2;

using Certificate = std::array<u8, kCertificateSize>;

const XECRYPT_RSA* KeyOf(const u8* blob) { return reinterpret_cast<const XECRYPT_RSA*>(blob); }

// The signature of a SHA1 hash, as retail 80109B98 forms it: the PKCS1 block (DwLe), swapped to
// quadwords, the private operation, swapped back.
bool SignPkcs1(const u8* hash, const u8* private_key, u8* signature) {
  const u32 digits = KeyOf(private_key)->size;
  std::array<be_u64, 0x20> block{};
  ExCryptBnDwLePkcs1Format(hash, 0, reinterpret_cast<u8*>(block.data()), digits * 8);
  ExCryptBnQw_SwapDwQwLeBe(reinterpret_cast<u64*>(block.data()),
                           reinterpret_cast<u64*>(block.data()), digits);
  if (!XeCryptBnQwNeRsaPrvCrypt_entry(MappedU64::FromHost(block.data()),
                                      MappedU64::FromHost(block.data()),
                                      GuestPtrT<XECRYPT_RSA>::FromHost(
                                          const_cast<XECRYPT_RSA*>(KeyOf(private_key)))))
    return false;
  ExCryptBnQw_SwapDwQwLeBe(reinterpret_cast<u64*>(block.data()),
                           reinterpret_cast<u64*>(signature), digits);
  return true;
}

// Retail XeKeysPkcs1Verify (80109C10) with a public key: header and modulus.
bool VerifyPkcs1(const u8* hash, const u8* signature, const XECRYPT_RSA* public_key) {
  const u32 digits = public_key->size;
  if (digits < 2 || digits > 0x20) return false;
  std::array<be_u64, 0x20> block{};
  ExCryptBnQw_SwapDwQwLeBe(reinterpret_cast<const u64*>(signature),
                           reinterpret_cast<u64*>(block.data()), digits);
  if (!XeCryptBnQwNeRsaPubCrypt_entry(MappedU64::FromHost(block.data()),
                                      MappedU64::FromHost(block.data()),
                                      GuestPtrT<XECRYPT_RSA>::FromHost(
                                          const_cast<XECRYPT_RSA*>(public_key))))
    return false;
  ExCryptBnQw_SwapDwQwLeBe(reinterpret_cast<u64*>(block.data()),
                           reinterpret_cast<u64*>(block.data()), digits);
  return ExCryptBnDwLePkcs1Verify(hash, reinterpret_cast<const u8*>(block.data()), digits * 8);
}

// The hosted console certificate (key vault key 0x36): console ID, retail type, the hosted console
// public key, signed by the hosted master key over its first 0xA8 bytes.
std::optional<Certificate> HostConsoleCertificate() {
  const auto id = HostConsoleId();
  if (!id) return std::nullopt;
  Certificate cert{};
  cert[0] = kCertificateSize >> 8;
  cert[1] = kCertificateSize & 0xFF;
  std::memcpy(cert.data() + 2, id->data(), id->size());
  std::memcpy(cert.data() + 7, "X800000-000", 11);
  const u32 type = kConsoleTypeRetail;
  for (int i = 0; i < 4; ++i) cert[0x18 + i] = static_cast<u8>(type >> (24 - 8 * i));
  std::memcpy(cert.data() + 0x1C, "01-01-26", 8);
  // Public exponent and modulus, as the private key blob holds them.
  std::memcpy(cert.data() + 0x24, kHostedConsolePrivateKey.data() + 4, 4);
  std::memcpy(cert.data() + 0x28, kHostedConsolePrivateKey.data() + 0x10, 0x80);
  u8 digest[0x14];
  ExCryptSha(cert.data(), 0xA8, nullptr, 0, nullptr, 0, digest, sizeof(digest));
  if (!SignPkcs1(digest, kHostedMasterPrivateKey.data(), cert.data() + 0xA8)) return std::nullopt;
  return cert;
}

}  // namespace

u32 XeKeysGetConsoleCertificate_entry(u32 output) {
  const auto cert = HostConsoleCertificate();
  if (!cert) return X_STATUS_UNSUCCESSFUL;
  auto out = kernel::GetCurrent().GetGuestMemory().GetWritableSpan(output, kCertificateSize);
  if (!out) return X_STATUS_ACCESS_VIOLATION;
  std::memcpy(out->data(), cert->data(), cert->size());
  return X_STATUS_SUCCESS;
}

/**
 * Retail 80109B98: signs a 20-byte hash with the console private key (0x33) and writes the
 * console certificate (0x1A8 bytes) followed by the 0x80-byte signature.
 */
u32 XeKeysConsolePrivateKeySign_entry(MappedVoid hash, MappedVoid signature) {
  if (!hash || !signature) return X_STATUS_INVALID_PARAMETER;
  const auto cert = HostConsoleCertificate();
  if (!cert) return X_STATUS_UNSUCCESSFUL;
  if (!SignPkcs1(hash.As<const u8*>(), kHostedConsolePrivateKey.data(),
                 signature.As<u8*>() + kCertificateSize))
    return X_STATUS_UNSUCCESSFUL;
  std::memcpy(signature.As<u8*>(), cert->data(), cert->size());
  return X_STATUS_SUCCESS;
}

/**
 * Retail 8010BF20: TRUE when the certificate in the signature is signed by the master key and the
 * hash by that certificate's key; same_console receives whether it is this console's certificate.
 * Certificates signed by Microsoft's master key (real consoles) or the hosted master key verify.
 */
u32 XeKeysConsoleSignatureVerification_entry(MappedVoid hash, MappedVoid signature,
                                             u32 same_console) {
  if (!hash || !signature) return 0;
  const auto own = HostConsoleCertificate();
  if (!own) return 0;
  const u8* sig = signature.As<const u8*>();
  if (same_console) {
    const u32 same = std::memcmp(own->data(), sig, kCertificateSize) == 0 ? 1 : 0;
    if (!kernel::GetCurrent().GetGuestMemory().Store(same_console, be_u32{same})) return 0;
  }
  u8 digest[0x14];
  ExCryptSha(sig, 0xA8, nullptr, 0, nullptr, 0, digest, sizeof(digest));
  // Retail checks the certificate with master key 0x3C. A real console's certificate verifies
  // with Microsoft's; the hosted console's with the hosted master.
  if (!VerifyPkcs1(digest, sig + 0xA8, KeyOf(MetroMasterPublicKey.data())) &&
      !VerifyPkcs1(digest, sig + 0xA8, KeyOf(kHostedMasterPrivateKey.data())))
    return 0;
  struct {
    XECRYPT_RSA header;
    std::array<u8, 0x80> modulus;
  } console_key{};
  console_key.header.size = 0x10;
  std::memcpy(&console_key.header.public_exponent, sig + 0x24, 4);
  std::memcpy(console_key.modulus.data(), sig + 0x28, 0x80);
  return VerifyPkcs1(hash.As<const u8*>(), sig + kCertificateSize, &console_key.header) ? 1 : 0;
}

REX_EXPORT_STUB(__imp__XeCryptBnQwNeModExp);
REX_EXPORT_STUB(__imp__XeCryptBnQwNeModExpRoot);
REX_EXPORT_STUB(__imp__XeCryptBnQwNeRsaKeyGen);
REX_EXPORT_STUB(__imp__XeKeysGetFactoryChallenge);
REX_EXPORT_STUB(__imp__XeKeysSetFactoryResponse);
REX_EXPORT_STUB(__imp__XeKeysInitializeFuses);
REX_EXPORT_STUB(__imp__XeKeysSaveBootLoader);
REX_EXPORT_STUB(__imp__XeKeysSaveKeyVault);
REX_EXPORT_STUB(__imp__XeKeysGetStatus);
REX_EXPORT_STUB(__imp__XeKeysGeneratePrivateKey);
REX_EXPORT_STUB(__imp__XeKeysGetKeyProperties);
REX_EXPORT_STUB(__imp__XeKeysSetKey);
REX_EXPORT_STUB(__imp__XeKeysGenerateRandomKey);

namespace {
// Only the independently authenticated Microsoft PIRS public verification key.
// No private or per-console keys, no signing operation, no alternate trust root.
constexpr std::array<u8,0x110> MetroPirsPublicKey{{
    0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xE6, 0x3B, 0x32, 0xB2, 0x8D, 0x9E, 0x9E, 0xE7, 0x9D, 0xFC, 0x5C, 0x72, 0x41, 0x94, 0x58, 0x47,
    0xDE, 0x0D, 0x18, 0x40, 0x72, 0xD6, 0xE3, 0x46, 0x8E, 0xBA, 0x8E, 0xBC, 0x1A, 0x90, 0xAC, 0x20,
    0xBA, 0x03, 0x85, 0xB5, 0x1A, 0x3E, 0x25, 0xF9, 0xA6, 0x58, 0xEB, 0xB6, 0xA3, 0xC4, 0xA3, 0xEE,
    0xB2, 0xB0, 0xAE, 0x97, 0x69, 0xEB, 0xFE, 0x71, 0xFC, 0x02, 0xAB, 0x77, 0xBA, 0xC8, 0xE6, 0x74,
    0xE6, 0x7C, 0x63, 0x0E, 0xAF, 0x4C, 0xF7, 0xE7, 0x11, 0x4A, 0x80, 0x24, 0x72, 0x05, 0x7A, 0x63,
    0xD0, 0xF8, 0x91, 0x02, 0xA6, 0xE7, 0x7D, 0x77, 0xC5, 0xA7, 0x9B, 0x08, 0x11, 0x2E, 0xA0, 0x64,
    0x45, 0x60, 0x46, 0xBC, 0x36, 0xE1, 0x17, 0x71, 0xBE, 0x66, 0x49, 0x2F, 0xAE, 0x20, 0xA4, 0x76,
    0x9C, 0x27, 0x51, 0xCF, 0x4B, 0x34, 0x7A, 0x35, 0xBC, 0xA4, 0xAA, 0x1C, 0x47, 0x4B, 0xF4, 0x97,
    0x22, 0x4E, 0x13, 0x24, 0xD3, 0xC1, 0x57, 0xDF, 0x4D, 0x84, 0xB9, 0x18, 0x97, 0x99, 0xAC, 0x00,
    0xB3, 0x3D, 0x03, 0x25, 0x60, 0xC8, 0x7A, 0x59, 0xFE, 0x48, 0xFF, 0x28, 0x3D, 0x10, 0xBB, 0x9E,
    0x09, 0x06, 0x2A, 0x61, 0x20, 0x2C, 0xF8, 0x72, 0xEB, 0x87, 0xE6, 0xD1, 0xFB, 0xB3, 0x66, 0xFC,
    0x4A, 0x02, 0xAE, 0xD4, 0xD8, 0x37, 0xCF, 0xA6, 0x32, 0x25, 0x79, 0x36, 0x0E, 0xF4, 0xED, 0x19,
    0xA2, 0x10, 0x27, 0x96, 0x2F, 0x9F, 0xA9, 0x3D, 0xA4, 0x37, 0x30, 0x11, 0x51, 0x83, 0xBD, 0xF7,
    0xC7, 0xE5, 0xCE, 0xAA, 0xEC, 0xDE, 0x48, 0xA0, 0x84, 0xF7, 0xB0, 0xF6, 0x4B, 0x8E, 0xF0, 0x89,
    0xBD, 0x47, 0x7C, 0x90, 0xDD, 0x88, 0x12, 0x17, 0x40, 0xD2, 0x4E, 0xA6, 0xC6, 0x11, 0x04, 0x1B,
    0x57, 0xA8, 0x68, 0xB4, 0x61, 0xF4, 0x1B, 0xC6, 0x8B, 0xE8, 0xD9, 0x20, 0xF2, 0x05, 0xE0, 0x70
}};
}
namespace {
std::optional<std::array<u8, 5>> HostConsoleId();
std::optional<std::array<u8, kCertificateSize>> HostConsoleCertificate();

// The console serial number (key 0x14): 12 decimal digits. The hosted console has no label, so the
// digits come from its console ID and stay the same for the install.
std::optional<std::array<u8, 12>> HostSerialNumber() {
  const auto id = HostConsoleId();
  if (!id) return std::nullopt;
  u64 value = 0;
  for (u8 b : *id) value = value << 8 | b;
  const std::string text = std::format("{:012}", value % 1000000000000ull);
  std::array<u8, 12> serial{};
  std::memcpy(serial.data(), text.data(), serial.size());
  return serial;
}
}  // namespace

namespace {
// The key XeKeysVerifyRSASignature checks with for key index 0 (retail 80109C90 reads it from
// 8E03A1B0, or 8E03A700 when that one does not verify): the 17559 hypervisor's constant key at
// HV + 0x108B8, the key the hypervisor itself checks with most. Public. The 17559 system update's
// system.manifest, which XAM's package manager checks with index 0, verifies with it.
constexpr std::array<u8,0x110> MetroSystemPublicKey{{
    0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xE6, 0x3B, 0x32, 0xB2, 0x8D, 0x9E, 0x9E, 0xE7, 0x9D, 0xFC, 0x5C, 0x72, 0x41, 0x94, 0x58, 0x47,
    0xDE, 0x0D, 0x18, 0x40, 0x72, 0xD6, 0xE3, 0x46, 0x8E, 0xBA, 0x8E, 0xBC, 0x1A, 0x90, 0xAC, 0x20,
    0xBA, 0x03, 0x85, 0xB5, 0x1A, 0x3E, 0x25, 0xF9, 0xA6, 0x58, 0xEB, 0xB6, 0xA3, 0xC4, 0xA3, 0xEE,
    0xB2, 0xB0, 0xAE, 0x97, 0x69, 0xEB, 0xFE, 0x71, 0xFC, 0x02, 0xAB, 0x77, 0xBA, 0xC8, 0xE6, 0x74,
    0xE6, 0x7C, 0x63, 0x0E, 0xAF, 0x4C, 0xF7, 0xE7, 0x11, 0x4A, 0x80, 0x24, 0x72, 0x05, 0x7A, 0x63,
    0xD0, 0xF8, 0x91, 0x02, 0xA6, 0xE7, 0x7D, 0x77, 0xC5, 0xA7, 0x9B, 0x08, 0x11, 0x2E, 0xA0, 0x64,
    0x45, 0x60, 0x46, 0xBC, 0x36, 0xE1, 0x17, 0x71, 0xBE, 0x66, 0x49, 0x2F, 0xAE, 0x20, 0xA4, 0x76,
    0x9C, 0x27, 0x51, 0xCF, 0x4B, 0x34, 0x7A, 0x35, 0xBC, 0xA4, 0xAA, 0x1C, 0x47, 0x4B, 0xF4, 0x97,
    0x22, 0x4E, 0x13, 0x24, 0xD3, 0xC1, 0x57, 0xDF, 0x4D, 0x84, 0xB9, 0x18, 0x97, 0x99, 0xAC, 0x00,
    0xB3, 0x3D, 0x03, 0x25, 0x60, 0xC8, 0x7A, 0x59, 0xFE, 0x48, 0xFF, 0x28, 0x3D, 0x10, 0xBB, 0x9E,
    0x09, 0x06, 0x2A, 0x61, 0x20, 0x2C, 0xF8, 0x72, 0xEB, 0x87, 0xE6, 0xD1, 0xFB, 0xB3, 0x66, 0xFC,
    0x4A, 0x02, 0xAE, 0xD4, 0xD8, 0x37, 0xCF, 0xA6, 0x32, 0x25, 0x79, 0x36, 0x0E, 0xF4, 0xED, 0x19,
    0xA2, 0x10, 0x27, 0x96, 0x2F, 0x9F, 0xA9, 0x3D, 0xA4, 0x37, 0x30, 0x11, 0x51, 0x83, 0xBD, 0xF7,
    0xC7, 0xE5, 0xCE, 0xAA, 0xEC, 0xDE, 0x48, 0xA0, 0x84, 0xF7, 0xB0, 0xF6, 0x4B, 0x8E, 0xF0, 0x89,
    0xBD, 0x47, 0x7C, 0x90, 0xDD, 0x88, 0x12, 0x17, 0x40, 0xD2, 0x4E, 0xA6, 0xC6, 0x11, 0x04, 0x1B,
    0x57, 0xA8, 0x68, 0xB4, 0x61, 0xF4, 0x1B, 0xC6, 0x8B, 0xE8, 0xD9, 0x20, 0xF2, 0x05, 0xE0, 0x70}};
// The keys of indexes 1 to 3. The 17559 hypervisor fills the kernel's key table at 8E03A000 from
// its own constants (HV 2E3B4-2E430): A1B0 from 108B8, A2C0 (index 1) from 110F8, A4E0 (index 2)
// from 11428, A5F0 (index 3) from 11538. All public. Index 1 is the key XSigner content is signed
// with: Epix pages epix.xbox.com still serves verify with it.
constexpr std::array<u8,0x110> MetroContentPublicKey1{{
    0x00, 0x00, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xF2, 0xE5, 0x3E, 0x3F, 0x03, 0x75, 0xC2, 0xB3, 0x20, 0xB6, 0xAB, 0x41, 0x90, 0x78, 0x9D, 0xA1,
    0x04, 0x4E, 0x58, 0x6D, 0xFC, 0xFF, 0x16, 0x1C, 0x9E, 0x01, 0x1D, 0xDA, 0x5D, 0x16, 0x7E, 0x54,
    0xCB, 0x2A, 0xF2, 0xA7, 0x02, 0x83, 0xE8, 0xAD, 0xCD, 0xA1, 0x00, 0xF8, 0x9C, 0xC4, 0xAD, 0x2D,
    0x4C, 0xAF, 0x2E, 0x18, 0x01, 0x9F, 0x38, 0xB1, 0x3D, 0xFA, 0xC9, 0xA6, 0xCF, 0x2A, 0xA8, 0x4E,
    0xE0, 0x7E, 0x17, 0x23, 0x61, 0xFB, 0xFD, 0x36, 0x2E, 0x22, 0x17, 0xFA, 0x75, 0x71, 0xA0, 0x74,
    0xF9, 0xF7, 0x10, 0x85, 0x7E, 0xEC, 0x5C, 0x35, 0xF5, 0xB0, 0xAC, 0xAB, 0xC1, 0x0B, 0x09, 0x1D,
    0x9A, 0x7A, 0xBE, 0xB9, 0xB7, 0x91, 0x78, 0x0A, 0x5D, 0xCA, 0xCB, 0xF9, 0x98, 0x4B, 0x68, 0x15,
    0x75, 0x77, 0x1C, 0xB0, 0xCC, 0xFA, 0x04, 0xA3, 0xEC, 0x08, 0xDD, 0x68, 0x5F, 0xEA, 0x69, 0xAF,
    0x9D, 0x98, 0xB9, 0xBF, 0xF3, 0x72, 0xFC, 0xC0, 0x1E, 0x5B, 0x15, 0x5B, 0x49, 0xAA, 0x6A, 0xDC,
    0x55, 0x35, 0x39, 0x3F, 0x8C, 0xDC, 0xC7, 0x57, 0xA7, 0x75, 0x21, 0x41, 0x08, 0xBB, 0x9B, 0x74,
    0x6C, 0xFB, 0xF6, 0x89, 0xC4, 0xB3, 0xEB, 0xD0, 0x7E, 0xAF, 0xA7, 0xA7, 0x27, 0x25, 0x41, 0x70,
    0x59, 0xAC, 0x96, 0x18, 0x16, 0x0E, 0xE9, 0x6B, 0x11, 0xC7, 0xEE, 0x35, 0x52, 0x72, 0xA4, 0xC2,
    0xB3, 0x1E, 0x20, 0x05, 0xC5, 0xC0, 0x9C, 0x5D, 0xC7, 0xCF, 0x5B, 0x81, 0xBE, 0xB2, 0xB3, 0xAF,
    0x83, 0x85, 0xDE, 0x73, 0x6E, 0x7A, 0x0E, 0xAC, 0x59, 0x0D, 0x46, 0x73, 0xFB, 0x7B, 0x78, 0x88,
    0x29, 0x87, 0x5A, 0xE6, 0x7B, 0x2E, 0x7D, 0x86, 0x82, 0x55, 0xBE, 0x12, 0x12, 0xD9, 0x87, 0xB3,
    0xBD, 0x3D, 0x41, 0xC8, 0xD0, 0x00, 0xF5, 0x7D, 0xC9, 0x7B, 0x51, 0x8E, 0xC7, 0x35, 0xDC, 0xEF}};
constexpr std::array<u8,0x110> MetroContentPublicKey2{{
    0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xF4, 0x30, 0xE3, 0x52, 0x4D, 0x53, 0x1C, 0xA1, 0x82, 0xAB, 0x58, 0x9D, 0x83, 0x1E, 0xD8, 0xF7,
    0x18, 0x9A, 0x4E, 0x07, 0x72, 0xCE, 0xDF, 0x24, 0xDC, 0x6E, 0x0D, 0x6F, 0x8E, 0x52, 0x76, 0x35,
    0xC6, 0xD0, 0x60, 0xBE, 0x8E, 0xB5, 0x55, 0x90, 0xBC, 0x93, 0xC0, 0xA8, 0x92, 0xAB, 0xFD, 0xC8,
    0x24, 0x0E, 0x8F, 0xF1, 0xC0, 0x1B, 0xA4, 0xE2, 0xD5, 0x36, 0x21, 0xB7, 0xC8, 0x5B, 0x01, 0x5E,
    0xDB, 0x8C, 0xEC, 0x34, 0x5B, 0x28, 0xEA, 0x20, 0xFA, 0x12, 0xB9, 0xD6, 0x95, 0xE7, 0x1E, 0x4B,
    0xD7, 0x13, 0xCB, 0x12, 0xA7, 0xB4, 0x59, 0xD0, 0xD9, 0x90, 0xCC, 0xAC, 0x83, 0x33, 0xE1, 0x21,
    0x84, 0x2A, 0x5A, 0x8D, 0x15, 0x14, 0xF4, 0xC3, 0xAE, 0x29, 0x7F, 0xAC, 0x16, 0xC4, 0x68, 0x66,
    0x7E, 0x3F, 0x72, 0x7B, 0x7C, 0x04, 0xFE, 0x28, 0x57, 0x67, 0xC4, 0xEA, 0x8D, 0xC2, 0xFA, 0x64,
    0x51, 0x78, 0x5D, 0x57, 0xAA, 0x9E, 0x3B, 0xE2, 0x16, 0x59, 0x2C, 0x92, 0xC4, 0x21, 0x8C, 0x5C,
    0xCA, 0xA4, 0x02, 0x98, 0x1A, 0x3F, 0x25, 0x19, 0x2A, 0xE9, 0x88, 0x97, 0x74, 0x33, 0x66, 0x87,
    0x3D, 0x5B, 0x35, 0x0D, 0x31, 0x6A, 0x19, 0xE3, 0x5D, 0xAF, 0x47, 0x31, 0x58, 0x1A, 0x3B, 0x1E,
    0x8E, 0xF1, 0x60, 0x9F, 0x08, 0x54, 0xF4, 0x1B, 0x7E, 0xC3, 0x72, 0x0F, 0xBD, 0x43, 0x1D, 0x5A,
    0xB6, 0xA9, 0x45, 0x8A, 0x14, 0xF2, 0xB5, 0x71, 0x8E, 0xE9, 0x09, 0x12, 0x3F, 0xD8, 0xC4, 0x6D,
    0x63, 0x60, 0x6C, 0xC0, 0x10, 0xFE, 0x14, 0x8A, 0x6C, 0xFF, 0x81, 0x27, 0x6A, 0xB6, 0xAD, 0xCC,
    0xE2, 0xBA, 0xFA, 0x5F, 0x6E, 0x99, 0xFE, 0x7D, 0x7D, 0xD9, 0xAF, 0x17, 0xD0, 0x3A, 0xBA, 0x3E,
    0x27, 0x3E, 0x2F, 0x92, 0x27, 0xB6, 0x7C, 0x5C, 0xC7, 0x58, 0xC0, 0xA5, 0xAB, 0x89, 0x00, 0x86}};
constexpr std::array<u8,0x110> MetroContentPublicKey3{{
    0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x7E, 0x17, 0xD7, 0x46, 0xE2, 0x47, 0x38, 0xDB, 0xC5, 0xA0, 0xCF, 0x1C, 0xFE, 0x10, 0x73, 0x1F,
    0x72, 0x49, 0x2E, 0xEC, 0x08, 0x26, 0xBE, 0x96, 0x6B, 0x85, 0xEC, 0xBE, 0xEC, 0xD5, 0xE6, 0xDD,
    0xB4, 0x45, 0x5E, 0x98, 0x75, 0x65, 0x1F, 0xA3, 0xFA, 0x7F, 0x65, 0xBD, 0xC7, 0xC8, 0xA1, 0x3D,
    0x72, 0x89, 0x57, 0x02, 0x30, 0xEC, 0x2A, 0x2C, 0x78, 0x7F, 0x9E, 0xE4, 0x65, 0xF8, 0x7B, 0x1F,
    0x35, 0x26, 0x59, 0xE0, 0xAA, 0x44, 0x54, 0x1C, 0x73, 0x0E, 0xCA, 0xB0, 0xD2, 0x92, 0xF6, 0x2F,
    0xBE, 0x1D, 0xCC, 0x56, 0x96, 0xBE, 0x66, 0xF0, 0x21, 0xF2, 0xF9, 0xC2, 0x1C, 0xCE, 0xF9, 0x93,
    0x38, 0x7E, 0x6A, 0x95, 0x61, 0xEF, 0x5F, 0xE3, 0x4F, 0x30, 0x86, 0xF6, 0x17, 0x9E, 0xC1, 0x83,
    0xF4, 0x0D, 0xEF, 0xDB, 0x70, 0x09, 0x33, 0x6D, 0x12, 0x3C, 0xE3, 0x2F, 0x9C, 0x48, 0x9F, 0x27,
    0xF8, 0xD9, 0x56, 0x7C, 0x42, 0x87, 0xAF, 0x4F, 0xF8, 0x4D, 0xBC, 0x27, 0xD9, 0xFD, 0x7F, 0x54,
    0xED, 0xC1, 0xFD, 0x3F, 0x0A, 0x49, 0xF4, 0xB6, 0x5B, 0xD6, 0xE7, 0xFE, 0xC2, 0x9D, 0xEB, 0xE4,
    0x90, 0x0F, 0x18, 0x09, 0x70, 0x80, 0xAC, 0xF1, 0xA8, 0xF9, 0xE1, 0xF4, 0xCE, 0xBA, 0x62, 0x5F,
    0x8E, 0x44, 0x86, 0x07, 0x50, 0x02, 0x05, 0x0F, 0xD8, 0x2D, 0x5C, 0x7E, 0x38, 0x01, 0x3F, 0xB0,
    0xA8, 0x33, 0xCF, 0xC6, 0xFC, 0x74, 0xC8, 0xE2, 0x7F, 0x3D, 0x5F, 0xD8, 0x54, 0x93, 0xAF, 0x94,
    0x6A, 0x68, 0x22, 0x35, 0x7A, 0xF9, 0x51, 0x08, 0xE2, 0xC1, 0xE8, 0xF7, 0xDA, 0xB7, 0xAA, 0xB8,
    0x68, 0xFA, 0xFF, 0x79, 0xA2, 0x92, 0xD9, 0x83, 0xDD, 0x99, 0x84, 0x53, 0x85, 0x0D, 0xB3, 0xD6,
    0xE2, 0x84, 0x6C, 0xBE, 0xE9, 0xFF, 0x0E, 0x77, 0xB2, 0xE1, 0xAF, 0xAC, 0x9C, 0x63, 0x6E, 0x18}};
}  // namespace

/**
 * Retail 80109C90: TRUE when the signature is the PKCS1 signature of the 20-byte hash under the
 * system public key the index selects. When that key does not verify, retail tries a second one if
 * its size is 0x20 QWORDs: 8E03A700 for index 0 and 8E03A920 for index 3, which the hypervisor
 * leaves empty, and 8E03A810 for indexes 1 and 2, which it fills from HV + 0x10BE8, whose size
 * field is not 0x20. An index above 3 is refused.
 */
u32 XeKeysVerifyRSASignature_entry(u32 key_index, MappedVoid hash, MappedVoid signature) {
  if (!hash || !signature) return 0;
  const std::array<u8, 0x110>* const keys[] = {&MetroSystemPublicKey, &MetroContentPublicKey1,
                                               &MetroContentPublicKey2, &MetroContentPublicKey3};
  if (key_index >= std::size(keys)) return 0;
  return VerifyPkcs1(hash.As<const u8*>(), signature.As<const u8*>(),
                     KeyOf(keys[key_index]->data()))
             ? 1
             : 0;
}

/**
 * Retail 80109D50: TRUE when the signature (256 bytes) is the XeCryptBnQwBeSig signature of the
 * hash with the 10-byte salt (the kernel passes "XBOX360XEX" for XEX headers) under the system
 * key at 8E03A1B0, the key of XeKeysVerifyRSASignature index 0. Retail falls back to 8E03A700,
 * which is not established yet.
 */
u32 XeKeysVerifyPIRSSignature_entry(MappedVoid salt, MappedVoid hash, MappedVoid signature) {
  if (!salt || !hash || !signature) return 0;
  return BnQwBeSigVerify(signature.As<const u8*>(), hash.As<const u8*>(), salt.As<const u8*>(),
                         MetroSystemPublicKey.data())
             ? 1
             : 0;
}

namespace {
u32 LoadBe32(const u8* p) { return u32{p[0]} << 24 | u32{p[1]} << 16 | u32{p[2]} << 8 | p[3]; }
}  // namespace

/**
 * Retail XexpVerifyXexHeaders (8007BF10) as XexLoadImageHeaders calls it: the headers are a whole
 * XEX2 header (headers_size bytes at guest address headers_address). Checks the security info's
 * signature (rotating-sum SHA of its image info, "XBOX360XEX" or "XBOXREVXEX" salt, the system
 * key), the SHA of the headers around it and the image's page alignment, then replaces the security
 * info offset at +0x10 with its guest address and, as on a console that is not a development kit,
 * clears image flag 0x08000000.
 */
u32 VerifyXexHeaders(u8* headers, u32 headers_size, u32 headers_address) {
  constexpr u32 kInvalidImage = 0xC000007B, kChecksumMismatch = 0xC0000221;
  const u32 security = LoadBe32(headers + 0x10);
  if (security > headers_size || headers_size - security < 4) return kInvalidImage;
  u8* info = headers + security;
  const u32 info_size = LoadBe32(info);
  if (info_size < 0x184 || info_size > headers_size - security) return kInvalidImage;
  std::array<u8, 0x174> signed_part{};
  std::memcpy(signed_part.data(), info + 8, signed_part.size());
  const u32 image_info_size = LoadBe32(signed_part.data() + 0x100);
  if (image_info_size - 0x104 > 0x70) return kInvalidImage;
  if (image_info_size < 0x174)
    std::memset(signed_part.data() + image_info_size, 0, 0x174 - image_info_size);
  u8 digest[0x14];
  ExCryptRotSumSha(signed_part.data() + 0x100, image_info_size - 0x100, nullptr, 0, digest,
                   sizeof(digest));
  const bool revocation = (LoadBe32(signed_part.data() + 0x104) & 0x80000000u) != 0;
  const u8* salt = reinterpret_cast<const u8*>(revocation ? "XBOXREVXEX" : "XBOX360XEX");
  if (!BnQwBeSigVerify(signed_part.data(), digest, salt, MetroSystemPublicKey.data()))
    return kChecksumMismatch;
  ExCryptSha(info + 0x17C, headers_size - (security + 0x17C), headers, security + 8, nullptr, 0,
             digest, sizeof(digest));
  if (std::memcmp(digest, info + 0x164, sizeof(digest)) != 0) return kChecksumMismatch;
  const u32 flags = LoadBe32(info + 0x10C);
  const u32 page = (flags & 0x10000000u) ? 0x1000 : 0x10000;
  const u32 image_size = LoadBe32(info + 4);
  if (((image_size + page - 1) & ~(page - 1)) != image_size) return kInvalidImage;
  const u32 address = headers_address + security;
  const u32 cleared = flags & ~0x08000000u;
  for (int i = 0; i < 4; ++i) {
    headers[0x10 + i] = static_cast<u8>(address >> (24 - 8 * i));
    info[0x10C + i] = static_cast<u8>(cleared >> (24 - 8 * i));
  }
  return X_STATUS_SUCCESS;
}

// The keys XAM reads: the PIRS key (0x39) and the master key (0x3C) the hypervisor holds, and the
// hosted console's serial number (0x14), certificate (0x36) and XMACS public key (0x41).
u32 XeKeysGetKey_entry(u32 id, u32 key_address, u32 length_address) {
  std::vector<u8> value;
  switch (id) {
    case 0x14:
      if (auto serial = HostSerialNumber()) value.assign(serial->begin(), serial->end());
      else return X_STATUS_UNSUCCESSFUL;
      break;
    case 0x36:
      if (auto cert = HostConsoleCertificate()) value.assign(cert->begin(), cert->end());
      else return X_STATUS_UNSUCCESSFUL;
      break;
    case 0x39: value.assign(MetroPirsPublicKey.begin(), MetroPirsPublicKey.end()); break;
    case 0x3C: value.assign(MetroMasterPublicKey.begin(), MetroMasterPublicKey.end()); break;
    case 0x41: value.assign(kHostedXmacsPublicKey.begin(), kHostedXmacsPublicKey.end()); break;
    default:
      REXKRNL_WARN("XeKeysGetKey key {:02X} is not held by the hosted console", id);
      return X_STATUS_NOT_SUPPORTED;
  }
  auto& memory=::rex::kernel::GetCurrent().GetGuestMemory();
  if (!length_address || !memory.GetWritableSpan(length_address,sizeof(be_u32)))
    return X_STATUS_ACCESS_VIOLATION;
  const auto length=memory.Load<be_u32>(length_address);
  if (!length) return X_STATUS_ACCESS_VIOLATION;
  // Every original caller supplies exactly the key's size. Do not touch
  // either output on a length mismatch or permit overlapping guest ranges.
  if (static_cast<u32>(*length)!=value.size())
    return X_STATUS_BUFFER_TOO_SMALL;
  if (!key_address) return X_STATUS_ACCESS_VIOLATION;
  if (u64{key_address}<u64{length_address}+sizeof(be_u32) &&
      u64{length_address}<u64{key_address}+value.size())
    return X_STATUS_INVALID_PARAMETER;
  auto target=memory.GetWritableSpan(key_address,static_cast<u32>(value.size()));
  if (!target) return X_STATUS_ACCESS_VIOLATION;
  std::memcpy(target->data(),value.data(),value.size());
  return X_STATUS_SUCCESS;
}

REX_EXPORT_STUB(__imp__XeKeysGetDigest);
namespace {

using ConsoleId = std::array<u8, 5>;

std::optional<ConsoleId> ParseConsoleId(std::string_view text) {
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())))
    text.remove_suffix(1);
  if (text.size() != 10) return std::nullopt;
  ConsoleId id{};
  for (size_t i = 0; i < 10; ++i) {
    const char c = text[i];
    const int digit = c >= '0' && c <= '9'   ? c - '0'
                      : c >= 'a' && c <= 'f' ? c - 'a' + 10
                      : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                             : -1;
    if (digit < 0) return std::nullopt;
    id[i / 2] = static_cast<u8>(id[i / 2] << 4 | digit);
  }
  return id;
}

// The hosted console's ID: the kernel.console_id setting, else the one kept in
// <user root>/console_id, generated from system entropy the first time. There is no key vault,
// so no console certificate carries it.
std::optional<ConsoleId> HostConsoleId() {
  auto& state = kernel::GetCurrentState();
  std::lock_guard lock(state.console_id_mutex);
  auto& cached = state.console_id;
  if (cached) return cached;
  const std::string configured = state.GetKernelSettings().console_id.Get();
  if (!configured.empty()) {
    cached = ParseConsoleId(configured);
    if (!cached) REXKRNL_ERROR("kernel.console_id '{}' is not 10 hex digits", configured);
    return cached;
  }
  const std::filesystem::path file = REX_PATHS().user_root.Get() / "console_id";
  if (std::ifstream in(file); in) {
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    cached = ParseConsoleId(text);
    if (!cached) REXKRNL_ERROR("{} does not hold 10 hex digits", file.string());
    return cached;
  }
  ConsoleId id{};
  if (!FillSystemEntropy(id.data(), id.size())) {
    REXKRNL_ERROR("console ID: system entropy failure");
    return std::nullopt;
  }
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  std::ofstream out(file, std::ios::trunc);
  out << std::format("{:02X}{:02X}{:02X}{:02X}{:02X}\n", id[0], id[1], id[2], id[3], id[4]);
  if (!out.flush()) {
    REXKRNL_ERROR("console ID could not be kept in {}", file.string());
    return std::nullopt;
  }
  REXKRNL_INFO("generated console ID {:02X}{:02X}{:02X}{:02X}{:02X} in {}", id[0], id[1], id[2],
               id[3], id[4], file.string());
  cached = id;
  return cached;
}

}  // namespace

// Security detection state. On a console the hypervisor keeps two 64-bit masks: the
// security events it has detected (one bit per event, below 0x40) and the counter
// measures that are active. XAM ANDs them (XamGetActiveCounterMeasures) and, when any
// counter measure is active, turns a Live sign-in into an offline, machine-account-only
// logon. The hosted console starts clean, as a console with no detections does; the
// setters keep the 2015 kernel's contract (XeKeysSecuritySetDetected/SetActivated).
namespace {
std::atomic<u64> g_security_detected{0};
std::atomic<u64> g_security_activated{0};
}  // namespace

u64 XeKeysSecurityGetDetected_entry() {
  return g_security_detected.load(std::memory_order_acquire);
}

u64 XeKeysSecurityGetActivated_entry() {
  return g_security_activated.load(std::memory_order_acquire);
}

u32 XeKeysSecuritySetDetected_entry(u32 event) {
  if (event >= 0x40) return X_STATUS_INVALID_PARAMETER;
  g_security_detected.fetch_or(u64{1} << event, std::memory_order_acq_rel);
  return X_STATUS_SUCCESS;
}

u32 XeKeysSecuritySetActivated_entry(u64 mask) {
  g_security_activated.store(mask, std::memory_order_release);
  return X_STATUS_SUCCESS;
}

// Retail 80109010: the 5-byte ID from the console certificate (bytes 2 to 6), and optionally the
// 12 characters "%011I64u%X" of (id >> 4, id & 0xF), without a terminator.
u32 XeKeysGetConsoleID_entry(u32 raw_address, u32 text_address) {
  const auto id = HostConsoleId();
  if (!id) return X_STATUS_UNSUCCESSFUL;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  if (raw_address) {
    auto out = memory.GetWritableSpan(raw_address, id->size());
    if (!out) return X_STATUS_ACCESS_VIOLATION;
    std::memcpy(out->data(), id->data(), id->size());
  }
  if (text_address) {
    u64 value = 0;
    for (u8 b : *id) value = value << 8 | b;
    const std::string text = std::format("{:011}{:X}", value >> 4, value & 0xF);
    auto out = memory.GetWritableSpan(text_address, 12);
    if (!out) return X_STATUS_ACCESS_VIOLATION;
    std::memcpy(out->data(), text.data(), 12);
  }
  return X_STATUS_SUCCESS;
}

REX_EXPORT_STUB(__imp__XeKeysGetConsoleType);
REX_EXPORT_STUB(__imp__XeKeysQwNeRsaPrvCrypt);
REX_EXPORT_STUB(__imp__XeKeysAesCbc);
REX_EXPORT_STUB(__imp__XeKeysDes2Cbc);
REX_EXPORT_STUB(__imp__XeKeysDesCbc);
REX_EXPORT_STUB(__imp__XeKeysSaveBootLoaderEx);
REX_EXPORT_STUB(__imp__XeKeysDes2CbcUsingKey);
REX_EXPORT_STUB(__imp__XeKeysDesCbcUsingKey);
REX_EXPORT_STUB(__imp__XeKeysSaveSystemUpdate);
REX_EXPORT_STUB(__imp__XeKeysLockSystemUpdate);
REX_EXPORT_STUB(__imp__XeKeysExecute);
REX_EXPORT_STUB(__imp__XeKeysGetVersions);
REX_EXPORT_STUB(__imp__XeKeysSetRevocationList);
REX_EXPORT_STUB(__imp__XeKeysExSaveKeyVault);
REX_EXPORT_STUB(__imp__XeKeysExSetKey);
REX_EXPORT_STUB_RETURN(__imp__XeKeysExGetKey, rex::kernel::X_STATUS_NOT_SUPPORTED);
REX_EXPORT_STUB(__imp__XeKeysSecurityInitialize);
REX_EXPORT_STUB(__imp__XeKeysSecurityLoadSettings);
REX_EXPORT_STUB(__imp__XeKeysSecuritySaveSettings);
REX_EXPORT_STUB(__imp__XeKeysDvdAuthAP25InstallTable);
REX_EXPORT_STUB(__imp__XeKeysDvdAuthAP25GetTableVersion);
REX_EXPORT_STUB(__imp__XeKeysGetProtectedFlag);
REX_EXPORT_STUB(__imp__XeKeysSetProtectedFlag);
REX_EXPORT_STUB(__imp__XeKeysGetUpdateSequence);
REX_EXPORT_STUB(__imp__XeKeysDvdAuthExActivate);
REX_EXPORT_STUB(__imp__XeKeysRevokeSaveSettings);
REX_EXPORT_STUB(__imp__XeKeysGetMediaID);
REX_EXPORT_STUB(__imp__XeKeysLoadKeyVault);
REX_EXPORT_STUB(__imp__XeKeysRevokeUpdateDynamic);
REX_EXPORT_STUB(__imp__XeKeysSecuritySetStat);
REX_EXPORT_STUB(__imp__XeKeysFcrtLoad);
REX_EXPORT_STUB(__imp__XeKeysFcrtSave);
REX_EXPORT_STUB(__imp__XeKeysFcrtSet);
REX_EXPORT_STUB(__imp__XeKeysRevokeIsDeviceRevoked);
REX_EXPORT_STUB(__imp__XeKeysDvdAuthExSave);
REX_EXPORT_STUB(__imp__XeKeysDvdAuthExInstall);
REX_EXPORT_STUB(__imp__XeKeysObfuscateEx);
REX_EXPORT_STUB(__imp__XeKeysUnObfuscateEx);
REX_EXPORT_STUB(__imp__XeCryptAesCtr);
REX_EXPORT_STUB(__imp__XeCryptAesCbcMac);
REX_EXPORT_STUB(__imp__XeCryptAesDmMac);
REX_EXPORT_STUB(__imp__XeKeysGetTruncatedSecondaryConsoleId);
REX_EXPORT_STUB(__imp__XeCryptSha224Init);
REX_EXPORT_STUB(__imp__XeCryptAesGcmInitialize);
REX_EXPORT_STUB(__imp__XeCryptAesGcmUpdate);
REX_EXPORT_STUB(__imp__XeCryptAesGcmFinalize);
REX_EXPORT_STUB(__imp__XeCryptEccEcdhGenerateKeypair);
REX_EXPORT_STUB(__imp__XeCryptEccEcdhExponentiate);
REX_EXPORT_STUB(__imp__XeCryptEccEcdsaGenerateSignature);
REX_EXPORT_STUB(__imp__XeCryptEccEcdsaVerifySignature);

}  // namespace rex::kernel::xboxkrnl

REX_EXPORT(__imp__XeKeysGetKey, rex::kernel::xboxkrnl::XeKeysGetKey_entry)
REX_EXPORT(__imp__XeKeysGetConsoleID, rex::kernel::xboxkrnl::XeKeysGetConsoleID_entry)
REX_EXPORT(__imp__XeKeysSecurityGetDetected, rex::kernel::xboxkrnl::XeKeysSecurityGetDetected_entry)
REX_EXPORT(__imp__XeKeysSecurityGetActivated, rex::kernel::xboxkrnl::XeKeysSecurityGetActivated_entry)
REX_EXPORT(__imp__XeKeysSecuritySetDetected, rex::kernel::xboxkrnl::XeKeysSecuritySetDetected_entry)
REX_EXPORT(__imp__XeKeysSecuritySetActivated, rex::kernel::xboxkrnl::XeKeysSecuritySetActivated_entry)
REX_EXPORT(__imp__XeKeysObfuscate, rex::kernel::xboxkrnl::XeKeysObfuscate_entry)
REX_EXPORT(__imp__XeKeysUnObfuscate, rex::kernel::xboxkrnl::XeKeysUnObfuscate_entry)

REX_EXPORT(__imp__XeCryptRc4Key, rex::kernel::xboxkrnl::XeCryptRc4Key_entry)
REX_EXPORT(__imp__XeCryptRc4Ecb, rex::kernel::xboxkrnl::XeCryptRc4Ecb_entry)
REX_EXPORT(__imp__XeCryptRc4, rex::kernel::xboxkrnl::XeCryptRc4_entry)
REX_EXPORT(__imp__XeCryptShaInit, rex::kernel::xboxkrnl::XeCryptShaInit_entry)
REX_EXPORT(__imp__XeCryptShaUpdate, rex::kernel::xboxkrnl::XeCryptShaUpdate_entry)
REX_EXPORT(__imp__XeCryptShaFinal, rex::kernel::xboxkrnl::XeCryptShaFinal_entry)
REX_EXPORT(__imp__XeCryptSha, rex::kernel::xboxkrnl::XeCryptSha_entry)
REX_EXPORT(__imp__XeCryptSha256Init, rex::kernel::xboxkrnl::XeCryptSha256Init_entry)
REX_EXPORT(__imp__XeCryptSha256Update, rex::kernel::xboxkrnl::XeCryptSha256Update_entry)
REX_EXPORT(__imp__XeCryptSha256Final, rex::kernel::xboxkrnl::XeCryptSha256Final_entry)
REX_EXPORT(__imp__XeCryptSha256, rex::kernel::xboxkrnl::XeCryptSha256_entry)
REX_EXPORT(__imp__XeCryptSha384Init, rex::kernel::xboxkrnl::XeCryptSha384Init_entry)
REX_EXPORT(__imp__XeCryptSha384Update, rex::kernel::xboxkrnl::XeCryptSha384Update_entry)
REX_EXPORT(__imp__XeCryptSha384Final, rex::kernel::xboxkrnl::XeCryptSha384Final_entry)
REX_EXPORT(__imp__XeCryptSha384, rex::kernel::xboxkrnl::XeCryptSha384_entry)
REX_EXPORT(__imp__XeCryptSha512Init, rex::kernel::xboxkrnl::XeCryptSha512Init_entry)
REX_EXPORT(__imp__XeCryptSha512Update, rex::kernel::xboxkrnl::XeCryptSha512Update_entry)
REX_EXPORT(__imp__XeCryptSha512Final, rex::kernel::xboxkrnl::XeCryptSha512Final_entry)
REX_EXPORT(__imp__XeCryptSha512, rex::kernel::xboxkrnl::XeCryptSha512_entry)
REX_EXPORT(__imp__XeCryptHmacShaInit, rex::kernel::xboxkrnl::XeCryptHmacShaInit_entry)
REX_EXPORT(__imp__XeCryptHmacShaUpdate, rex::kernel::xboxkrnl::XeCryptHmacShaUpdate_entry)
REX_EXPORT(__imp__XeCryptHmacShaFinal, rex::kernel::xboxkrnl::XeCryptHmacShaFinal_entry)
REX_EXPORT(__imp__XeCryptHmacShaVerify, rex::kernel::xboxkrnl::XeCryptHmacShaVerify_entry)
REX_EXPORT(__imp__XeCryptBnQw_SwapDwQwLeBe, rex::kernel::xboxkrnl::XeCryptBnQw_SwapDwQwLeBe_entry)
REX_EXPORT(__imp__XeCryptBnQwNeRsaPrvCrypt, rex::kernel::xboxkrnl::XeCryptBnQwNeRsaPrvCrypt_entry)
REX_EXPORT(__imp__XeCryptBnQwNeRsaPubCrypt, rex::kernel::xboxkrnl::XeCryptBnQwNeRsaPubCrypt_entry)
REX_EXPORT(__imp__XeCryptMd5Init, rex::kernel::xboxkrnl::XeCryptMd5Init_entry)
REX_EXPORT(__imp__XeCryptMd5Update, rex::kernel::xboxkrnl::XeCryptMd5Update_entry)
REX_EXPORT(__imp__XeCryptMd5Final, rex::kernel::xboxkrnl::XeCryptMd5Final_entry)
REX_EXPORT(__imp__XeCryptMd5, rex::kernel::xboxkrnl::XeCryptMd5_entry)
REX_EXPORT(__imp__XeCryptHmacMd5Init, rex::kernel::xboxkrnl::XeCryptHmacMd5Init_entry)
REX_EXPORT(__imp__XeCryptHmacMd5Update, rex::kernel::xboxkrnl::XeCryptHmacMd5Update_entry)
REX_EXPORT(__imp__XeCryptHmacMd5Final, rex::kernel::xboxkrnl::XeCryptHmacMd5Final_entry)
REX_EXPORT(__imp__XeCryptHmacMd5, rex::kernel::xboxkrnl::XeCryptHmacMd5_entry)
REX_EXPORT(__imp__XeCryptBnDwLePkcs1Format, rex::kernel::xboxkrnl::XeCryptBnDwLePkcs1Format_entry)
REX_EXPORT(__imp__XeCryptBnQwBeSigCreate, rex::kernel::xboxkrnl::XeCryptBnQwBeSigCreate_entry)
REX_EXPORT(__imp__XeCryptBnQwBeSigVerify, rex::kernel::xboxkrnl::XeCryptBnQwBeSigVerify_entry)
REX_EXPORT(__imp__XeCryptBnQwBeSigFormat, rex::kernel::xboxkrnl::XeCryptBnQwBeSigFormat_entry)
REX_EXPORT(__imp__XeCryptBnDwLePkcs1Verify, rex::kernel::xboxkrnl::XeCryptBnDwLePkcs1Verify_entry)
REX_EXPORT(__imp__XeCryptBnDwLeDhModExp, rex::kernel::xboxkrnl::XeCryptBnDwLeDhModExp_entry)
REX_EXPORT(__imp__XeCryptBnDwLeDhInvalBase, rex::kernel::xboxkrnl::XeCryptBnDwLeDhInvalBase_entry)
REX_EXPORT(__imp__XeCryptBnDwLeDhEqualBase, rex::kernel::xboxkrnl::XeCryptBnDwLeDhEqualBase_entry)
REX_EXPORT(__imp__XeCryptRandom, rex::kernel::xboxkrnl::XeCryptRandom_entry)
REX_EXPORT(__imp__XeCryptDesParity, rex::kernel::xboxkrnl::XeCryptDesParity_entry)
REX_EXPORT(__imp__XeCryptBnDw_Zero, rex::kernel::xboxkrnl::XeCryptBnDw_Zero_entry)
REX_EXPORT(__imp__XeCryptBnDw_Copy, rex::kernel::xboxkrnl::XeCryptBnDw_Copy_entry)
REX_EXPORT(__imp__XeCryptBnDw_SwapLeBe, rex::kernel::xboxkrnl::XeCryptBnDw_SwapLeBe_entry)
REX_EXPORT(__imp__XeCryptBnQw_Zero, rex::kernel::xboxkrnl::XeCryptBnQw_Zero_entry)
REX_EXPORT(__imp__XeCryptBnQw_Copy, rex::kernel::xboxkrnl::XeCryptBnQw_Copy_entry)
REX_EXPORT(__imp__XeCryptBnQw_SwapLeBe, rex::kernel::xboxkrnl::XeCryptBnQw_SwapLeBe_entry)
REX_EXPORT(__imp__XeCryptBnQw_SwapDwQw, rex::kernel::xboxkrnl::XeCryptBnQw_SwapDwQw_entry)
REX_EXPORT(__imp__XeCryptBnQwNeCompare, rex::kernel::xboxkrnl::XeCryptBnQwNeCompare_entry)
REX_EXPORT(__imp__XeCryptBnQwNeModMul, rex::kernel::xboxkrnl::XeCryptBnQwNeModMul_entry)
REX_EXPORT(__imp__XeCryptBnQwNeModInv, rex::kernel::xboxkrnl::XeCryptBnQwNeModInv_entry)
REX_EXPORT(__imp__XeCryptParveEcb, rex::kernel::xboxkrnl::XeCryptParveEcb_entry)
REX_EXPORT(__imp__XeCryptParveCbcMac, rex::kernel::xboxkrnl::XeCryptParveCbcMac_entry)
REX_EXPORT(__imp__XeCryptChainAndSumMac, rex::kernel::xboxkrnl::XeCryptChainAndSumMac_entry)
REX_EXPORT(__imp__XeCryptRotSumSha, rex::kernel::xboxkrnl::XeCryptRotSumSha_entry)
REX_EXPORT(__imp__XeCryptDesKey, rex::kernel::xboxkrnl::XeCryptDesKey_entry)
REX_EXPORT(__imp__XeCryptDesEcb, rex::kernel::xboxkrnl::XeCryptDesEcb_entry)
REX_EXPORT(__imp__XeCryptDesCbc, rex::kernel::xboxkrnl::XeCryptDesCbc_entry)
REX_EXPORT(__imp__XeCryptDes3Key, rex::kernel::xboxkrnl::XeCryptDes3Key_entry)
REX_EXPORT(__imp__XeCryptDes3Ecb, rex::kernel::xboxkrnl::XeCryptDes3Ecb_entry)
REX_EXPORT(__imp__XeCryptDes3Cbc, rex::kernel::xboxkrnl::XeCryptDes3Cbc_entry)
REX_EXPORT(__imp__XeCryptAesKey, rex::kernel::xboxkrnl::XeCryptAesKey_entry)
REX_EXPORT(__imp__XeCryptAesEcb, rex::kernel::xboxkrnl::XeCryptAesEcb_entry)
REX_EXPORT(__imp__XeCryptAesCbc, rex::kernel::xboxkrnl::XeCryptAesCbc_entry)
REX_EXPORT(__imp__XeCryptAesCreateKeySchedule,
           rex::kernel::xboxkrnl::XeCryptAesCreateKeySchedule_entry)
REX_EXPORT(__imp__XeCryptAesEncryptOne, rex::kernel::xboxkrnl::XeCryptAesEncryptOne_entry)
REX_EXPORT(__imp__XeCryptAesDecryptOne, rex::kernel::xboxkrnl::XeCryptAesDecryptOne_entry)
REX_EXPORT(__imp__XeCryptAesCbcEncrypt, rex::kernel::xboxkrnl::XeCryptAesCbcEncrypt_entry)
REX_EXPORT(__imp__XeCryptAesCbcDecrypt, rex::kernel::xboxkrnl::XeCryptAesCbcDecrypt_entry)
REX_EXPORT(__imp__XeCryptEccGetCurveParameters,
           rex::kernel::xboxkrnl::XeCryptEccGetCurveParameters_entry)
REX_EXPORT(__imp__XeCryptHmacSha, rex::kernel::xboxkrnl::XeCryptHmacSha_entry)
REX_EXPORT(__imp__XeKeysHmacSha, rex::kernel::xboxkrnl::XeKeysHmacSha_entry)
REX_EXPORT(__imp__XeKeysAesCbcUsingKey, rex::kernel::xboxkrnl::XeKeysAesCbcUsingKey_entry)
REX_EXPORT(__imp__XeKeysObscureKey, rex::kernel::xboxkrnl::XeKeysObscureKey_entry)
REX_EXPORT(__imp__XeKeysHmacShaUsingKey, rex::kernel::xboxkrnl::XeKeysHmacShaUsingKey_entry)
REX_EXPORT(__imp__XeKeysGetConsoleCertificate,
           rex::kernel::xboxkrnl::XeKeysGetConsoleCertificate_entry)
REX_EXPORT(__imp__XeKeysConsolePrivateKeySign,
           rex::kernel::xboxkrnl::XeKeysConsolePrivateKeySign_entry)
REX_EXPORT(__imp__XeKeysConsoleSignatureVerification,
           rex::kernel::xboxkrnl::XeKeysConsoleSignatureVerification_entry)
REX_EXPORT(__imp__XeKeysVerifyRSASignature, rex::kernel::xboxkrnl::XeKeysVerifyRSASignature_entry)
REX_EXPORT(__imp__XeKeysVerifyPIRSSignature, rex::kernel::xboxkrnl::XeKeysVerifyPIRSSignature_entry)

REX_EXPORT_STUB(__imp__DevAuthGetStatistics);
REX_EXPORT_STUB(__imp__DevAuthShouldAlwaysEnforce);
