#include "totp/totp.hpp"
#include "totp/error.hpp"
#include "totp/whmac.hpp"
#include <base32/base32.hpp>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <cstring>
#include <cctype>
#include <array>
#include <expected>
#include <string>
#include <string_view>
#include <sstream>
#include <iomanip>
#include <vector>

namespace {
  constexpr int gMinPeriod = 0;
  constexpr int gMaxPeriod = 120;
  constexpr int gMinDigits = 4;
  constexpr int gMaxDigits = 10;
  constexpr size_t gByteSize = 8;
  constexpr int gModStep = 10ULL;
  using namespace totp;

  void secureMemzero(std::vector<uchar>& ptr) {
    for(volatile uchar& ch: ptr) {
      ch = 0;
    }
  }

  constexpr void reverseBytes(long long count, std::array<uchar, gByteSize>& cReverseByteOrder)
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  {
    for (size_t j = 0, i = gByteSize - 1; j < cReverseByteOrder.size(); j++, i--) {
      // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic,cppcoreguidelines-pro-type-reinterpret-cast)
      cReverseByteOrder.at(i) = reinterpret_cast<uchar *>(&count)[j];
    }
  }
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
  {
    for (size_t j = 0; j < C_reverse_byte_order.size(); j++) {
      C_reverse_byte_order.at(j) = reinterpret_cast<uchar *>(&count)[j];
    }
  }
#else
#Error "Unknown endianness"
#endif
}

namespace totp
{
  /*!
   * \brief truncate
   * \param hmac
   * \param digitsLength
   * \param handle
   * \return
   *
   * \callgraph
   */
  int truncate(
      const std::vector<uchar>& hmac,
      int digitsLength,
      const whmac::Handle& handle)
  {
    // take the lower four bits of the last byte
    size_t const hlen = handle.getLen();
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    uint32_t const offset = hmac.at(hlen - 1) & 0x0fU;

    // Starting from the offset, take the successive 4 bytes while stripping the topmost bit to prevent it being handled as a signed integer
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic,modernize-avoid-c-style-cast)
    uint32_t const binCode = (static_cast<uint32_t>(hmac.at(offset) & 0x7fU) << 24U) | (static_cast<uint32_t>(hmac.at(offset + 1) & 0xffU) << 16U) | (static_cast<uint32_t>(hmac.at(offset + 2) & 0xffU) << 8U) | (static_cast<uint32_t>(hmac.at(offset + 3U) & 0xffU));

    uint64_t mod = 1;
    for (int i = 0; i < digitsLength; ++i) {
      mod *= gModStep;
    }
    int const token = static_cast<int>((static_cast<uint64_t>(binCode)) % mod);

    return token;
  }

  /*!
   * \brief normalizeSecret
   * \param str
   * \return
   *
   * \callgraph
   */
  std::string normalizeSecret(std::string_view str)
  {
    auto normStr = std::string{};
    normStr.reserve(str.size());
    for (const char ch : str) {
      if (static_cast<int>(ch) <= -1 || ((::isalnum(ch) == 0) && ch != '='&& ch != ' ')) {
        return {};
      }
      if (ch != ' ') {
        normStr.push_back(
            ::islower(ch) != 0 ? static_cast<char>(::toupper(ch)) : ch
            );
      }
    }
    return normStr;
  }

  /*!
   * \brief computeHmac
   * \param str
   * \param count
   * \param handle
   * \return
   *
   * \callgraph
   */
  std::vector<uchar> computeHmac(
      std::string_view str,
      long long count,
      whmac::Handle& handle)
  {
    const auto normalizedSecret = normalizeSecret(str);
    if (normalizedSecret.empty()) {
      return {};
    }

    base32::Error b32Err{};
    auto secret = base32::decode(normalizedSecret, b32Err);
    if (secret.empty()) {
      return {};
    }

    std::array<uchar, gByteSize> cReverseByteOrder{};
    reverseBytes(count, cReverseByteOrder);

    const auto err = handle.setKey(secret.data(), secret.size());
    if (err != Error::NoError) {
      return {};
    }
    handle.update(cReverseByteOrder.data(), sizeof(cReverseByteOrder));

    size_t const dlen = handle.getLen();

    auto hmac = std::vector<uchar>(dlen, ' ');

    ssize_t const flen = handle.finalize(hmac.data(), dlen);
    if (flen < 0) {
      secureMemzero(hmac);
      return {};
    }

    return hmac;
  }

  /*!
   * \brief finalize
   * \param digitsLength
   * \param tok
   * \return
   *
   * \callgraph
   */
  std::string finalize(
      int digitsLength,
      int tok)
  {
    std::ostringstream oss;
    oss << std::setw(digitsLength) << std::setfill('0') << tok;
    return oss.str();
  }

  /*!
   * \brief checkPeriod
   * \param period
   * \return
   *
   * \callgraph
   */
  Error checkPeriod(int period)
  {
    return (period <= gMinPeriod || period > gMaxPeriod) ? Error::InvalidPeriod : Error::Valid;
  }

  /*!
   * \brief checkOtpLen
   * \param digitsLength
   * \return
   *
   * \callgraph
   */
  Error checkOtpLen(int digitsLength)
  {
    return (digitsLength < gMinDigits || digitsLength > gMaxDigits) ? Error::InvalidDigits : Error::Valid;
  }

  /*!
   * \brief checkAlgo
   * \param algo
   * \return
   *
   * \callgraph
   */
  Error checkAlgo(SHA algo)
  {
    return (algo < SHA::SHA1 || algo > SHA::SHA512) ? Error::InvalidAlgo : Error::Valid;
  }

  std::expected<std::string, Error> getHotp(
      const char *base32EncodedSecret,
      Counter counter,
      DigitsCount digits,
      SHA algo)
  {
    if (checkAlgo(algo) == Error::InvalidAlgo) {
      return std::unexpected(Error::InvalidAlgo);
    }

    if (checkOtpLen (digits.value) == Error::InvalidDigits) {
      return std::unexpected(Error::InvalidDigits);
    }

    if (counter.value < 0) {
      return std::unexpected(Error::InvalidCounter);
    }

    auto handle = whmac::Handle::make(algo);
    if (!handle.has_value()) {
      return std::unexpected(handle.error());
    }

    auto hmac = computeHmac(base32EncodedSecret, counter.value, handle.value());
    if (hmac.empty()) {
      return std::unexpected(Error::WhmacError);
    }

    int const token = truncate(hmac, digits.value, handle.value());

    secureMemzero(hmac);

    return finalize(digits.value, token);
  }

  std::expected<std::string, Error> getTotpAt(
      const char *secret,
      long long time,
      DigitsCount digits,
      Period period,
      SHA algo)
  {
    if (checkOtpLen(digits.value) == Error::InvalidDigits) {
      return std::unexpected(Error::InvalidDigits);
    }

    if (checkPeriod (period.value) == Error::InvalidPeriod) {
      return std::unexpected(Error::InvalidPeriod);
    }

    const auto& totp = getHotp(secret, Counter(time / period.value), digits, algo);
    if (!totp.has_value()) {
      return std::unexpected(totp.error());
    }

    return totp;
  }

  std::expected<std::string, Error> getTotp (
    const char *secret,
    DigitsCount digits,
    Period period,
    SHA algo)
  {
    return getTotpAt (secret, static_cast<long>(time(nullptr)), digits, period, algo);
  }

  std::expected<int64_t, Error> totpToInt(const std::string& otp)
  {
    size_t const len = otp.length();
    if (len < gMinDigits || len > gMaxDigits) {
      return std::unexpected(Error::InvalidUserInput);
    }

    return std::stoll(otp, nullptr);
  }
}
