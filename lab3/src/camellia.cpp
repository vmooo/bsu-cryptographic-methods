#include "camellia/camellia.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <fstream>
#include <string>
#include <utility>

namespace camellia {
namespace {

constexpr std::array<std::uint8_t, 256> kSbox1 = {
    0x70, 0x82, 0x2c, 0xec, 0xb3, 0x27, 0xc0, 0xe5, 0xe4, 0x85, 0x57, 0x35, 0xea, 0x0c, 0xae, 0x41,
    0x23, 0xef, 0x6b, 0x93, 0x45, 0x19, 0xa5, 0x21, 0xed, 0x0e, 0x4f, 0x4e, 0x1d, 0x65, 0x92, 0xbd,
    0x86, 0xb8, 0xaf, 0x8f, 0x7c, 0xeb, 0x1f, 0xce, 0x3e, 0x30, 0xdc, 0x5f, 0x5e, 0xc5, 0x0b, 0x1a,
    0xa6, 0xe1, 0x39, 0xca, 0xd5, 0x47, 0x5d, 0x3d, 0xd9, 0x01, 0x5a, 0xd6, 0x51, 0x56, 0x6c, 0x4d,
    0x8b, 0x0d, 0x9a, 0x66, 0xfb, 0xcc, 0xb0, 0x2d, 0x74, 0x12, 0x2b, 0x20, 0xf0, 0xb1, 0x84, 0x99,
    0xdf, 0x4c, 0xcb, 0xc2, 0x34, 0x7e, 0x76, 0x05, 0x6d, 0xb7, 0xa9, 0x31, 0xd1, 0x17, 0x04, 0xd7,
    0x14, 0x58, 0x3a, 0x61, 0xde, 0x1b, 0x11, 0x1c, 0x32, 0x0f, 0x9c, 0x16, 0x53, 0x18, 0xf2, 0x22,
    0xfe, 0x44, 0xcf, 0xb2, 0xc3, 0xb5, 0x7a, 0x91, 0x24, 0x08, 0xe8, 0xa8, 0x60, 0xfc, 0x69, 0x50,
    0xaa, 0xd0, 0xa0, 0x7d, 0xa1, 0x89, 0x62, 0x97, 0x54, 0x5b, 0x1e, 0x95, 0xe0, 0xff, 0x64, 0xd2,
    0x10, 0xc4, 0x00, 0x48, 0xa3, 0xf7, 0x75, 0xdb, 0x8a, 0x03, 0xe6, 0xda, 0x09, 0x3f, 0xdd, 0x94,
    0x87, 0x5c, 0x83, 0x02, 0xcd, 0x4a, 0x90, 0x33, 0x73, 0x67, 0xf6, 0xf3, 0x9d, 0x7f, 0xbf, 0xe2,
    0x52, 0x9b, 0xd8, 0x26, 0xc8, 0x37, 0xc6, 0x3b, 0x81, 0x96, 0x6f, 0x4b, 0x13, 0xbe, 0x63, 0x2e,
    0xe9, 0x79, 0xa7, 0x8c, 0x9f, 0x6e, 0xbc, 0x8e, 0x29, 0xf5, 0xf9, 0xb6, 0x2f, 0xfd, 0xb4, 0x59,
    0x78, 0x98, 0x06, 0x6a, 0xe7, 0x46, 0x71, 0xba, 0xd4, 0x25, 0xab, 0x42, 0x88, 0xa2, 0x8d, 0xfa,
    0x72, 0x07, 0xb9, 0x55, 0xf8, 0xee, 0xac, 0x0a, 0x36, 0x49, 0x2a, 0x68, 0x3c, 0x38, 0xf1, 0xa4,
    0x40, 0x28, 0xd3, 0x7b, 0xbb, 0xc9, 0x43, 0xc1, 0x15, 0xe3, 0xad, 0xf4, 0x77, 0xc7, 0x80, 0x9e,
};

constexpr std::uint8_t rol8(std::uint8_t value, unsigned bits) noexcept {
    return static_cast<std::uint8_t>((value << bits) | (value >> (8 - bits)));
}

constexpr auto kSbox2 = [] {
    std::array<std::uint8_t, 256> table{};
    for (std::size_t i = 0; i < table.size(); ++i) table[i] = rol8(kSbox1[i], 1);
    return table;
}();

constexpr auto kSbox3 = [] {
    std::array<std::uint8_t, 256> table{};
    for (std::size_t i = 0; i < table.size(); ++i) table[i] = rol8(kSbox1[i], 7);
    return table;
}();

constexpr auto kSbox4 = [] {
    std::array<std::uint8_t, 256> table{};
    for (std::size_t i = 0; i < table.size(); ++i) table[i] = kSbox1[rol8(static_cast<std::uint8_t>(i), 1)];
    return table;
}();

constexpr std::uint64_t kSigma1 = 0xA09E667F3BCC908BULL;
constexpr std::uint64_t kSigma2 = 0xB67AE8584CAA73B2ULL;
constexpr std::uint64_t kSigma3 = 0xC6EF372FE94F82BEULL;
constexpr std::uint64_t kSigma4 = 0x54FF53A5F1D36F1CULL;
constexpr std::uint64_t kSigma5 = 0x10E527FADE682D1DULL;
constexpr std::uint64_t kSigma6 = 0xB05688C2B3E6C1FDULL;

constexpr std::uint64_t load64be(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint64_t>(p[0]) << 56) | (static_cast<std::uint64_t>(p[1]) << 48) |
           (static_cast<std::uint64_t>(p[2]) << 40) | (static_cast<std::uint64_t>(p[3]) << 32) |
           (static_cast<std::uint64_t>(p[4]) << 24) | (static_cast<std::uint64_t>(p[5]) << 16) |
           (static_cast<std::uint64_t>(p[6]) << 8) | static_cast<std::uint64_t>(p[7]);
}

constexpr void store64be(std::uint64_t value, std::uint8_t* p) noexcept {
    p[0] = static_cast<std::uint8_t>(value >> 56);
    p[1] = static_cast<std::uint8_t>(value >> 48);
    p[2] = static_cast<std::uint8_t>(value >> 40);
    p[3] = static_cast<std::uint8_t>(value >> 32);
    p[4] = static_cast<std::uint8_t>(value >> 24);
    p[5] = static_cast<std::uint8_t>(value >> 16);
    p[6] = static_cast<std::uint8_t>(value >> 8);
    p[7] = static_cast<std::uint8_t>(value);
}

constexpr std::uint32_t rotl32(std::uint32_t value, unsigned bits) noexcept {
    return (value << bits) | (value >> (32 - bits));
}

}  // namespace

Error::Error(ErrorCode code, std::string message)
    : std::runtime_error(std::move(message)), code_(code) {}

Mode parseMode(std::string_view text) {
    std::string lower;
    lower.reserve(text.size());
    for (char c : text) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));

    if (lower == "ecb") return Mode::ecb;
    if (lower == "cbc") return Mode::cbc;
    if (lower == "cfb" || lower == "cfb128") return Mode::cfb;
    if (lower == "ofb" || lower == "ofb128") return Mode::ofb;
    if (lower == "ctr") return Mode::ctr;
    throw Error(ErrorCode::invalid_mode, "unknown mode '" + std::string(text) +
                                             "' (expected ECB, CBC, CFB, OFB or CTR)");
}

Padding parsePadding(std::string_view text) {
    std::string normalized;
    normalized.reserve(text.size());
    for (char c : text) {
        const auto ch = static_cast<unsigned char>(c);
        if (std::isalnum(ch)) normalized.push_back(static_cast<char>(std::tolower(ch)));
    }

    if (normalized.empty() || normalized == "none") return Padding::none;
    if (normalized == "pkcs7" || normalized == "pkcs5") return Padding::pkcs7;
    if (normalized == "ansix923" || normalized == "ansi923") return Padding::ansi_x923;
    if (normalized == "iso10126") return Padding::iso10126;
    if (normalized == "iso7816" || normalized == "iso78164" || normalized == "isoiec78164")
        return Padding::iso7816_4;
    throw Error(ErrorCode::invalid_padding,
                "unknown padding '" + std::string(text) +
                    "' (expected PKCS7, ANSI-X923, ISO10126, ISO7816-4 or NONE)");
}

Direction parseDirection(std::string_view text) {
    std::string lower;
    lower.reserve(text.size());
    for (char c : text) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if (lower == "encrypt" || lower == "enc" || lower == "e") return Direction::encrypt;
    if (lower == "decrypt" || lower == "dec" || lower == "d") return Direction::decrypt;
    throw Error(ErrorCode::invalid_mode,
                "unknown action '" + std::string(text) + "' (expected encrypt or decrypt)");
}

std::string_view modeName(Mode mode) noexcept {
    switch (mode) {
        case Mode::ecb: return "ECB";
        case Mode::cbc: return "CBC";
        case Mode::cfb: return "CFB";
        case Mode::ofb: return "OFB";
        case Mode::ctr: return "CTR";
    }
    return "?";
}

std::string_view paddingName(Padding padding) noexcept {
    switch (padding) {
        case Padding::none: return "NONE";
        case Padding::pkcs7: return "PKCS7";
        case Padding::ansi_x923: return "ANSI-X923";
        case Padding::iso10126: return "ISO10126";
        case Padding::iso7816_4: return "ISO7816-4";
    }
    return "?";
}

std::string_view directionName(Direction direction) noexcept {
    return direction == Direction::encrypt ? "encrypt" : "decrypt";
}

bool modeUsesIv(Mode mode) noexcept {
    return mode != Mode::ecb;
}

bool modeRequiresPadding(Mode mode) noexcept {
    return mode == Mode::ecb || mode == Mode::cbc;
}

RandomFiller systemRandomFiller() {
    return [](std::span<std::uint8_t> buffer) {
        std::ifstream random("/dev/urandom", std::ios::binary);
        if (!random) {
            throw Error(ErrorCode::io_error, "cannot open /dev/urandom for random padding");
        }
        random.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        if (!random) {
            throw Error(ErrorCode::io_error, "cannot read random bytes from /dev/urandom");
        }
    };
}

Camellia::Camellia(std::span<const std::uint8_t> key) {
    keySize_ = key.size();
    if (keySize_ != 16 && keySize_ != 24 && keySize_ != 32) {
        throw Error(ErrorCode::invalid_key_length,
                    "invalid key length " + std::to_string(keySize_) +
                        " bytes (Camellia accepts 16, 24 or 32 bytes)");
    }

    U128 kl{load64be(key.data()), load64be(key.data() + 8)};
    U128 kr{};
    if (keySize_ == 24) {
        kr.hi = load64be(key.data() + 16);
        kr.lo = ~kr.hi;
    } else if (keySize_ == 32) {
        kr.hi = load64be(key.data() + 16);
        kr.lo = load64be(key.data() + 24);
    }

    const U128 t = {kl.hi ^ kr.hi, kl.lo ^ kr.lo};
    std::uint64_t d1 = t.hi;
    std::uint64_t d2 = t.lo;
    d2 ^= f(d1, kSigma1);
    d1 ^= f(d2, kSigma2);
    d1 ^= kl.hi;
    d2 ^= kl.lo;
    d2 ^= f(d1, kSigma3);
    d1 ^= f(d2, kSigma4);
    const U128 ka{d1, d2};

    d1 = ka.hi ^ kr.hi;
    d2 = ka.lo ^ kr.lo;
    d2 ^= f(d1, kSigma5);
    d1 ^= f(d2, kSigma6);
    const U128 kb{d1, d2};

    const auto rot = [](U128 value, unsigned bits) { return rotl128(value, bits); };
    const auto hi = [](U128 value) { return value.hi; };
    const auto lo = [](U128 value) { return value.lo; };

    if (keySize_ == 16) {
        encrypt_.rounds = 18;
        encrypt_.flLayers = 2;
        encrypt_.kw = {hi(rot(kl, 0)), lo(rot(kl, 0)), hi(rot(ka, 111)), lo(rot(ka, 111))};
        encrypt_.k = {
            hi(rot(ka, 0)),   lo(rot(ka, 0)),   hi(rot(kl, 15)),  lo(rot(kl, 15)),
            hi(rot(ka, 15)),  lo(rot(ka, 15)),  hi(rot(kl, 45)),  lo(rot(kl, 45)),
            hi(rot(ka, 45)),  lo(rot(kl, 60)),  hi(rot(ka, 60)),  lo(rot(ka, 60)),
            hi(rot(kl, 94)),  lo(rot(kl, 94)),  hi(rot(ka, 94)),  lo(rot(ka, 94)),
            hi(rot(kl, 111)), lo(rot(kl, 111)),
        };
        encrypt_.ke = {hi(rot(ka, 30)), lo(rot(ka, 30)), hi(rot(kl, 77)), lo(rot(kl, 77))};
    } else {
        encrypt_.rounds = 24;
        encrypt_.flLayers = 3;
        encrypt_.kw = {hi(rot(kl, 0)), lo(rot(kl, 0)), hi(rot(kb, 111)), lo(rot(kb, 111))};
        encrypt_.k = {
            hi(rot(kb, 0)),   lo(rot(kb, 0)),   hi(rot(kr, 15)),  lo(rot(kr, 15)),
            hi(rot(ka, 15)),  lo(rot(ka, 15)),  hi(rot(kb, 30)),  lo(rot(kb, 30)),
            hi(rot(kl, 45)),  lo(rot(kl, 45)),  hi(rot(ka, 45)),  lo(rot(ka, 45)),
            hi(rot(kr, 60)),  lo(rot(kr, 60)),  hi(rot(kb, 60)),  lo(rot(kb, 60)),
            hi(rot(kl, 77)),  lo(rot(kl, 77)),  hi(rot(kr, 94)),  lo(rot(kr, 94)),
            hi(rot(ka, 94)),  lo(rot(ka, 94)),  hi(rot(kl, 111)), lo(rot(kl, 111)),
        };
        encrypt_.ke = {hi(rot(kr, 30)), lo(rot(kr, 30)), hi(rot(kl, 60)), lo(rot(kl, 60)),
                       hi(rot(ka, 77)), lo(rot(ka, 77))};
    }

    decrypt_.rounds = encrypt_.rounds;
    decrypt_.flLayers = encrypt_.flLayers;
    decrypt_.kw = {encrypt_.kw[2], encrypt_.kw[3], encrypt_.kw[0], encrypt_.kw[1]};
    for (std::size_t i = 0; i < encrypt_.rounds; ++i) {
        decrypt_.k[i] = encrypt_.k[encrypt_.rounds - 1 - i];
    }
    const std::size_t flKeys = 2 * encrypt_.flLayers;
    for (std::size_t i = 0; i < flKeys; ++i) {
        decrypt_.ke[i] = encrypt_.ke[flKeys - 1 - i];
    }
}

Camellia::U128 Camellia::rotl128(U128 value, unsigned bits) noexcept {
    bits %= 128;
    if (bits == 0) return value;
    if (bits == 64) return {value.lo, value.hi};
    if (bits < 64) {
        return {(value.hi << bits) | (value.lo >> (64 - bits)),
                (value.lo << bits) | (value.hi >> (64 - bits))};
    }
    bits -= 64;
    return {(value.lo << bits) | (value.hi >> (64 - bits)),
            (value.hi << bits) | (value.lo >> (64 - bits))};
}

std::uint64_t Camellia::f(std::uint64_t input, std::uint64_t key) noexcept {
    const std::uint64_t x = input ^ key;
    const std::array<std::uint8_t, 8> t = {
        kSbox1[(x >> 56) & 0xff], kSbox2[(x >> 48) & 0xff], kSbox3[(x >> 40) & 0xff],
        kSbox4[(x >> 32) & 0xff], kSbox2[(x >> 24) & 0xff], kSbox3[(x >> 16) & 0xff],
        kSbox4[(x >> 8) & 0xff],  kSbox1[x & 0xff],
    };
    const auto y1 = static_cast<std::uint64_t>(t[0] ^ t[2] ^ t[3] ^ t[5] ^ t[6] ^ t[7]);
    const auto y2 = static_cast<std::uint64_t>(t[0] ^ t[1] ^ t[3] ^ t[4] ^ t[6] ^ t[7]);
    const auto y3 = static_cast<std::uint64_t>(t[0] ^ t[1] ^ t[2] ^ t[4] ^ t[5] ^ t[7]);
    const auto y4 = static_cast<std::uint64_t>(t[1] ^ t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[6]);
    const auto y5 = static_cast<std::uint64_t>(t[0] ^ t[1] ^ t[5] ^ t[6] ^ t[7]);
    const auto y6 = static_cast<std::uint64_t>(t[1] ^ t[2] ^ t[4] ^ t[6] ^ t[7]);
    const auto y7 = static_cast<std::uint64_t>(t[2] ^ t[3] ^ t[4] ^ t[5] ^ t[7]);
    const auto y8 = static_cast<std::uint64_t>(t[0] ^ t[3] ^ t[4] ^ t[5] ^ t[6]);
    return (y1 << 56) | (y2 << 48) | (y3 << 40) | (y4 << 32) | (y5 << 24) | (y6 << 16) | (y7 << 8) | y8;
}

std::uint64_t Camellia::fl(std::uint64_t input, std::uint64_t key) noexcept {
    auto x1 = static_cast<std::uint32_t>(input >> 32);
    auto x2 = static_cast<std::uint32_t>(input);
    const auto k1 = static_cast<std::uint32_t>(key >> 32);
    const auto k2 = static_cast<std::uint32_t>(key);
    x2 ^= rotl32(x1 & k1, 1);
    x1 ^= (x2 | k2);
    return (static_cast<std::uint64_t>(x1) << 32) | x2;
}

std::uint64_t Camellia::flinv(std::uint64_t input, std::uint64_t key) noexcept {
    auto y1 = static_cast<std::uint32_t>(input >> 32);
    auto y2 = static_cast<std::uint32_t>(input);
    const auto k1 = static_cast<std::uint32_t>(key >> 32);
    const auto k2 = static_cast<std::uint32_t>(key);
    y1 ^= (y2 | k2);
    y2 ^= rotl32(y1 & k1, 1);
    return (static_cast<std::uint64_t>(y1) << 32) | y2;
}

Block Camellia::crypt(const Block& input, const Schedule& schedule) const {
    U128 data{load64be(input.data()), load64be(input.data() + 8)};
    data.hi ^= schedule.kw[0];
    data.lo ^= schedule.kw[1];

    for (std::size_t round = 0; round < schedule.rounds; ++round) {
        if ((round & 1U) == 0) {
            data.lo ^= f(data.hi, schedule.k[round]);
        } else {
            data.hi ^= f(data.lo, schedule.k[round]);
        }
        const std::size_t completed = round + 1;
        if (completed % 6 == 0 && completed / 6 <= schedule.flLayers) {
            const std::size_t layer = completed / 6 - 1;
            data.hi = fl(data.hi, schedule.ke[2 * layer]);
            data.lo = flinv(data.lo, schedule.ke[2 * layer + 1]);
        }
    }

    data.lo ^= schedule.kw[2];
    data.hi ^= schedule.kw[3];

    Block output{};
    store64be(data.lo, output.data());
    store64be(data.hi, output.data() + 8);
    return output;
}

Block Camellia::encryptBlock(const Block& plaintext) const { return crypt(plaintext, encrypt_); }

Block Camellia::decryptBlock(const Block& ciphertext) const { return crypt(ciphertext, decrypt_); }

void Camellia::encryptBlock(const std::uint8_t* plaintext, std::uint8_t* ciphertext) const {
    Block in{};
    std::copy_n(plaintext, kBlockSize, in.begin());
    const Block out = encryptBlock(in);
    std::copy(out.begin(), out.end(), ciphertext);
}

void Camellia::decryptBlock(const std::uint8_t* ciphertext, std::uint8_t* plaintext) const {
    Block in{};
    std::copy_n(ciphertext, kBlockSize, in.begin());
    const Block out = decryptBlock(in);
    std::copy(out.begin(), out.end(), plaintext);
}

}  // namespace camellia
