#include "camellia/selftest.hpp"

#include "camellia/camellia.hpp"
#include "camellia/modes.hpp"
#include "camellia/padding.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace camellia {
namespace {

constexpr std::uint64_t kSelfTestSeed = 0xC0FFEE123456789ULL;

using ByteVector = std::vector<std::uint8_t>;

ByteVector fromHex(std::string_view text) {
    if (text.size() % 2 != 0) throw std::runtime_error("odd hex string in self-test");
    ByteVector result;
    result.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const auto nibble = [](char c) -> unsigned {
            if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
            throw std::runtime_error("invalid hex digit in self-test");
        };
        result.push_back(static_cast<std::uint8_t>((nibble(text[i]) << 4) | nibble(text[i + 1])));
    }
    return result;
}

std::string toHex(std::span<const std::uint8_t> bytes) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::uint8_t byte : bytes) out << std::setw(2) << static_cast<unsigned>(byte);
    return out.str();
}

std::string preview(std::span<const std::uint8_t> bytes, std::size_t limit = 12) {
    if (bytes.size() <= limit) return toHex(bytes);
    return toHex(bytes.first(limit)) + "...(" + std::to_string(bytes.size()) + " bytes)";
}

[[noreturn]] void fail(const std::string& message) { throw std::runtime_error(message); }

void require(bool condition, const std::string& message) {
    if (!condition) fail(message);
}

template <typename A, typename B>
void requireEqual(const A& actual, const B& expected, const std::string& message) {
    if (!(actual == expected)) fail(message);
}

template <typename F>
void requireError(ErrorCode expected, F&& function, const std::string& what) {
    try {
        function();
    } catch (const Error& error) {
        if (error.code() != expected) {
            fail(what + ": wrong error code (expected " + std::to_string(static_cast<int>(expected)) +
                 ", got " + std::to_string(static_cast<int>(error.code())) + ": " + error.what() + ")");
        }
        return;
    } catch (const std::exception& error) {
        fail(what + ": unexpected exception: " + error.what());
    }
    fail(what + ": expected an error, but the call succeeded");
}

class Rng {
public:
    explicit Rng(std::uint64_t seed) : engine_(seed) {}

    std::uint64_t next() { return engine_(); }

    std::size_t range(std::size_t low, std::size_t high) {
        return std::uniform_int_distribution<std::size_t>(low, high)(engine_);
    }

    ByteVector bytes(std::size_t count) {
        ByteVector result(count);
        for (auto& byte : result) byte = static_cast<std::uint8_t>(engine_());
        return result;
    }

    std::uint8_t byte() { return static_cast<std::uint8_t>(engine_()); }

private:
    std::mt19937_64 engine_;
};

struct Runner {
    explicit Runner(bool verboseOutput) : verbose(verboseOutput) {}

    void execute(const std::string& name, const std::string& parameters,
                 const std::function<void()>& body) {
        ++total;
        try {
            body();
            if (verbose) std::cout << "[PASS] " << name << " (" << parameters << ")\n";
        } catch (const std::exception& error) {
            ++failed;
            std::ostringstream line;
            line << name << " [" << parameters << "]: " << error.what();
            failures.push_back(line.str());
            std::cout << "[FAIL] " << line.str() << "\n";
        }
    }

    bool verbose = false;
    std::size_t total = 0;
    std::size_t failed = 0;
    std::size_t dynamicTrials = 0;
    std::vector<std::string> failures;
};

struct CipherVector {
    const char* key;
    const char* plaintext;
    const char* ciphertext;
    const char* source;
};

const std::array<CipherVector, 11> kCipherVectors = {{
    {"0123456789abcdeffedcba9876543210", "0123456789abcdeffedcba9876543210",
     "67673138549669730857065648eabe43", "RFC 3713 Appendix A, 128-bit key"},
    {"0123456789abcdeffedcba98765432100011223344556677",
     "0123456789abcdeffedcba9876543210", "b4993401b3e996f84ee5cee7d79b09b9",
     "RFC 3713 Appendix A, 192-bit key"},
    {"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
     "0123456789abcdeffedcba9876543210", "9acc237dff16d76c20ef7c919e3a7509",
     "RFC 3713 Appendix A, 256-bit key"},
    {"000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
     "77cf412067af8270613529149919546f", "OpenSSL 3.5.9 / RFC 3713 vector set, 128-bit key"},
    {"000102030405060708090a0b0c0d0e0f1011121314151617",
     "00112233445566778899aabbccddeeff", "b22f3c36b72d31329eee8addc2906c68",
     "OpenSSL 3.5.9 / RFC 3713 vector set, 192-bit key"},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "00112233445566778899aabbccddeeff", "2edf1f3418d53b88841fc8985fb1ecf2",
     "OpenSSL 3.5.9 / RFC 3713 vector set, 256-bit key"},
    {"2b7e151628aed2a6abf7158809cf4f3c", "6bc1bee22e409f96e93d7e117393172a",
     "432fc5dcd628115b7c388d770b270c96", "OpenSSL 3.5.9 Camellia test vectors, 128-bit key"},
    {"2b7e151628aed2a6abf7158809cf4f3c", "ae2d8a571e03ac9c9eb76fac45af8e51",
     "0be1f14023782a22e8384c5abb7fab2b", "OpenSSL 3.5.9 Camellia test vectors, 128-bit key"},
    {"2b7e151628aed2a6abf7158809cf4f3c", "30c81c46a35ce411e5fbc1191a0a52ef",
     "a0a1abcd1893ab6fe0fe5b65df5f8636", "OpenSSL 3.5.9 Camellia test vectors, 128-bit key"},
    {"8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
     "6bc1bee22e409f96e93d7e117393172a", "cccc6c4e138b45848514d48d0d3439d3",
     "OpenSSL 3.5.9 Camellia test vectors, 192-bit key"},
    {"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
     "6bc1bee22e409f96e93d7e117393172a", "befd219b112fa00098919cd101c9ccfa",
     "OpenSSL 3.5.9 Camellia test vectors, 256-bit key"},
}};

struct ModeVector {
    Mode mode;
    Padding padding;
    const char* key;
    const char* iv;
    const char* plaintext;
    const char* ciphertext;
    const char* source;
};

const std::array<ModeVector, 5> kModeVectors = {{
    {Mode::ecb, Padding::pkcs7, "2b7e151628aed2a6abf7158809cf4f3c", "",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52ef",
     "432fc5dcd628115b7c388d770b270c960be1f14023782a22e8384c5abb7fab2b"
     "a0a1abcd1893ab6fe0fe5b65df5f86367e70914bf16a5bf966369711dfeb46ef",
     "OpenSSL 3.5.9: 3 blocks + PKCS#7 block"},
    {Mode::cbc, Padding::pkcs7, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52ef",
     "1607cf494b36bbf00daeb0b503c831aba2f2cf671629ef7840c5a5dfb5074887"
     "0f06165008cf8b8b5a63586362543e54f409e9a9ddfad1080d5196f9db73579a",
     "OpenSSL 3.5.9: CBC + PKCS#7"},
    {Mode::cfb, Padding::none, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
     "14f7646187817eb586599146b82bd719a53d28bb82df741103ea4f921a44880b"
     "9c2157a664626d1def9ea420fde69b96742a25f0542340c7baef24ca8482bb09",
     "OpenSSL 3.5.9: CFB128 (full-block feedback)"},
    {Mode::ofb, Padding::none, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
     "14f7646187817eb586599146b82bd719973291716c4d82d01a079e6df700e6eb"
     "0ef0603e2ee534c174f44a8678a01f5ba9978a354c35c7a052c38218183cbe71",
     "OpenSSL 3.5.9: OFB128"},
    {Mode::ctr, Padding::none, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52ef",
     "e37e17b3b2c4315584f2f62abfd38e1a01abcd7096c85910eeab02e0586cf5b2"
     "40bc7cdc227f10d5a192f8bb15ace2e9",
     "Independent Python/OpenSSL block reference: STB CTR convention"},
}};

ByteVector makePattern(std::size_t length, std::size_t variant) {
    ByteVector result(length);
    for (std::size_t i = 0; i < length; ++i) {
        switch (variant % 4) {
            case 0: result[i] = 0x00; break;
            case 1: result[i] = 0xff; break;
            case 2: result[i] = static_cast<std::uint8_t>(i % 16); break;
            case 3:
                result[i] = static_cast<std::uint8_t>((i * 37 + (i % 2 == 0 ? 0x00 : 0x80)) & 0xff);
                break;
        }
    }
    if (length > 0 && variant % 4 == 3) result.back() = (variant / 4) % 2 == 0 ? 0x00 : 0x80;
    return result;
}

std::string comboName(Mode mode, Padding padding) {
    return std::string(modeName(mode)) + "-" + std::string(paddingName(padding));
}

void testCipherVectors(Runner& runner) {
    for (std::size_t i = 0; i < kCipherVectors.size(); ++i) {
        const auto& vector = kCipherVectors[i];
        const std::string params =
            "vector=" + std::to_string(i) + " source=" + vector.source + " key=" +
            std::string(vector.key);
        const ByteVector key = fromHex(vector.key);
        const ByteVector plaintext = fromHex(vector.plaintext);
        const ByteVector ciphertext = fromHex(vector.ciphertext);

        runner.execute("cipher.static.encrypt", params, [&] {
            Camellia cipher(key);
            requireEqual(plaintext.size(), std::size_t{16}, "test vector plaintext must be 16 bytes");
            Block block{};
            std::copy(plaintext.begin(), plaintext.end(), block.begin());
            const Block actual = cipher.encryptBlock(block);
            requireEqual(toHex(actual), toHex(ciphertext), "E_K(P) differs from the published vector");
        });

        runner.execute("cipher.static.decrypt", params, [&] {
            Camellia cipher(key);
            Block block{};
            std::copy(ciphertext.begin(), ciphertext.end(), block.begin());
            const Block actual = cipher.decryptBlock(block);
            requireEqual(toHex(actual), toHex(plaintext), "D_K(C) differs from the published vector");
        });
    }
}

void testModeVectors(Runner& runner) {
    for (const auto& vector : kModeVectors) {
        const std::string params = std::string("mode=") + std::string(modeName(vector.mode)) +
                                   " padding=" + std::string(paddingName(vector.padding)) +
                                   " source=" + vector.source;
        const ByteVector key = fromHex(vector.key);
        const ByteVector iv = fromHex(vector.iv);
        const ByteVector plaintext = fromHex(vector.plaintext);
        const ByteVector ciphertext = fromHex(vector.ciphertext);

        runner.execute("mode.static.encrypt", params, [&] {
            Camellia cipher(key);
            const ByteVector actual = encrypt(cipher, vector.mode, vector.padding, plaintext, iv);
            requireEqual(toHex(actual), toHex(ciphertext), "mode encryption differs from the reference");
        });

        runner.execute("mode.static.decrypt", params, [&] {
            Camellia cipher(key);
            const ByteVector actual = decrypt(cipher, vector.mode, vector.padding, ciphertext, iv);
            requireEqual(toHex(actual), toHex(plaintext), "mode decryption differs from the reference");
        });
    }
}

void testPadding(Runner& runner) {
    const ByteVector message = {0x01, 0x02, 0x03};
    const RandomFiller filler = [](std::span<std::uint8_t> bytes) {
        std::fill(bytes.begin(), bytes.end(), std::uint8_t{0xaa});
    };

    struct Expected {
        Padding padding;
        const char* hex;
    };
    const std::array<Expected, 4> expected = {{
        {Padding::pkcs7, "0102030d0d0d0d0d0d0d0d0d0d0d0d0d"},
        {Padding::ansi_x923, "0102030000000000000000000000000d"},
        {Padding::iso10126, "010203aaaaaaaaaaaaaaaaaaaaaaaa0d"},
        {Padding::iso7816_4, "01020380000000000000000000000000"},
    }};

    for (const auto& item : expected) {
        const std::string params = std::string("padding=") + std::string(paddingName(item.padding)) +
                                   " L=3 B=16";
        const ByteVector wanted = fromHex(item.hex);
        runner.execute("padding.add.known", params, [&] {
            requireEqual(toHex(pad(message, item.padding, filler)), toHex(wanted),
                         "padded byte sequence differs");
        });
        runner.execute("padding.remove.known", params, [&] {
            requireEqual(toHex(unpad(wanted, item.padding)), toHex(message),
                         "unpadded byte sequence differs");
            requireEqual(toHex(unpad(pad(message, item.padding, filler), item.padding)), toHex(message),
                         "round-trip of padding differs");
        });
    }

    runner.execute("padding.exact_block", "L=16 B=16, all methods", [&] {
        const ByteVector block = makePattern(16, 2);
        const auto pkcs7 = pad(block, Padding::pkcs7, filler);
        requireEqual(pkcs7.size(), std::size_t{32}, "exact block must receive a full padding block");
        require(std::all_of(pkcs7.begin() + 16, pkcs7.end(),
                            [](std::uint8_t b) { return b == 0x10; }),
                "PKCS#7 full padding block is not 16 x 0x10");
        const auto iso = pad(block, Padding::iso7816_4, filler);
        requireEqual(iso.size(), std::size_t{32}, "ISO 7816-4 exact block length");
        requireEqual(iso[16], std::uint8_t{0x80}, "ISO 7816-4 marker");
        require(std::all_of(iso.begin() + 17, iso.end(), [](std::uint8_t b) { return b == 0; }),
                "ISO 7816-4 trailing bytes are not zero");
    });

    runner.execute("padding.single_byte", "L=15 B=16, all methods", [&] {
        const ByteVector shortMessage = makePattern(15, 2);
        for (Padding padding : {Padding::pkcs7, Padding::ansi_x923, Padding::iso10126,
                                Padding::iso7816_4}) {
            const auto padded = pad(shortMessage, padding, filler);
            requireEqual(padded.size(), std::size_t{16}, "p=1 must add exactly one byte");
            const std::uint8_t expectedLast = padding == Padding::iso7816_4 ? 0x80 : 0x01;
            requireEqual(padded.back(), expectedLast, "p=1 padding byte differs");
            requireEqual(toHex(unpad(padded, padding)), toHex(shortMessage),
                         "p=1 unpadding differs");
        }
    });
}

void testNegativeCases(Runner& runner) {
    const ByteVector key = fromHex("000102030405060708090a0b0c0d0e0f");
    const ByteVector iv = fromHex("000102030405060708090a0b0c0d0e0f");
    const Camellia cipher(key);

    runner.execute("negative.key_length", "lengths 0,15,17,23,25,31,33", [&] {
        for (std::size_t length : {0, 15, 17, 23, 25, 31, 33}) {
            const ByteVector badKey(length);
            requireError(ErrorCode::invalid_key_length, [&] { Camellia bad(badKey); },
                         "key length " + std::to_string(length));
        }
    });

    runner.execute("negative.iv_length", "modes CBC/CFB/OFB/CTR, lengths 0,15,17", [&] {
        for (Mode mode : {Mode::cbc, Mode::cfb, Mode::ofb, Mode::ctr}) {
            for (std::size_t length : {0, 15, 17}) {
                const ByteVector badIv(length);
                requireError(ErrorCode::invalid_iv_length,
                             [&] { raw::encrypt(cipher, mode, std::span<const std::uint8_t>{}, badIv); },
                             std::string(modeName(mode)) + " IV length " + std::to_string(length));
            }
        }
    });

    runner.execute("negative.parse", "unknown mode/action/padding", [&] {
        requireError(ErrorCode::invalid_mode, [] { (void)parseMode("XTS"); }, "unknown mode");
        requireError(ErrorCode::invalid_mode, [] { (void)parseDirection("sign"); }, "unknown action");
        requireError(ErrorCode::invalid_padding, [] { (void)parsePadding("PKCS9"); },
                     "unknown padding");
    });

    runner.execute("negative.combination", "each forbidden mode/padding pair", [&] {
        const ByteVector message(16, 0x42);
        requireError(ErrorCode::invalid_combination,
                     [&] { (void)encrypt(cipher, Mode::ecb, Padding::none, message, {}); },
                     "ECB without padding");
        requireError(ErrorCode::invalid_combination,
                     [&] { (void)encrypt(cipher, Mode::cbc, Padding::none, message, iv); },
                     "CBC without padding");
        requireError(ErrorCode::invalid_combination,
                     [&] { (void)encrypt(cipher, Mode::cfb, Padding::pkcs7, message, iv); },
                     "CFB with padding");
        requireError(ErrorCode::invalid_combination,
                     [&] { (void)encrypt(cipher, Mode::ofb, Padding::ansi_x923, message, iv); },
                     "OFB with padding");
        requireError(ErrorCode::invalid_combination,
                     [&] { (void)encrypt(cipher, Mode::ctr, Padding::iso10126, message, iv); },
                     "CTR with padding");
    });

    runner.execute("negative.ciphertext_length", "empty/non-multiple ECB/CBC", [&] {
        requireError(ErrorCode::empty_ciphertext,
                     [&] { (void)decrypt(cipher, Mode::ecb, Padding::pkcs7, {}, {}); },
                     "empty ECB ciphertext");
        requireError(ErrorCode::empty_ciphertext,
                     [&] { (void)decrypt(cipher, Mode::cbc, Padding::pkcs7, {}, iv); },
                     "empty CBC ciphertext");
        for (std::size_t length : {1, 15, 17, 31, 33}) {
            const ByteVector bad(length, 0x11);
            requireError(ErrorCode::invalid_ciphertext_length,
                         [&] { (void)decrypt(cipher, Mode::ecb, Padding::pkcs7, bad, {}); },
                         "ECB ciphertext length " + std::to_string(length));
            requireError(ErrorCode::invalid_ciphertext_length,
                         [&] { (void)decrypt(cipher, Mode::cbc, Padding::pkcs7, bad, iv); },
                         "CBC ciphertext length " + std::to_string(length));
        }
    });

    runner.execute("negative.padding", "malformed PKCS7/ANSI/ISO10126/ISO7816", [&] {
        requireError(ErrorCode::padding_error, [] { (void)unpad(ByteVector(16, 0), Padding::pkcs7); },
                     "PKCS#7 length 0");
        ByteVector pkcsBad(16, 0);
        pkcsBad.back() = 17;
        requireError(ErrorCode::padding_error, [&] { (void)unpad(pkcsBad, Padding::pkcs7); },
                     "PKCS#7 length 17");
        ByteVector pkcsMismatch(16, 0);
        pkcsMismatch[14] = 0x03;
        pkcsMismatch[15] = 0x02;
        requireError(ErrorCode::padding_error, [&] { (void)unpad(pkcsMismatch, Padding::pkcs7); },
                     "PKCS#7 filler mismatch");

        ByteVector ansiBad(16, 0);
        ansiBad[12] = 0x01;
        ansiBad[15] = 0x04;
        requireError(ErrorCode::padding_error, [&] { (void)unpad(ansiBad, Padding::ansi_x923); },
                     "ANSI X.923 non-zero filler");
        ByteVector ansiZero(16, 0);
        requireError(ErrorCode::padding_error, [&] { (void)unpad(ansiZero, Padding::ansi_x923); },
                     "ANSI X.923 length 0");

        requireError(ErrorCode::padding_error,
                     [&] { (void)unpad(ByteVector(16, 0), Padding::iso10126); },
                     "ISO 10126 length 0");
        ByteVector isoLength(16, 0);
        isoLength.back() = 17;
        requireError(ErrorCode::padding_error, [&] { (void)unpad(isoLength, Padding::iso10126); },
                     "ISO 10126 length 17");
        std::vector<std::uint8_t> isoValid(16);
        for (std::size_t i = 0; i < 13; ++i) isoValid[i] = static_cast<std::uint8_t>(0x30 + i);
        isoValid[13] = 0xde;
        isoValid[14] = 0xad;
        isoValid[15] = 0x03;
        const auto isoPlain = unpad(isoValid, Padding::iso10126);
        requireEqual(isoPlain.size(), std::size_t{13}, "ISO 10126 output length");
        requireEqual(toHex(isoPlain), toHex(std::span<const std::uint8_t>(isoValid).first(13)),
                     "ISO 10126 must ignore filler byte values");

        requireError(ErrorCode::padding_error,
                     [] { (void)unpad(ByteVector(16, 0), Padding::iso7816_4); },
                     "ISO 7816-4 missing 0x80 marker");
        ByteVector markerBad(16, 0);
        markerBad[5] = 0x80;
        markerBad[6] = 0x01;
        requireError(ErrorCode::padding_error, [&] { (void)unpad(markerBad, Padding::iso7816_4); },
                     "ISO 7816-4 non-zero after marker");
        requireError(ErrorCode::padding_error,
                     [] { (void)unpad(ByteVector{}, Padding::pkcs7); }, "empty padded input");
        requireError(ErrorCode::padding_error,
                     [] { (void)unpad(ByteVector(15, 0), Padding::pkcs7); },
                     "padded input not a multiple of B");
        const ByteVector message = {0x01};
        requireError(ErrorCode::invalid_padding,
                     [&] { (void)pad(message, Padding::none, {}); }, "pad with NONE");
    });
}

void testDynamic(Runner& runner) {
    struct Combination {
        Mode mode;
        Padding padding;
    };
    const std::array<Combination, 11> combinations = {{
        {Mode::ecb, Padding::pkcs7},   {Mode::ecb, Padding::ansi_x923},
        {Mode::ecb, Padding::iso10126}, {Mode::ecb, Padding::iso7816_4},
        {Mode::cbc, Padding::pkcs7},   {Mode::cbc, Padding::ansi_x923},
        {Mode::cbc, Padding::iso10126}, {Mode::cbc, Padding::iso7816_4},
        {Mode::cfb, Padding::none},    {Mode::ofb, Padding::none},
        {Mode::ctr, Padding::none},
    }};

    for (std::size_t index = 0; index < combinations.size(); ++index) {
        const auto [mode, padding] = combinations[index];
        const std::uint64_t seed =
            kSelfTestSeed ^ (static_cast<std::uint64_t>(index + 1) * 0x9E3779B97F4A7C15ULL);
        const std::string params = "seed=" + std::to_string(seed) + " trials=100 L=0..64B";
        runner.execute("dynamic." + comboName(mode, padding), params, [&] {
            Rng rng(seed);
            for (int trial = 0; trial < 100; ++trial) {
                const std::size_t keyLength = 16 + 8 * rng.range(0, 2);
                const ByteVector keyBytes = rng.bytes(keyLength);
                const Camellia cipher(keyBytes);
                const std::size_t length = rng.range(0, 64 * kBlockSize);
                const ByteVector message = rng.bytes(length);
                const ByteVector ivBytes = modeUsesIv(mode) ? rng.bytes(kBlockSize) : ByteVector{};
                const std::uint8_t fill = static_cast<std::uint8_t>(0x80 + trial);
                const RandomFiller filler = [fill](std::span<std::uint8_t> bytes) {
                    std::fill(bytes.begin(), bytes.end(), fill);
                };
                ++runner.dynamicTrials;

                const ByteVector ciphertext = encrypt(cipher, mode, padding, message, ivBytes, filler);
                const std::size_t expectedLength =
                    modeRequiresPadding(mode)
                        ? kBlockSize * (message.size() / kBlockSize + 1)
                        : message.size();
                if (ciphertext.size() != expectedLength) {
                    std::ostringstream detail;
                    detail << "trial=" << trial << " key=" << toHex(keyBytes)
                           << " iv=" << toHex(ivBytes) << " L=" << message.size()
                           << " ciphertext_length=" << ciphertext.size()
                           << " expected=" << expectedLength;
                    fail("ciphertext length differs: " + detail.str());
                }
                const ByteVector recovered = decrypt(cipher, mode, padding, ciphertext, ivBytes);
                if (recovered != message) {
                    std::ostringstream detail;
                    detail << "trial=" << trial << " key=" << toHex(keyBytes)
                           << " iv=" << toHex(ivBytes) << " L=" << message.size()
                           << " message=" << preview(message);
                    fail("decrypt(encrypt(M)) differs: " + detail.str());
                }
            }
        });
    }
}

void testBoundary(Runner& runner) {
    struct Combination {
        Mode mode;
        Padding padding;
    };
    const std::array<Combination, 11> combinations = {{
        {Mode::ecb, Padding::pkcs7},   {Mode::ecb, Padding::ansi_x923},
        {Mode::ecb, Padding::iso10126}, {Mode::ecb, Padding::iso7816_4},
        {Mode::cbc, Padding::pkcs7},   {Mode::cbc, Padding::ansi_x923},
        {Mode::cbc, Padding::iso10126}, {Mode::cbc, Padding::iso7816_4},
        {Mode::cfb, Padding::none},    {Mode::ofb, Padding::none},
        {Mode::ctr, Padding::none},
    }};
    const std::array<std::size_t, 8> lengths = {
        0, 1, kBlockSize - 1, kBlockSize, kBlockSize + 1, 2 * kBlockSize - 1, 2 * kBlockSize,
        2 * kBlockSize + 1,
    };

    const ByteVector key = fromHex("00112233445566778899aabbccddeeff");
    const Camellia cipher(key);
    const ByteVector iv = fromHex("0f0e0d0c0b0a09080706050403020100");

    for (const auto& [mode, padding] : combinations) {
        const std::string params = "mode=" + std::string(modeName(mode)) +
                                   " padding=" + std::string(paddingName(padding)) +
                                   " lengths=0,1,B-1,B,B+1,2B-1,2B,2B+1 patterns=4";
        runner.execute("boundary." + comboName(mode, padding), params, [&] {
            for (std::size_t length : lengths) {
                for (std::size_t variant = 0; variant < 4; ++variant) {
                    const ByteVector message = makePattern(length, variant);
                    const RandomFiller filler = [](std::span<std::uint8_t> bytes) {
                        std::fill(bytes.begin(), bytes.end(), std::uint8_t{0x5a});
                    };
                    const ByteVector ciphertext = encrypt(cipher, mode, padding, message, iv, filler);
                    const std::size_t expectedLength =
                        modeRequiresPadding(mode)
                            ? kBlockSize * (message.size() / kBlockSize + 1)
                            : message.size();
                    requireEqual(ciphertext.size(), expectedLength,
                                 "boundary ciphertext length L=" + std::to_string(length));
                    const ByteVector recovered = decrypt(cipher, mode, padding, ciphertext, iv);
                    requireEqual(toHex(recovered), toHex(message),
                                 "boundary round-trip L=" + std::to_string(length) +
                                     " variant=" + std::to_string(variant));
                }
            }
        });
    }
}

void testChunkedIo(Runner& runner) {
    struct Combination {
        Mode mode;
        Padding padding;
    };
    const std::array<Combination, 11> combinations = {{
        {Mode::ecb, Padding::pkcs7},   {Mode::ecb, Padding::ansi_x923},
        {Mode::ecb, Padding::iso10126}, {Mode::ecb, Padding::iso7816_4},
        {Mode::cbc, Padding::pkcs7},   {Mode::cbc, Padding::ansi_x923},
        {Mode::cbc, Padding::iso10126}, {Mode::cbc, Padding::iso7816_4},
        {Mode::cfb, Padding::none},    {Mode::ofb, Padding::none},
        {Mode::ctr, Padding::none},
    }};
    const std::array<std::size_t, 4> chunkSizes = {1, 2, 5, 13};
    const ByteVector key = fromHex("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
    const Camellia cipher(key);
    const ByteVector iv = fromHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    const RandomFiller filler = [](std::span<std::uint8_t> bytes) {
        std::fill(bytes.begin(), bytes.end(), std::uint8_t{0xa7});
    };

    for (const auto& [mode, padding] : combinations) {
        const std::string params = "mode=" + std::string(modeName(mode)) +
                                   " padding=" + std::string(paddingName(padding)) +
                                   " lengths=0,37,80 chunk_sizes=1,2,5,13";
        runner.execute("streaming." + comboName(mode, padding), params, [&] {
            for (std::size_t length : {std::size_t{0}, std::size_t{37}, std::size_t{80}}) {
                const ByteVector message = makePattern(length, 3);
                const ByteVector whole = encrypt(cipher, mode, padding, message, iv, filler);

                StreamProcessor encryptor(cipher, mode, Direction::encrypt, padding, iv, filler);
                ByteVector chunked;
                std::size_t offset = 0;
                std::size_t chunkIndex = 0;
                while (offset < message.size()) {
                    const std::size_t take =
                        std::min(chunkSizes[chunkIndex++ % chunkSizes.size()], message.size() - offset);
                    encryptor.update(std::span<const std::uint8_t>(message.data() + offset, take),
                                     chunked);
                    offset += take;
                }
                encryptor.finish(chunked);
                requireEqual(toHex(chunked), toHex(whole),
                             "chunked encryption differs at L=" + std::to_string(length));

                StreamProcessor decryptor(cipher, mode, Direction::decrypt, padding, iv);
                ByteVector recovered;
                offset = 0;
                chunkIndex = 0;
                while (offset < whole.size()) {
                    const std::size_t take =
                        std::min(chunkSizes[(chunkIndex++ + 2) % chunkSizes.size()],
                                 whole.size() - offset);
                    decryptor.update(std::span<const std::uint8_t>(whole.data() + offset, take),
                                     recovered);
                    offset += take;
                }
                decryptor.finish(recovered);
                requireEqual(toHex(recovered), toHex(message),
                             "chunked decryption differs at L=" + std::to_string(length));
            }
        });
    }

    runner.execute("negative.chunked_empty_plaintext", "ECB/PKCS7 L=0", [&] {
        const ByteVector message;
        const ByteVector whole = encrypt(cipher, Mode::ecb, Padding::pkcs7, message, {});
        requireEqual(whole.size(), std::size_t{16}, "empty message must produce one block");
        requireEqual(toHex(decrypt(cipher, Mode::ecb, Padding::pkcs7, whole, {})), std::string{},
                     "empty message must decrypt to empty");
    });
}

void testCtr(Runner& runner) {
    runner.execute("ctr.counter.example", "FF 00..00 -> 00 01..00", [&] {
        std::array<std::uint8_t, 16> counter{};
        counter[0] = 0xff;
        incrementCounterLe(counter);
        requireEqual(counter[0], std::uint8_t{0x00}, "low byte");
        requireEqual(counter[1], std::uint8_t{0x01}, "carry into byte 1");
        require(std::all_of(counter.begin() + 2, counter.end(),
                            [](std::uint8_t b) { return b == 0; }),
                "unexpected carry beyond byte 1");
    });

    runner.execute("ctr.counter.carry", "FF FF FF 00.. -> 00 00 00 01..", [&] {
        std::array<std::uint8_t, 16> counter{};
        counter[0] = 0xff;
        counter[1] = 0xff;
        counter[2] = 0xff;
        incrementCounterLe(counter);
        requireEqual(counter[0], std::uint8_t{0x00}, "carry chain byte 0");
        requireEqual(counter[1], std::uint8_t{0x00}, "carry chain byte 1");
        requireEqual(counter[2], std::uint8_t{0x00}, "carry chain byte 2");
        requireEqual(counter[3], std::uint8_t{0x01}, "carry chain byte 3");
    });

    runner.execute("ctr.counter.wrap", "FF..FF -> 00..00", [&] {
        std::array<std::uint8_t, 16> counter{};
        counter.fill(0xff);
        incrementCounterLe(counter);
        require(std::all_of(counter.begin(), counter.end(),
                            [](std::uint8_t b) { return b == 0; }),
                "all-FF counter must wrap to all zeroes");
    });

    const ByteVector key = fromHex("2b7e151628aed2a6abf7158809cf4f3c");
    const ByteVector iv = fromHex("000102030405060708090a0b0c0d0e0f");
    const ByteVector plaintext = fromHex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef");
    const Camellia cipher(key);

    runner.execute("ctr.first_block_is_s1", "s0=E(IV), first keystream=E(s1)", [&] {
        Block ivBlock{};
        std::copy(iv.begin(), iv.end(), ivBlock.begin());
        const Block s0 = cipher.encryptBlock(ivBlock);
        std::array<std::uint8_t, 16> counter{};
        std::copy(s0.begin(), s0.end(), counter.begin());
        incrementCounterLe(counter);
        Block s1Block{};
        std::copy(counter.begin(), counter.end(), s1Block.begin());
        const Block keystream = cipher.encryptBlock(s1Block);
        ByteVector expected(kBlockSize);
        for (std::size_t i = 0; i < kBlockSize; ++i) expected[i] = plaintext[i] ^ keystream[i];
        const ByteVector actual = raw::encrypt(cipher, Mode::ctr,
                                               std::span<const std::uint8_t>(plaintext).first(kBlockSize),
                                               iv);
        requireEqual(toHex(actual), toHex(expected),
                     "first CTR block must use E(s1), not E(IV) or E(s0)");
    });

    runner.execute("ctr.partial_block", "L=17: full block + one byte", [&] {
        const ByteVector shortPlaintext = makePattern(17, 2);
        Block ivBlock{};
        std::copy(iv.begin(), iv.end(), ivBlock.begin());
        std::array<std::uint8_t, 16> counter{};
        const Block s0 = cipher.encryptBlock(ivBlock);
        std::copy(s0.begin(), s0.end(), counter.begin());
        ByteVector expected;
        for (std::size_t blockIndex = 0; blockIndex < 2; ++blockIndex) {
            incrementCounterLe(counter);
            Block counterBlock{};
            std::copy(counter.begin(), counter.end(), counterBlock.begin());
            const Block keystream = cipher.encryptBlock(counterBlock);
            const std::size_t take = std::min(kBlockSize, shortPlaintext.size() - blockIndex * kBlockSize);
            for (std::size_t i = 0; i < take; ++i) {
                expected.push_back(shortPlaintext[blockIndex * kBlockSize + i] ^ keystream[i]);
            }
        }
        const ByteVector actual = raw::encrypt(cipher, Mode::ctr, shortPlaintext, iv);
        requireEqual(toHex(actual), toHex(expected), "partial CTR block truncation differs");
    });
}

}  // namespace

SelfTestReport runSelfTests(bool verbose) {
    Runner runner(verbose);
    testCipherVectors(runner);
    testModeVectors(runner);
    testPadding(runner);
    testNegativeCases(runner);
    testDynamic(runner);
    testBoundary(runner);
    testChunkedIo(runner);
    testCtr(runner);

    SelfTestReport report;
    report.passed = runner.failed == 0;
    report.total = runner.total;
    report.failed = runner.failed;
    report.dynamicTrials = runner.dynamicTrials;
    report.seed = kSelfTestSeed;
    report.failures = std::move(runner.failures);
    return report;
}

}  // namespace camellia
