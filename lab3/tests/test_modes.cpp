#include "test_helpers.hpp"

#include "camellia/camellia.hpp"
#include "camellia/modes.hpp"
#include "camellia/padding.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <random>
#include <span>
#include <string>
#include <vector>

using camellia::Bytes;
using camellia::Camellia;
using camellia::Direction;
using camellia::Mode;
using camellia::Padding;
using camellia::StreamProcessor;

namespace {

// Expected values were generated independently of the lab3 mode code with
// OpenSSL 3.5.9 EVP (camellia-128-ecb/cbc/cfb/ofb, no padding), except CTR,
// which uses the STB 34.101.31-2020 convention and was built from OpenSSL's
// single-block Camellia primitive.  The plaintext extends the NIST SP 800-38A
// multi-block example to four blocks.
struct ModeVector {
    Mode mode;
    Padding padding;
    const char* key;
    const char* iv;
    const char* plaintext;
    const char* ciphertext;
};

const std::array<ModeVector, 5> kModeVectors = {{
    {Mode::ecb, Padding::pkcs7, "2b7e151628aed2a6abf7158809cf4f3c", "",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52ef",
     "432fc5dcd628115b7c388d770b270c960be1f14023782a22e8384c5abb7fab2b"
     "a0a1abcd1893ab6fe0fe5b65df5f86367e70914bf16a5bf966369711dfeb46ef"},
    {Mode::cbc, Padding::pkcs7, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52ef",
     "1607cf494b36bbf00daeb0b503c831aba2f2cf671629ef7840c5a5dfb5074887"
     "0f06165008cf8b8b5a63586362543e54f409e9a9ddfad1080d5196f9db73579a"},
    {Mode::cfb, Padding::none, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
     "14f7646187817eb586599146b82bd719a53d28bb82df741103ea4f921a44880b"
     "9c2157a664626d1def9ea420fde69b96742a25f0542340c7baef24ca8482bb09"},
    {Mode::ofb, Padding::none, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
     "14f7646187817eb586599146b82bd719973291716c4d82d01a079e6df700e6eb"
     "0ef0603e2ee534c174f44a8678a01f5ba9978a354c35c7a052c38218183cbe71"},
    {Mode::ctr, Padding::none, "2b7e151628aed2a6abf7158809cf4f3c",
     "000102030405060708090a0b0c0d0e0f",
     "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
     "30c81c46a35ce411e5fbc1191a0a52ef",
     "e37e17b3b2c4315584f2f62abfd38e1a01abcd7096c85910eeab02e0586cf5b2"
     "40bc7cdc227f10d5a192f8bb15ace2e9"},
}};

std::vector<std::pair<Mode, Padding>> combinations() {
    return {
        {Mode::ecb, Padding::pkcs7},    {Mode::ecb, Padding::ansi_x923},
        {Mode::ecb, Padding::iso10126}, {Mode::ecb, Padding::iso7816_4},
        {Mode::cbc, Padding::pkcs7},    {Mode::cbc, Padding::ansi_x923},
        {Mode::cbc, Padding::iso10126}, {Mode::cbc, Padding::iso7816_4},
        {Mode::cfb, Padding::none},     {Mode::ofb, Padding::none},
        {Mode::ctr, Padding::none},
    };
}

}  // namespace

TEST(Modes, KnownAnswerAllModes) {
    for (const auto& vector : kModeVectors) {
        SCOPED_TRACE(std::string(camellia::modeName(vector.mode)) + "/" +
                     std::string(camellia::paddingName(vector.padding)));
        const Camellia cipher(testutil::fromHex(vector.key));
        const Bytes iv = testutil::fromHex(vector.iv);
        const Bytes plaintext = testutil::fromHex(vector.plaintext);
        const Bytes ciphertext = testutil::fromHex(vector.ciphertext);
        EXPECT_EQ(testutil::toHex(camellia::encrypt(cipher, vector.mode, vector.padding, plaintext, iv)),
                  vector.ciphertext);
        EXPECT_EQ(testutil::toHex(camellia::decrypt(cipher, vector.mode, vector.padding, ciphertext, iv)),
                  vector.plaintext);
    }
}

TEST(Modes, RawKnownAnswerAllModes) {
    const Camellia cipher(testutil::fromHex("2b7e151628aed2a6abf7158809cf4f3c"));
    const Bytes iv = testutil::fromHex("000102030405060708090a0b0c0d0e0f");
    const Bytes plaintext4 = testutil::fromHex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");

    EXPECT_EQ(testutil::toHex(camellia::raw::encrypt(cipher, Mode::ecb, plaintext4, {})),
              "432fc5dcd628115b7c388d770b270c960be1f14023782a22e8384c5abb7fab2b"
              "a0a1abcd1893ab6fe0fe5b65df5f8636e61925e0d5dfaa9bb29f815b3076e51a");
    EXPECT_EQ(testutil::toHex(camellia::raw::encrypt(cipher, Mode::cbc, plaintext4, iv)),
              "1607cf494b36bbf00daeb0b503c831aba2f2cf671629ef7840c5a5dfb5074887"
              "0f06165008cf8b8b5a63586362543e54e7208a2ca89cc21aacd56aaa6fb98259");
    EXPECT_EQ(testutil::toHex(camellia::raw::encrypt(cipher, Mode::cfb, plaintext4, iv)),
              "14f7646187817eb586599146b82bd719a53d28bb82df741103ea4f921a44880b"
              "9c2157a664626d1def9ea420fde69b96742a25f0542340c7baef24ca8482bb09");
    EXPECT_EQ(testutil::toHex(camellia::raw::encrypt(cipher, Mode::ofb, plaintext4, iv)),
              "14f7646187817eb586599146b82bd719973291716c4d82d01a079e6df700e6eb"
              "0ef0603e2ee534c174f44a8678a01f5ba9978a354c35c7a052c38218183cbe71");
}

TEST(Modes, CfbAndOfbPartialFinalSegment) {
    const Camellia cipher(testutil::fromHex("2b7e151628aed2a6abf7158809cf4f3c"));
    const Bytes iv = testutil::fromHex("000102030405060708090a0b0c0d0e0f");
    const Bytes fullPlaintext = testutil::fromHex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    const Bytes plaintext(fullPlaintext.begin(), fullPlaintext.begin() + 21);

    const Bytes cfb = camellia::raw::encrypt(cipher, Mode::cfb, plaintext, iv);
    ASSERT_EQ(cfb.size(), 21u);
    EXPECT_EQ(testutil::toHex(cfb), "14f7646187817eb586599146b82bd719a53d28bb82");
    EXPECT_EQ(camellia::raw::decrypt(cipher, Mode::cfb, cfb, iv), plaintext);

    const Bytes ofb = camellia::raw::encrypt(cipher, Mode::ofb, plaintext, iv);
    ASSERT_EQ(ofb.size(), 21u);
    EXPECT_EQ(testutil::toHex(ofb), "14f7646187817eb586599146b82bd719973291716c");
    EXPECT_EQ(camellia::raw::decrypt(cipher, Mode::ofb, ofb, iv), plaintext);
}

TEST(Modes, CtrKnownAnswerAndPartialBlock) {
    const Camellia cipher(testutil::fromHex("2b7e151628aed2a6abf7158809cf4f3c"));
    const Bytes iv = testutil::fromHex("000102030405060708090a0b0c0d0e0f");
    const Bytes plaintext = testutil::fromHex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef");
    const Bytes expected = testutil::fromHex(
        "e37e17b3b2c4315584f2f62abfd38e1a01abcd7096c85910eeab02e0586cf5b2"
        "40bc7cdc227f10d5a192f8bb15ace2e9");
    EXPECT_EQ(camellia::raw::encrypt(cipher, Mode::ctr, plaintext, iv), expected);
    EXPECT_EQ(camellia::raw::decrypt(cipher, Mode::ctr, expected, iv), plaintext);
    EXPECT_EQ(camellia::raw::encrypt(cipher, Mode::ctr, std::span<const std::uint8_t>(plaintext).first(17), iv),
              Bytes(expected.begin(), expected.begin() + 17));
}

TEST(Modes, CounterLittleEndianSemantics) {
    std::array<std::uint8_t, 16> counter{};
    counter[0] = 0xff;
    camellia::incrementCounterLe(counter);
    EXPECT_EQ(counter[0], 0x00);
    EXPECT_EQ(counter[1], 0x01);
    EXPECT_EQ(counter[2], 0x00);

    counter.fill(0xff);
    camellia::incrementCounterLe(counter);
    EXPECT_TRUE(std::all_of(counter.begin(), counter.end(), [](std::uint8_t b) { return b == 0; }));

    counter = {};
    counter[0] = 0xff;
    counter[1] = 0xff;
    counter[2] = 0xff;
    camellia::incrementCounterLe(counter);
    EXPECT_EQ(counter[3], 0x01);
}

TEST(Modes, CtrFirstKeystreamUsesIncrementedCounter) {
    const Camellia cipher(testutil::fromHex("2b7e151628aed2a6abf7158809cf4f3c"));
    const Bytes iv = testutil::fromHex("000102030405060708090a0b0c0d0e0f");
    const Bytes plaintext = testutil::fromHex("00112233445566778899aabbccddeeff");

    camellia::Block ivBlock{};
    std::copy(iv.begin(), iv.end(), ivBlock.begin());
    camellia::Block s0 = cipher.encryptBlock(ivBlock);
    std::array<std::uint8_t, 16> counter{};
    std::copy(s0.begin(), s0.end(), counter.begin());
    camellia::incrementCounterLe(counter);
    camellia::Block counterBlock{};
    std::copy(counter.begin(), counter.end(), counterBlock.begin());
    const camellia::Block keystream = cipher.encryptBlock(counterBlock);
    Bytes expected(16);
    for (std::size_t i = 0; i < 16; ++i) expected[i] = plaintext[i] ^ keystream[i];

    EXPECT_EQ(camellia::raw::encrypt(cipher, Mode::ctr, plaintext, iv), expected);
    EXPECT_NE(expected, camellia::Bytes(16));
}

TEST(Modes, RoundTripAllCombinationsRandomLengths) {
    std::mt19937_64 rng(0x1020304050607080ULL);
    const auto filler = testutil::constantFiller(0x7e);
    for (const auto& [mode, padding] : combinations()) {
        SCOPED_TRACE(std::string(camellia::modeName(mode)) + "/" +
                     std::string(camellia::paddingName(padding)));
        for (int iteration = 0; iteration < 100; ++iteration) {
            const std::size_t keyLength = 16 + 8 * (iteration % 3);
            const Camellia cipher(testutil::randomBytes(rng, keyLength));
            const std::size_t length = static_cast<std::size_t>(rng() % (64 * 16 + 1));
            const Bytes message = testutil::randomBytes(rng, length);
            const Bytes iv = camellia::modeUsesIv(mode) ? testutil::randomBytes(rng, 16) : Bytes{};
            const Bytes ciphertext = camellia::encrypt(cipher, mode, padding, message, iv, filler);
            if (camellia::modeRequiresPadding(mode)) {
                EXPECT_EQ(ciphertext.size(), 16 * (length / 16 + 1));
            } else {
                EXPECT_EQ(ciphertext.size(), length);
            }
            EXPECT_EQ(camellia::decrypt(cipher, mode, padding, ciphertext, iv), message);
        }
    }
}

TEST(Modes, BoundaryLengthsAndPatterns) {
    const Camellia cipher(testutil::fromHex("00112233445566778899aabbccddeeff"));
    const Bytes iv = testutil::fromHex("0f0e0d0c0b0a09080706050403020100");
    const auto filler = testutil::constantFiller(0x5a);
    const std::array<std::size_t, 8> lengths = {0, 1, 15, 16, 17, 31, 32, 33};
    for (const auto& [mode, padding] : combinations()) {
        SCOPED_TRACE(std::string(camellia::modeName(mode)) + "/" +
                     std::string(camellia::paddingName(padding)));
        for (std::size_t length : lengths) {
            for (std::size_t variant = 0; variant < 4; ++variant) {
                const Bytes message = testutil::makePattern(length, variant);
                const Bytes ciphertext = camellia::encrypt(cipher, mode, padding, message, iv, filler);
                const std::size_t expectedLength =
                    camellia::modeRequiresPadding(mode) ? 16 * (length / 16 + 1) : length;
                EXPECT_EQ(ciphertext.size(), expectedLength);
                EXPECT_EQ(camellia::decrypt(cipher, mode, padding, ciphertext, iv), message);
            }
        }
    }
}

TEST(Modes, StreamingMatchesWholeMessage) {
    const Camellia cipher(testutil::fromHex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"));
    const Bytes iv = testutil::fromHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    const auto filler = testutil::constantFiller(0xa7);
    const std::array<std::size_t, 5> chunkSizes = {1, 2, 3, 7, 16};

    for (const auto& [mode, padding] : combinations()) {
        SCOPED_TRACE(std::string(camellia::modeName(mode)) + "/" +
                     std::string(camellia::paddingName(padding)));
        for (std::size_t length : {0u, 1u, 15u, 16u, 17u, 37u, 80u}) {
            const Bytes message = testutil::makePattern(length, 3);
            const Bytes whole = camellia::encrypt(cipher, mode, padding, message, iv, filler);

            StreamProcessor encryptor(cipher, mode, Direction::encrypt, padding, iv, filler);
            Bytes chunked;
            std::size_t offset = 0;
            std::size_t index = 0;
            while (offset < message.size()) {
                const std::size_t take = std::min(chunkSizes[index++ % chunkSizes.size()], message.size() - offset);
                encryptor.update(std::span<const std::uint8_t>(message.data() + offset, take), chunked);
                offset += take;
            }
            encryptor.finish(chunked);
            EXPECT_EQ(chunked, whole);

            StreamProcessor decryptor(cipher, mode, Direction::decrypt, padding, iv);
            Bytes recovered;
            offset = 0;
            index = 0;
            while (offset < whole.size()) {
                const std::size_t take = std::min(chunkSizes[(index++ + 2) % chunkSizes.size()], whole.size() - offset);
                decryptor.update(std::span<const std::uint8_t>(whole.data() + offset, take), recovered);
                offset += take;
            }
            decryptor.finish(recovered);
            EXPECT_EQ(recovered, message);
        }
    }
}

TEST(Modes, EmptyStreamModesProduceEmptyOutput) {
    const Camellia cipher(testutil::fromHex("00112233445566778899aabbccddeeff"));
    const Bytes iv(16, 0x42);
    for (Mode mode : {Mode::cfb, Mode::ofb, Mode::ctr}) {
        EXPECT_TRUE(camellia::encrypt(cipher, mode, Padding::none, Bytes{}, iv).empty());
        EXPECT_TRUE(camellia::decrypt(cipher, mode, Padding::none, Bytes{}, iv).empty());
    }
}

TEST(Modes, RejectsInvalidIvAndCiphertextLength) {
    const Camellia cipher(testutil::fromHex("00112233445566778899aabbccddeeff"));
    for (Mode mode : {Mode::cbc, Mode::cfb, Mode::ofb, Mode::ctr}) {
        for (std::size_t length : {0u, 15u, 17u}) {
            const Bytes badIv(length, 0x11);
            try {
                (void)camellia::raw::encrypt(cipher, mode, Bytes{}, badIv);
                FAIL() << "accepted IV length " << length;
            } catch (const camellia::Error& error) {
                EXPECT_EQ(error.code(), camellia::ErrorCode::invalid_iv_length);
            }
        }
    }
    for (Mode mode : {Mode::ecb, Mode::cbc}) {
        const Bytes iv(16, 0);
        for (std::size_t length : {1u, 15u, 17u, 31u, 33u}) {
            const Bytes bad(length, 0x11);
            try {
                (void)camellia::decrypt(cipher, mode, Padding::pkcs7, bad, iv);
                FAIL() << "accepted ciphertext length " << length;
            } catch (const camellia::Error& error) {
                EXPECT_EQ(error.code(), camellia::ErrorCode::invalid_ciphertext_length);
            }
        }
        try {
            (void)camellia::decrypt(cipher, mode, Padding::pkcs7, Bytes{}, iv);
            FAIL() << "accepted empty ciphertext";
        } catch (const camellia::Error& error) {
            EXPECT_EQ(error.code(), camellia::ErrorCode::empty_ciphertext);
        }
    }
}

TEST(Modes, RejectsForbiddenModePaddingCombinations) {
    const Camellia cipher(testutil::fromHex("00112233445566778899aabbccddeeff"));
    const Bytes iv(16, 0);
    const Bytes message(16, 0);
    struct Pair {
        Mode mode;
        Padding padding;
    };
    const std::array<Pair, 5> forbidden = {{
        {Mode::ecb, Padding::none},
        {Mode::cbc, Padding::none},
        {Mode::cfb, Padding::pkcs7},
        {Mode::ofb, Padding::ansi_x923},
        {Mode::ctr, Padding::iso10126},
    }};
    for (const auto& [mode, padding] : forbidden) {
        try {
            (void)camellia::encrypt(cipher, mode, padding, message, iv);
            FAIL() << "accepted forbidden combination";
        } catch (const camellia::Error& error) {
            EXPECT_EQ(error.code(), camellia::ErrorCode::invalid_combination);
        }
    }
}
