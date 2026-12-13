#include "test_helpers.hpp"

#include "camellia/camellia.hpp"

#include <gtest/gtest.h>

#include <array>
#include <bit>
#include <cstddef>
#include <random>
#include <string>
#include <vector>

using camellia::Block;
using camellia::Bytes;
using camellia::Camellia;

namespace {

struct Vector {
    const char* key;
    const char* plaintext;
    const char* ciphertext;
    const char* source;
};

const std::array<Vector, 9> kVectors = {{
    {"0123456789abcdeffedcba9876543210", "0123456789abcdeffedcba9876543210",
     "67673138549669730857065648eabe43", "RFC 3713 Appendix A (128-bit key)"},
    {"0123456789abcdeffedcba98765432100011223344556677",
     "0123456789abcdeffedcba9876543210", "b4993401b3e996f84ee5cee7d79b09b9",
     "RFC 3713 Appendix A (192-bit key)"},
    {"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
     "0123456789abcdeffedcba9876543210", "9acc237dff16d76c20ef7c919e3a7509",
     "RFC 3713 Appendix A (256-bit key)"},
    {"000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
     "77cf412067af8270613529149919546f", "OpenSSL 3.5.9 Camellia vector set"},
    {"000102030405060708090a0b0c0d0e0f1011121314151617",
     "00112233445566778899aabbccddeeff", "b22f3c36b72d31329eee8addc2906c68",
     "OpenSSL 3.5.9 Camellia vector set"},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "00112233445566778899aabbccddeeff", "2edf1f3418d53b88841fc8985fb1ecf2",
     "OpenSSL 3.5.9 Camellia vector set"},
    {"2b7e151628aed2a6abf7158809cf4f3c", "6bc1bee22e409f96e93d7e117393172a",
     "432fc5dcd628115b7c388d770b270c96", "OpenSSL 3.5.9 Camellia vector set"},
    {"2b7e151628aed2a6abf7158809cf4f3c", "ae2d8a571e03ac9c9eb76fac45af8e51",
     "0be1f14023782a22e8384c5abb7fab2b", "OpenSSL 3.5.9 Camellia vector set"},
    {"2b7e151628aed2a6abf7158809cf4f3c", "30c81c46a35ce411e5fbc1191a0a52ef",
     "a0a1abcd1893ab6fe0fe5b65df5f8636", "OpenSSL 3.5.9 Camellia vector set"},
}};

Block toBlock(const Bytes& bytes) {
    Block block{};
    std::copy(bytes.begin(), bytes.end(), block.begin());
    return block;
}

}  // namespace

TEST(Camellia, KnownAnswerEncrypt) {
    for (const auto& vector : kVectors) {
        SCOPED_TRACE(vector.source);
        const Camellia cipher(testutil::fromHex(vector.key));
        EXPECT_EQ(testutil::toHex(cipher.encryptBlock(toBlock(testutil::fromHex(vector.plaintext)))),
                  vector.ciphertext);
    }
}

TEST(Camellia, KnownAnswerDecrypt) {
    for (const auto& vector : kVectors) {
        SCOPED_TRACE(vector.source);
        const Camellia cipher(testutil::fromHex(vector.key));
        EXPECT_EQ(testutil::toHex(cipher.decryptBlock(toBlock(testutil::fromHex(vector.ciphertext)))),
                  vector.plaintext);
    }
}

TEST(Camellia, ReportsKeySizeAndRounds) {
    const Bytes key128(16, 0x11);
    const Bytes key192(24, 0x22);
    const Bytes key256(32, 0x33);
    EXPECT_EQ(Camellia(key128).keySize(), 16u);
    EXPECT_EQ(Camellia(key128).rounds(), 18u);
    EXPECT_EQ(Camellia(key192).keySize(), 24u);
    EXPECT_EQ(Camellia(key192).rounds(), 24u);
    EXPECT_EQ(Camellia(key256).keySize(), 32u);
    EXPECT_EQ(Camellia(key256).rounds(), 24u);
}

TEST(Camellia, RejectsInvalidKeyLengths) {
    for (std::size_t length : {0u, 1u, 15u, 17u, 23u, 25u, 31u, 33u, 64u}) {
        const Bytes key(length, 0x5a);
        try {
            const Camellia cipher(key);
            (void)cipher;
            FAIL() << "accepted key length " << length;
        } catch (const camellia::Error& error) {
            EXPECT_EQ(error.code(), camellia::ErrorCode::invalid_key_length);
        }
    }
}

TEST(Camellia, RoundTripRandomBlocksAllKeySizes) {
    std::mt19937_64 rng(0x123456789abcdef0ULL);
    for (std::size_t keyLength : {16u, 24u, 32u}) {
        for (int iteration = 0; iteration < 200; ++iteration) {
            const Bytes key = testutil::randomBytes(rng, keyLength);
            const Camellia cipher(key);
            const Block plaintext = toBlock(testutil::randomBytes(rng, 16));
            const Block ciphertext = cipher.encryptBlock(plaintext);
            EXPECT_NE(std::vector<std::uint8_t>(plaintext.begin(), plaintext.end()),
                      std::vector<std::uint8_t>(ciphertext.begin(), ciphertext.end()));
            EXPECT_EQ(cipher.decryptBlock(ciphertext), plaintext);
        }
    }
}

TEST(Camellia, SingleBitChangePropagatesAcrossWholeBlock) {
    // This is a basic sanity check; the statistical avalanche experiment is
    // separate and uses 1000+ trials per scenario.
    const Camellia cipher(testutil::fromHex("0123456789abcdeffedcba9876543210"));
    Block plaintext{};
    for (std::size_t i = 0; i < plaintext.size(); ++i) plaintext[i] = static_cast<std::uint8_t>(i);
    const Block first = cipher.encryptBlock(plaintext);
    plaintext[7] ^= 0x01;
    const Block second = cipher.encryptBlock(plaintext);
    std::size_t distance = 0;
    for (std::size_t i = 0; i < first.size(); ++i) {
        distance += static_cast<std::size_t>(std::popcount(static_cast<unsigned>(first[i] ^ second[i])));
    }
    EXPECT_GT(distance, 20u);
    EXPECT_LT(distance, 108u);
}
