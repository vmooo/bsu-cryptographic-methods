#include "test_helpers.hpp"

#include "camellia/padding.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <random>
#include <span>
#include <string>
#include <vector>

using camellia::Bytes;
using camellia::Padding;

namespace {

const std::array<Padding, 4> kPaddings = {
    Padding::pkcs7,
    Padding::ansi_x923,
    Padding::iso10126,
    Padding::iso7816_4,
};

}  // namespace

TEST(Padding, KnownSequencesForThreeByteMessage) {
    const Bytes message = {0x01, 0x02, 0x03};
    const auto filler = testutil::constantFiller(0xaa);
    const std::array<std::pair<Padding, const char*>, 4> expected = {{
        {Padding::pkcs7, "0102030d0d0d0d0d0d0d0d0d0d0d0d0d"},
        {Padding::ansi_x923, "0102030000000000000000000000000d"},
        {Padding::iso10126, "010203aaaaaaaaaaaaaaaaaaaaaaaa0d"},
        {Padding::iso7816_4, "01020380000000000000000000000000"},
    }};

    for (const auto& [padding, hex] : expected) {
        SCOPED_TRACE(camellia::paddingName(padding));
        EXPECT_EQ(testutil::toHex(camellia::pad(message, padding, filler)), hex);
        EXPECT_EQ(testutil::toHex(camellia::unpad(testutil::fromHex(hex), padding)), "010203");
    }
}

TEST(Padding, AlwaysAddsFullBlockWhenMessageIsAligned) {
    const Bytes message = testutil::makePattern(16, 2);
    const auto filler = testutil::constantFiller(0x5c);

    const auto pkcs7 = camellia::pad(message, Padding::pkcs7, filler);
    ASSERT_EQ(pkcs7.size(), 32u);
    EXPECT_EQ(std::vector<std::uint8_t>(pkcs7.begin() + 16, pkcs7.end()),
              std::vector<std::uint8_t>(16, 0x10));

    const auto ansi = camellia::pad(message, Padding::ansi_x923, filler);
    ASSERT_EQ(ansi.size(), 32u);
    EXPECT_EQ(std::vector<std::uint8_t>(ansi.begin() + 17, ansi.end() - 1),
              std::vector<std::uint8_t>(14, 0x00));
    EXPECT_EQ(ansi.back(), 0x10);

    const auto iso10126 = camellia::pad(message, Padding::iso10126, filler);
    ASSERT_EQ(iso10126.size(), 32u);
    EXPECT_EQ(std::vector<std::uint8_t>(iso10126.begin() + 16, iso10126.end() - 1),
              std::vector<std::uint8_t>(15, 0x5c));
    EXPECT_EQ(iso10126.back(), 0x10);

    const auto iso7816 = camellia::pad(message, Padding::iso7816_4, filler);
    ASSERT_EQ(iso7816.size(), 32u);
    EXPECT_EQ(iso7816[16], 0x80);
    EXPECT_EQ(std::vector<std::uint8_t>(iso7816.begin() + 17, iso7816.end()),
              std::vector<std::uint8_t>(15, 0x00));
}

TEST(Padding, SingleBytePaddingForLengthBMinusOne) {
    const Bytes message = testutil::makePattern(15, 3);
    const auto filler = testutil::constantFiller(0xff);
    for (Padding padding : kPaddings) {
        SCOPED_TRACE(camellia::paddingName(padding));
        const auto padded = camellia::pad(message, padding, filler);
        ASSERT_EQ(padded.size(), 16u);
        EXPECT_EQ(padded.back(), padding == Padding::iso7816_4 ? 0x80 : 0x01);
    }
}

TEST(Padding, EmptyMessageGetsOneBlock) {
    const Bytes message;
    const auto filler = testutil::constantFiller(0x33);
    for (Padding padding : kPaddings) {
        SCOPED_TRACE(camellia::paddingName(padding));
        const auto padded = camellia::pad(message, padding, filler);
        ASSERT_EQ(padded.size(), 16u);
        EXPECT_TRUE(camellia::unpad(padded, padding).empty());
    }
}

TEST(Padding, RoundTripRandomLengths) {
    std::mt19937_64 rng(0xabcdef0123456789ULL);
    const auto filler = testutil::constantFiller(0x99);
    for (Padding padding : kPaddings) {
        for (std::size_t length = 0; length <= 100; ++length) {
            const Bytes message = testutil::randomBytes(rng, length);
            const auto padded = camellia::pad(message, padding, filler);
            EXPECT_EQ(padded.size() % 16, 0u);
            EXPECT_GT(padded.size(), length);
            EXPECT_EQ(camellia::unpad(padded, padding), message);
        }
    }
}

TEST(Padding, Iso10126AcceptsArbitraryFillerBytes) {
    Bytes padded(16, 0);
    for (std::size_t i = 0; i < 13; ++i) padded[i] = static_cast<std::uint8_t>(0x30 + i);
    padded[13] = 0xde;
    padded[14] = 0xad;
    padded[15] = 0x03;
    const auto plain = camellia::unpad(padded, Padding::iso10126);
    ASSERT_EQ(plain.size(), 13u);
    EXPECT_EQ(testutil::toHex(plain), testutil::toHex(std::span<const std::uint8_t>(padded).first(13)));
}

TEST(Padding, RejectsMalformedPkcs7) {
    auto expectError = [](std::span<const std::uint8_t> data) {
        try {
            (void)camellia::unpad(data, Padding::pkcs7);
            return false;
        } catch (const camellia::Error& error) {
            return error.code() == camellia::ErrorCode::padding_error;
        }
    };
    EXPECT_TRUE(expectError(Bytes(16, 0)));
    Bytes length17(16, 0);
    length17.back() = 17;
    EXPECT_TRUE(expectError(length17));
    Bytes mismatch(16, 0);
    mismatch[14] = 3;
    mismatch[15] = 2;
    EXPECT_TRUE(expectError(mismatch));
    EXPECT_FALSE(expectError(Bytes(16, 0x10)));
}

TEST(Padding, RejectsMalformedAnsiX923) {
    auto expectError = [](std::span<const std::uint8_t> data) {
        try {
            (void)camellia::unpad(data, Padding::ansi_x923);
            return false;
        } catch (const camellia::Error& error) {
            return error.code() == camellia::ErrorCode::padding_error;
        }
    };
    Bytes nonzero(16, 0);
    nonzero[12] = 1;
    nonzero[15] = 4;
    EXPECT_TRUE(expectError(nonzero));
    EXPECT_TRUE(expectError(Bytes(16, 0)));
    Bytes valid(16, 0);
    valid[15] = 4;
    EXPECT_FALSE(expectError(valid));
}

TEST(Padding, RejectsMalformedIso10126) {
    auto expectError = [](std::span<const std::uint8_t> data) {
        try {
            (void)camellia::unpad(data, Padding::iso10126);
            return false;
        } catch (const camellia::Error& error) {
            return error.code() == camellia::ErrorCode::padding_error;
        }
    };
    EXPECT_TRUE(expectError(Bytes(16, 0)));
    Bytes length17(16, 0);
    length17.back() = 17;
    EXPECT_TRUE(expectError(length17));
}

TEST(Padding, RejectsMalformedIso7816) {
    auto expectError = [](std::span<const std::uint8_t> data) {
        try {
            (void)camellia::unpad(data, Padding::iso7816_4);
            return false;
        } catch (const camellia::Error& error) {
            return error.code() == camellia::ErrorCode::padding_error;
        }
    };
    EXPECT_TRUE(expectError(Bytes(16, 0)));
    Bytes nonzeroAfterMarker(16, 0);
    nonzeroAfterMarker[5] = 0x80;
    nonzeroAfterMarker[6] = 1;
    EXPECT_TRUE(expectError(nonzeroAfterMarker));
    Bytes valid(16, 0);
    valid[15] = 0x80;
    EXPECT_FALSE(expectError(valid));
}

TEST(Padding, RejectsNoneAndBadLengths) {
    EXPECT_THROW((void)camellia::pad(Bytes{0x01}, Padding::none, {}), camellia::Error);
    EXPECT_THROW((void)camellia::unpad(Bytes{}, Padding::pkcs7), camellia::Error);
    EXPECT_THROW((void)camellia::unpad(Bytes(15, 0), Padding::pkcs7), camellia::Error);
    EXPECT_THROW((void)camellia::unpad(Bytes(17, 0), Padding::pkcs7), camellia::Error);
}
