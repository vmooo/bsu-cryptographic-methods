#include "test_helpers.hpp"

#include "camellia/camellia.hpp"
#include "camellia/modes.hpp"
#include "camellia/padding.hpp"

#include <gtest/gtest.h>

#if defined(LAB3_HAVE_OPENSSL) && LAB3_HAVE_OPENSSL
#include <openssl/evp.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(LAB3_HAVE_OPENSSL) && LAB3_HAVE_OPENSSL

namespace {

using camellia::Bytes;
using camellia::Mode;

struct CipherDeleter {
    void operator()(EVP_CIPHER_CTX* context) const noexcept { EVP_CIPHER_CTX_free(context); }
};
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, CipherDeleter>;

camellia::Block toBlock(const Bytes& bytes) {
    camellia::Block block{};
    std::copy(bytes.begin(), bytes.end(), block.begin());
    return block;
}

const EVP_CIPHER* evpCipher(Mode mode, std::size_t keyLength) {
    switch (keyLength) {
        case 16:
            switch (mode) {
                case Mode::ecb: return EVP_camellia_128_ecb();
                case Mode::cbc: return EVP_camellia_128_cbc();
                case Mode::cfb: return EVP_camellia_128_cfb128();
                case Mode::ofb: return EVP_camellia_128_ofb();
                case Mode::ctr: break;
            }
            break;
        case 24:
            switch (mode) {
                case Mode::ecb: return EVP_camellia_192_ecb();
                case Mode::cbc: return EVP_camellia_192_cbc();
                case Mode::cfb: return EVP_camellia_192_cfb128();
                case Mode::ofb: return EVP_camellia_192_ofb();
                case Mode::ctr: break;
            }
            break;
        case 32:
            switch (mode) {
                case Mode::ecb: return EVP_camellia_256_ecb();
                case Mode::cbc: return EVP_camellia_256_cbc();
                case Mode::cfb: return EVP_camellia_256_cfb128();
                case Mode::ofb: return EVP_camellia_256_ofb();
                case Mode::ctr: break;
            }
            break;
        default: break;
    }
    return nullptr;
}

/// Independent OpenSSL EVP encryption/decryption.  `pkcs7` controls EVP's
/// built-in padding; it is only meaningful for ECB/CBC.
Bytes evpCrypt(bool encrypt, Mode mode, const Bytes& key, const Bytes& iv, const Bytes& input,
               bool pkcs7 = false) {
    const EVP_CIPHER* cipher = evpCipher(mode, key.size());
    if (cipher == nullptr) throw std::runtime_error("OpenSSL does not provide this cipher");
    CipherContext context(EVP_CIPHER_CTX_new());
    if (!context) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    const unsigned char* ivData = iv.empty() ? nullptr : iv.data();
    const int init = encrypt
                         ? EVP_EncryptInit_ex(context.get(), cipher, nullptr, key.data(), ivData)
                         : EVP_DecryptInit_ex(context.get(), cipher, nullptr, key.data(), ivData);
    if (init != 1) throw std::runtime_error("EVP init failed");
    if (EVP_CIPHER_CTX_set_padding(context.get(), pkcs7 ? 1 : 0) != 1) {
        throw std::runtime_error("EVP set_padding failed");
    }

    Bytes output(input.size() + 2 * camellia::kBlockSize);
    int produced = 0;
    if (!input.empty()) {
        const int step = encrypt
                             ? EVP_EncryptUpdate(context.get(), output.data(), &produced,
                                                 input.data(), static_cast<int>(input.size()))
                             : EVP_DecryptUpdate(context.get(), output.data(), &produced,
                                                 input.data(), static_cast<int>(input.size()));
        if (step != 1) throw std::runtime_error("EVP update failed");
    }
    int finalBytes = 0;
    const int finalStep =
        encrypt ? EVP_EncryptFinal_ex(context.get(), output.data() + produced, &finalBytes)
                : EVP_DecryptFinal_ex(context.get(), output.data() + produced, &finalBytes);
    if (finalStep != 1) throw std::runtime_error("EVP final failed");
    output.resize(static_cast<std::size_t>(produced + finalBytes));
    return output;
}

/// Encrypts one block with OpenSSL ECB and no padding.
camellia::Block evpEcbBlock(const Bytes& key, const camellia::Block& input) {
    const EVP_CIPHER* cipher = nullptr;
    switch (key.size()) {
        case 16: cipher = EVP_camellia_128_ecb(); break;
        case 24: cipher = EVP_camellia_192_ecb(); break;
        case 32: cipher = EVP_camellia_256_ecb(); break;
        default: throw std::runtime_error("bad key length");
    }
    CipherContext context(EVP_CIPHER_CTX_new());
    if (!context) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    if (EVP_EncryptInit_ex(context.get(), cipher, nullptr, key.data(), nullptr) != 1 ||
        EVP_CIPHER_CTX_set_padding(context.get(), 0) != 1) {
        throw std::runtime_error("EVP ECB init failed");
    }
    int produced = 0;
    camellia::Block output{};
    if (EVP_EncryptUpdate(context.get(), output.data(), &produced, input.data(), 16) != 1 ||
        produced != 16) {
        throw std::runtime_error("EVP ECB update failed");
    }
    return output;
}

/// Independent implementation of the STB 34.101.31-2020 CTR construction,
/// built on the OpenSSL single-block primitive:
///   s0 = E_K(IV), s_{i+1} = inc_le(s_i), keystream_i = E_K(s_{i+1}).
Bytes stbCtrReference(const Bytes& key, const Bytes& iv, const Bytes& input) {
    if (iv.size() != camellia::kBlockSize) throw std::runtime_error("bad IV");
    camellia::Block state = toBlock(iv);
    state = evpEcbBlock(key, state);
    Bytes output;
    output.reserve(input.size());
    std::size_t offset = 0;
    while (offset < input.size()) {
        camellia::incrementCounterLe(state);
        const camellia::Block keystream = evpEcbBlock(key, state);
        const std::size_t take = std::min(camellia::kBlockSize, input.size() - offset);
        for (std::size_t i = 0; i < take; ++i) {
            output.push_back(static_cast<std::uint8_t>(input[offset + i] ^ keystream[i]));
        }
        offset += take;
    }
    return output;
}

Bytes reference(bool encrypt, Mode mode, const Bytes& key, const Bytes& iv, const Bytes& input) {
    if (mode == Mode::ctr) return stbCtrReference(key, iv, input);
    return evpCrypt(encrypt, mode, key, iv, input);
}

std::size_t randomKeyLength(std::mt19937_64& rng) {
    return std::size_t{16} + 8 * static_cast<std::size_t>(rng() % 3);
}

std::size_t randomMessageLength(std::mt19937_64& rng, Mode mode) {
    if (mode == Mode::ecb || mode == Mode::cbc) {
        return camellia::kBlockSize * static_cast<std::size_t>(1 + rng() % 8);
    }
    return static_cast<std::size_t>(rng() % 193);
}

const std::array<Mode, 5> kModes = {Mode::ecb, Mode::cbc, Mode::cfb, Mode::ofb, Mode::ctr};

}  // namespace

TEST(OpenSSLReference, BlockCipherMatchesEvpAllKeySizes) {
    std::mt19937_64 rng(0x0ddc0ffee1234567ULL);
    for (std::size_t trial = 0; trial < 300; ++trial) {
        const Bytes key = testutil::randomBytes(rng, randomKeyLength(rng));
        const camellia::Block plaintext =
            toBlock(testutil::randomBytes(rng, camellia::kBlockSize));
        const camellia::Camellia cipher(key);
        EXPECT_EQ(cipher.encryptBlock(plaintext), evpEcbBlock(key, plaintext))
            << "trial " << trial << " key length " << key.size();
    }
}

TEST(OpenSSLReference, AllModesMatchIndependentReference) {
    for (std::size_t modeIndex = 0; modeIndex < kModes.size(); ++modeIndex) {
        const Mode mode = kModes[modeIndex];
        std::mt19937_64 rng(0x51e5a6e0000000ULL + 0x1000 * modeIndex);
        // The assignment asks for >= 100 random cases per mode.  Use 150 to
        // leave headroom and cover all three key sizes.
        for (std::size_t trial = 0; trial < 150; ++trial) {
            const Bytes key = testutil::randomBytes(rng, randomKeyLength(rng));
            const Bytes iv = testutil::randomBytes(rng, camellia::kBlockSize);
            const Bytes plaintext = testutil::randomBytes(rng, randomMessageLength(rng, mode));
            const camellia::Camellia cipher(key);
            const std::string label = std::string(camellia::modeName(mode)) +
                                      " trial=" + std::to_string(trial) +
                                      " key=" + std::to_string(key.size());
            SCOPED_TRACE(label);

            const Bytes expected = reference(true, mode, key, iv, plaintext);
            const Bytes actual = camellia::raw::encrypt(cipher, mode, plaintext, iv);
            EXPECT_EQ(actual.size(), expected.size());
            EXPECT_EQ(actual, expected);
            EXPECT_EQ(camellia::raw::decrypt(cipher, mode, actual, iv), plaintext);

            if (mode != Mode::ctr) {
                EXPECT_EQ(evpCrypt(false, mode, key, iv, expected), plaintext);
            }
        }
    }
}

TEST(OpenSSLReference, PaddedEcbCbcPkcs7MatchesEvpPadding) {
    for (Mode mode : {Mode::ecb, Mode::cbc}) {
        std::mt19937_64 rng(0x900dbeef00000000ULL + (mode == Mode::ecb ? 1u : 2u));
        for (std::size_t trial = 0; trial < 120; ++trial) {
            const Bytes key = testutil::randomBytes(rng, randomKeyLength(rng));
            const Bytes iv = testutil::randomBytes(rng, camellia::kBlockSize);
            const Bytes plaintext =
                testutil::randomBytes(rng, static_cast<std::size_t>(rng() % 129));
            const camellia::Camellia cipher(key);
            const std::string label = std::string(camellia::modeName(mode)) +
                                      " trial=" + std::to_string(trial);
            SCOPED_TRACE(label);

            const Bytes expected = evpCrypt(true, mode, key, iv, plaintext, true);
            const Bytes actual = camellia::encrypt(cipher, mode, camellia::Padding::pkcs7,
                                                   plaintext, iv);
            EXPECT_EQ(actual, expected);
            EXPECT_EQ(evpCrypt(false, mode, key, iv, expected, true), plaintext);
            EXPECT_EQ(camellia::decrypt(cipher, mode, camellia::Padding::pkcs7, actual, iv),
                      plaintext);
        }
    }
}

TEST(OpenSSLReference, RejectsCorruptedPkcs7Ciphertext) {
    // A random single-byte ciphertext change must be detected by the padding
    // check with overwhelming probability; this guards against an implementation
    // that silently accepts malformed padding.
    const Bytes key(16, 0x42);
    const Bytes iv(16, 0x24);
    const camellia::Camellia cipher(key);
    std::mt19937_64 rng(0x7011d1e5ULL);
    std::size_t detected = 0;
    for (std::size_t trial = 0; trial < 100; ++trial) {
        const Bytes plaintext = testutil::randomBytes(rng, 1 + rng() % 64);
        Bytes ciphertext = camellia::encrypt(cipher, Mode::cbc, camellia::Padding::pkcs7,
                                             plaintext, iv);
        // Corrupting the last ciphertext block randomizes the last plaintext
        // block, so the padding check must reject it with probability ~255/256.
        // Corrupting earlier blocks would leave the padding block intact.
        const std::size_t lastBlock = ciphertext.size() - camellia::kBlockSize;
        ciphertext[lastBlock + rng() % camellia::kBlockSize] ^=
            static_cast<std::uint8_t>(1u << (rng() % 8));
        try {
            (void)camellia::decrypt(cipher, Mode::cbc, camellia::Padding::pkcs7, ciphertext, iv);
        } catch (const camellia::Error& error) {
            if (error.code() == camellia::ErrorCode::padding_error) ++detected;
        }
    }
    EXPECT_GE(detected, 80u);
}

#else

TEST(OpenSSLReference, Unavailable) {
    GTEST_SKIP() << "OpenSSL was not found; independent reference tests are disabled";
}

#endif
