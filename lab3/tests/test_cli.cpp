#include "test_helpers.hpp"

#include "camellia/cli.hpp"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

namespace {

class TempDir {
public:
    TempDir() {
        static std::uint64_t counter = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("lab3_cli_test_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
        std::filesystem::create_directories(path_);
    }
    ~TempDir() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }
    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

void writeFile(const std::filesystem::path& path, const std::vector<std::uint8_t>& data) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(file);
    file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

std::vector<std::uint8_t> readFile(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return {};
    std::vector<std::uint8_t> data;
    char buffer[4096];
    while (file) {
        file.read(buffer, sizeof buffer);
        const auto got = file.gcount();
        if (got > 0) {
            data.insert(data.end(), reinterpret_cast<std::uint8_t*>(buffer),
                        reinterpret_cast<std::uint8_t*>(buffer) + got);
        }
    }
    return data;
}

struct CliResult {
    int code = -1;
    std::string out;
    std::string err;
};

CliResult call(const std::vector<std::string>& arguments) {
    std::vector<std::string> copy = arguments;
    std::vector<char*> argv;
    argv.reserve(copy.size());
    for (auto& argument : copy) argv.push_back(argument.data());
    std::ostringstream out;
    std::ostringstream err;
    const int code = camellia::runCli(static_cast<int>(argv.size()), argv.data(), out, err);
    return {code, out.str(), err.str()};
}

std::vector<std::string> baseFiles(const TempDir& dir) {
    return {"--key", (dir.path() / "key.bin").string(), "--iv", (dir.path() / "iv.bin").string()};
}

}  // namespace

TEST(Cli, EncryptDecryptRoundTripAllCombinations) {
    TempDir dir;
    const std::vector<std::uint8_t> key = testutil::makePattern(16, 2);
    const std::vector<std::uint8_t> iv = testutil::makePattern(16, 3);
    const std::vector<std::uint8_t> message = testutil::makePattern(100, 3);
    writeFile(dir.path() / "key.bin", key);
    writeFile(dir.path() / "iv.bin", iv);
    writeFile(dir.path() / "in.bin", message);

    struct Combination {
        const char* mode;
        const char* padding;
        bool paddingRequired;
    };
    const std::vector<Combination> combinations = {
        {"ECB", "PKCS7", true},      {"ECB", "ANSI-X923", true},
        {"ECB", "ISO10126", true},   {"ECB", "ISO7816-4", true},
        {"CBC", "PKCS7", true},      {"CBC", "ANSI-X923", true},
        {"CBC", "ISO10126", true},   {"CBC", "ISO7816-4", true},
        {"CFB", "NONE", false},      {"OFB", "NONE", false},
        {"CTR", "NONE", false},
    };

    for (const auto& combination : combinations) {
        SCOPED_TRACE(std::string(combination.mode) + "/" + combination.padding);
        const auto encrypted = dir.path() / ("cipher_" + std::string(combination.mode) + "_" + combination.padding + ".bin");
        const auto decrypted = dir.path() / ("plain_" + std::string(combination.mode) + "_" + combination.padding + ".bin");
        std::vector<std::string> args = {"lab3", "encrypt", "--mode", combination.mode};
        if (combination.paddingRequired) {
            args.insert(args.end(), {"--padding", combination.padding});
        }
        const auto files = baseFiles(dir);
        args.insert(args.end(), files.begin(), files.end());
        args.insert(args.end(), {"--in", (dir.path() / "in.bin").string(), "--out", encrypted.string()});
        const CliResult encryptResult = call(args);
        ASSERT_EQ(encryptResult.code, 0) << encryptResult.err;
        ASSERT_TRUE(std::filesystem::exists(encrypted));
        const auto ciphertext = readFile(encrypted);
        if (combination.paddingRequired) {
            EXPECT_EQ(ciphertext.size() % 16, 0u);
            EXPECT_GT(ciphertext.size(), message.size());
        } else {
            EXPECT_EQ(ciphertext.size(), message.size());
        }

        std::vector<std::string> decryptArgs = {"lab3", "decrypt", "--mode", combination.mode};
        if (combination.paddingRequired) {
            decryptArgs.insert(decryptArgs.end(), {"--padding", combination.padding});
        }
        decryptArgs.insert(decryptArgs.end(), files.begin(), files.end());
        decryptArgs.insert(decryptArgs.end(),
                           {"--in", encrypted.string(), "--out", decrypted.string()});
        const CliResult decryptResult = call(decryptArgs);
        ASSERT_EQ(decryptResult.code, 0) << decryptResult.err;
        EXPECT_EQ(readFile(decrypted), message);
    }
}

TEST(Cli, SelfTestCommand) {
    const CliResult result = call({"lab3", "selftest"});
    EXPECT_EQ(result.code, 0);
    EXPECT_NE(result.out.find("self-test summary"), std::string::npos);
}

TEST(Cli, WrongKeyLengthFailsAndRemovesOutput) {
    TempDir dir;
    writeFile(dir.path() / "key.bin", std::vector<std::uint8_t>(15, 0x11));
    writeFile(dir.path() / "iv.bin", testutil::makePattern(16, 0));
    writeFile(dir.path() / "in.bin", testutil::makePattern(16, 0));
    const auto output = dir.path() / "out.bin";
    writeFile(output, std::vector<std::uint8_t>(7, 0x77));

    const CliResult result = call({"lab3", "encrypt", "--mode", "CBC", "--padding", "PKCS7",
                                   "--key", (dir.path() / "key.bin").string(),
                                   "--iv", (dir.path() / "iv.bin").string(),
                                   "--in", (dir.path() / "in.bin").string(),
                                   "--out", output.string()});
    EXPECT_NE(result.code, 0);
    EXPECT_NE(result.err.find("key length"), std::string::npos);
    EXPECT_FALSE(std::filesystem::exists(output));
}

TEST(Cli, InvalidCombinationFailsAndRemovesOutput) {
    TempDir dir;
    writeFile(dir.path() / "key.bin", testutil::makePattern(16, 0));
    writeFile(dir.path() / "iv.bin", testutil::makePattern(16, 0));
    writeFile(dir.path() / "in.bin", testutil::makePattern(16, 0));
    const auto output = dir.path() / "out.bin";
    writeFile(output, std::vector<std::uint8_t>(7, 0x77));
    const CliResult result = call({"lab3", "encrypt", "--mode", "CBC",
                                   "--key", (dir.path() / "key.bin").string(),
                                   "--iv", (dir.path() / "iv.bin").string(),
                                   "--in", (dir.path() / "in.bin").string(),
                                   "--out", output.string()});
    EXPECT_NE(result.code, 0);
    EXPECT_FALSE(std::filesystem::exists(output));
}

TEST(Cli, InvalidOptionFailsAndRemovesOutput) {
    TempDir dir;
    const auto output = dir.path() / "out.bin";
    writeFile(output, std::vector<std::uint8_t>(7, 0x77));
    const CliResult result = call({"lab3", "encrypt", "--mode", "XTS",
                                   "--out", output.string()});
    EXPECT_NE(result.code, 0);
    EXPECT_NE(result.err.find("mode"), std::string::npos);
    EXPECT_FALSE(std::filesystem::exists(output));
}

TEST(Cli, EmptyAndMisalignedCiphertextFail) {
    TempDir dir;
    writeFile(dir.path() / "key.bin", testutil::makePattern(16, 0));
    writeFile(dir.path() / "iv.bin", testutil::makePattern(16, 0));
    writeFile(dir.path() / "empty.bin", {});
    writeFile(dir.path() / "bad.bin", testutil::makePattern(17, 1));
    for (const char* input : {"empty.bin", "bad.bin"}) {
        const auto output = dir.path() / (std::string("out_") + input);
        const CliResult result = call({"lab3", "decrypt", "--mode", "ECB", "--padding", "PKCS7",
                                       "--key", (dir.path() / "key.bin").string(),
                                       "--in", (dir.path() / input).string(),
                                       "--out", output.string()});
        EXPECT_NE(result.code, 0);
        EXPECT_FALSE(std::filesystem::exists(output));
    }
}

TEST(Cli, OutputMustDifferFromInputAndInputIsPreserved) {
    TempDir dir;
    const auto input = dir.path() / "in.bin";
    const std::vector<std::uint8_t> original = testutil::makePattern(64, 3);
    writeFile(input, original);
    writeFile(dir.path() / "key.bin", testutil::makePattern(16, 0));
    writeFile(dir.path() / "iv.bin", testutil::makePattern(16, 0));
    const CliResult result = call({"lab3", "encrypt", "--mode", "CTR",
                                   "--key", (dir.path() / "key.bin").string(),
                                   "--iv", (dir.path() / "iv.bin").string(),
                                   "--in", input.string(),
                                   "--out", input.string()});
    EXPECT_NE(result.code, 0);
    EXPECT_EQ(readFile(input), original);
}

TEST(Cli, UnknownCommandModeAndActionFail) {
    EXPECT_NE(call({"lab3", "frobnicate"}).code, 0);
    EXPECT_NE(call({"lab3", "encrypt", "--mode", "XTS"}).code, 0);
    EXPECT_NE(call({"lab3", "encrypt"}).code, 0);
}
