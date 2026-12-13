#include "camellia/cli.hpp"

#include "camellia/camellia.hpp"
#include "camellia/modes.hpp"
#include "camellia/selftest.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace camellia {
namespace {

constexpr std::size_t kIoChunk = 8192;

void printUsage(std::ostream& out) {
    out << "Camellia block cipher laboratory work\n"
           "\n"
           "Usage:\n"
           "  lab3 selftest [--verbose]\n"
           "  lab3 encrypt --mode MODE [--padding PAD] [--in FILE] [--key FILE]\n"
           "                [--iv FILE] [--out FILE]\n"
           "  lab3 decrypt --mode MODE [--padding PAD] [--in FILE] [--key FILE]\n"
           "                [--iv FILE] [--out FILE]\n"
           "\n"
           "Modes: ECB, CBC, CFB, OFB, CTR\n"
           "Padding (ECB/CBC only): PKCS7, ANSI-X923, ISO10126, ISO7816-4\n"
           "Default files: in.bin, key.bin, iv.bin, out.bin\n"
           "IV is exactly 16 bytes and is ignored by ECB.\n"
           "\n"
           "The self-test suite runs automatically before every encrypt/decrypt.\n";
}

struct Options {
    std::string input = "in.bin";
    std::string key = "key.bin";
    std::string iv = "iv.bin";
    std::string output = "out.bin";
    Mode mode = Mode::ecb;
    Padding padding = Padding::none;
    bool hasMode = false;
    bool hasPadding = false;
};

[[noreturn]] void usageError(const std::string& message) {
    throw Error(ErrorCode::invalid_combination, message);
}

std::string_view nextValue(int argc, char** argv, int& index, std::string_view option) {
    if (index + 1 >= argc) {
        usageError("missing value for " + std::string(option));
    }
    ++index;
    return argv[index];
}

Options parseOptions(int argc, char** argv, int start) {
    Options options;
    for (int i = start; i < argc; ++i) {
        const std::string_view arg = argv[i];

        const auto take = [&](std::string_view name) -> std::optional<std::string_view> {
            if (arg == name) return nextValue(argc, argv, i, name);
            const std::string prefix = std::string(name) + "=";
            if (arg.starts_with(prefix)) return arg.substr(prefix.size());
            return std::nullopt;
        };

        if (const auto inputValue = take("--in")) {
            options.input = std::string(*inputValue);
        } else if (const auto keyValue = take("--key")) {
            options.key = std::string(*keyValue);
        } else if (const auto ivValue = take("--iv")) {
            options.iv = std::string(*ivValue);
        } else if (const auto outputValue = take("--out")) {
            options.output = std::string(*outputValue);
        } else if (const auto modeValue = take("--mode")) {
            options.mode = parseMode(*modeValue);
            options.hasMode = true;
        } else if (const auto paddingValue = take("--padding")) {
            options.padding = parsePadding(*paddingValue);
            options.hasPadding = true;
        } else {
            usageError("unknown option '" + std::string(arg) + "'");
        }
    }
    if (!options.hasMode) usageError("missing required option --mode");
    return options;
}

Bytes readFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw Error(ErrorCode::io_error, "cannot open input file '" + path + "'");
    }
    Bytes data;
    std::array<std::uint8_t, kIoChunk> buffer{};
    while (file) {
        file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = file.gcount();
        if (got > 0) {
            data.insert(data.end(), buffer.begin(), buffer.begin() + got);
        }
    }
    if (!file.eof()) {
        throw Error(ErrorCode::io_error, "cannot read input file '" + path + "'");
    }
    return data;
}

std::filesystem::path normalized(const std::string& path) {
    std::error_code error;
    auto result = std::filesystem::weakly_canonical(std::filesystem::path(path), error);
    if (error) {
        result = std::filesystem::absolute(std::filesystem::path(path), error);
        if (error) return std::filesystem::path(path).lexically_normal();
    }
    return result.lexically_normal();
}

bool samePath(const std::string& first, const std::string& second) {
    return normalized(first) == normalized(second);
}

void removeOutput(const std::string& path) noexcept {
    std::error_code error;
    std::filesystem::remove(std::filesystem::path(path), error);
}

// Best-effort scan of the command line used for cleanup when option parsing
// itself fails.  Defaults match the required file names.
struct PathHints {
    std::string input = "in.bin";
    std::string key = "key.bin";
    std::string iv = "iv.bin";
    std::string output = "out.bin";
};

PathHints scanPathHints(int argc, char** argv, int start) {
    PathHints hints;
    for (int i = start; i < argc; ++i) {
        const std::string_view arg = argv[i];
        const auto value = [&](std::string_view name) -> std::optional<std::string_view> {
            if (arg == name) {
                if (i + 1 >= argc) return std::nullopt;
                return argv[++i];
            }
            const std::string prefix = std::string(name) + "=";
            if (arg.starts_with(prefix)) return arg.substr(prefix.size());
            return std::nullopt;
        };
        if (const auto input = value("--in")) {
            hints.input = std::string(*input);
        } else if (const auto key = value("--key")) {
            hints.key = std::string(*key);
        } else if (const auto iv = value("--iv")) {
            hints.iv = std::string(*iv);
        } else if (const auto output = value("--out")) {
            hints.output = std::string(*output);
        }
    }
    return hints;
}

void removeStaleOutput(const PathHints& hints) {
    // Never delete an input/key/IV file merely because it was also named as
    // the output: such an invocation is rejected, and the input must survive.
    if (samePath(hints.output, hints.input) || samePath(hints.output, hints.key) ||
        samePath(hints.output, hints.iv)) {
        return;
    }
    removeOutput(hints.output);
}

struct SelfTestOutcome {
    SelfTestReport report;
};

SelfTestOutcome ensureSelfTests(std::ostream& out, std::ostream& err) {
    SelfTestReport report = runSelfTests(false);
    if (!report.passed) {
        err << "self-test failed: " << report.failed << " of " << report.total
            << " tests did not pass (seed " << report.seed << ")\n";
        for (const std::string& failure : report.failures) err << "  " << failure << '\n';
        throw Error(ErrorCode::selftest_failed, "automatic self-test failed");
    }
    out << "self-test: " << report.total << " tests, " << report.dynamicTrials
        << " dynamic trials, seed " << report.seed << " - OK\n";
    return {std::move(report)};
}

int runSelfTestCommand(const Options&, int argc, char** argv, int start, std::ostream& out) {
    bool verbose = false;
    for (int i = start; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--verbose" || arg == "-v") {
            verbose = true;
        } else if (arg == "--help" || arg == "-h") {
            printUsage(out);
            return 0;
        } else {
            throw Error(ErrorCode::invalid_combination, "unknown selftest option '" + std::string(arg) + "'");
        }
    }
    const SelfTestReport report = runSelfTests(verbose);
    out << "\nself-test summary: " << (report.total - report.failed) << "/" << report.total
        << " tests passed, dynamic trials=" << report.dynamicTrials << ", seed=" << report.seed
        << "\n";
    if (!report.passed) {
        for (const std::string& failure : report.failures) out << "FAILED: " << failure << '\n';
        return 1;
    }
    return 0;
}

void validateOutputPaths(const Options& options) {
    if (samePath(options.output, options.input) || samePath(options.output, options.key) ||
        samePath(options.output, options.iv)) {
        throw Error(ErrorCode::io_error,
                    "output path must differ from input, key and IV paths: '" + options.output + "'");
    }
}

int processFiles(const Options& options, Direction direction, std::ostream& out) {
    const Bytes key = readFile(options.key);
    Camellia cipher(key);

    Bytes iv;
    if (modeUsesIv(options.mode)) {
        iv = readFile(options.iv);
        if (iv.size() != kBlockSize) {
            throw Error(ErrorCode::invalid_iv_length,
                        "IV file must contain exactly 16 bytes, got " + std::to_string(iv.size()));
        }
    }

    StreamProcessor processor(cipher, options.mode, direction, options.padding, iv,
                              systemRandomFiller());

    std::ifstream input(options.input, std::ios::binary);
    if (!input) {
        throw Error(ErrorCode::io_error, "cannot open input file '" + options.input + "'");
    }
    std::ofstream output(options.output, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw Error(ErrorCode::io_error, "cannot create output file '" + options.output + "'");
    }

    std::array<std::uint8_t, kIoChunk> buffer{};
    Bytes produced;
    std::size_t inputBytes = 0;
    std::size_t outputBytes = 0;

    while (input) {
        input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize got = input.gcount();
        if (got > 0) {
            inputBytes += static_cast<std::size_t>(got);
            produced.clear();
            processor.update(std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(got)),
                             produced);
            if (!produced.empty()) {
                output.write(reinterpret_cast<const char*>(produced.data()),
                             static_cast<std::streamsize>(produced.size()));
            }
            outputBytes += produced.size();
            if (!output) {
                throw Error(ErrorCode::io_error, "cannot write output file '" + options.output + "'");
            }
        }
    }
    if (!input.eof()) {
        throw Error(ErrorCode::io_error, "cannot read input file '" + options.input + "'");
    }

    produced.clear();
    processor.finish(produced);
    if (!produced.empty()) {
        output.write(reinterpret_cast<const char*>(produced.data()),
                     static_cast<std::streamsize>(produced.size()));
    }
    outputBytes += produced.size();
    output.close();
    if (!output) {
        throw Error(ErrorCode::io_error, "cannot finalize output file '" + options.output + "'");
    }

    out << directionName(direction) << ": " << inputBytes << " -> " << outputBytes
        << " bytes, mode=" << modeName(options.mode)
        << (options.padding == Padding::none ? "" : " padding=")
        << (options.padding == Padding::none ? "" : std::string(paddingName(options.padding)))
        << ", output='" << options.output << "'\n";
    return 0;
}

}  // namespace

int runCli(int argc, char** argv, std::ostream& out, std::ostream& err) {
    if (argc < 2) {
        printUsage(err);
        return 2;
    }

    const std::string_view command = argv[1];
    if (command == "--help" || command == "-h" || command == "help") {
        printUsage(out);
        return 0;
    }

    const bool dataCommand = command == "encrypt" || command == "decrypt";
    const PathHints pathHints = dataCommand ? scanPathHints(argc, argv, 2) : PathHints{};

    try {
        if (command == "selftest") {
            const Options dummy;
            return runSelfTestCommand(dummy, argc, argv, 2, out);
        }

        Direction direction;
        if (command == "encrypt") {
            direction = Direction::encrypt;
        } else if (command == "decrypt") {
            direction = Direction::decrypt;
        } else {
            throw Error(ErrorCode::invalid_mode,
                        "unknown command '" + std::string(command) +
                            "' (expected selftest, encrypt or decrypt)");
        }

        if (argc >= 3 && (std::string_view(argv[2]) == "--help" || std::string_view(argv[2]) == "-h")) {
            printUsage(out);
            return 0;
        }

        Options options = parseOptions(argc, argv, 2);
        if (!options.hasPadding && !modeRequiresPadding(options.mode)) {
            options.padding = Padding::none;
        }

        // Validate before enabling cleanup: an output path equal to an input
        // path must never cause the input file to be deleted.
        validateOutputPaths(options);

        try {
            const SelfTestOutcome selfTest = ensureSelfTests(out, err);
            (void)selfTest;
            return processFiles(options, direction, out);
        } catch (...) {
            removeOutput(options.output);
            throw;
        }
    } catch (const Error& error) {
        if (dataCommand) removeStaleOutput(pathHints);
        err << "error: " << error.what() << '\n';
        return 1;
    } catch (const std::exception& error) {
        if (dataCommand) removeStaleOutput(pathHints);
        err << "internal error: " << error.what() << '\n';
        return 1;
    }
}

}  // namespace camellia
