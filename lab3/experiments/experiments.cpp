#include "camellia/camellia.hpp"
#include "camellia/modes.hpp"
#include "camellia/padding.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <random>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using camellia::Block;
using camellia::Bytes;
using camellia::Camellia;
using camellia::Mode;

constexpr std::uint64_t kAvalancheSeed = 0xA5A5C0FFEE000001ULL;
constexpr std::uint64_t kErrorSeed = 0xE770A00000000001ULL;
constexpr std::uint64_t kMisuseSeed = 0x315E000000000001ULL;
constexpr std::size_t kAvalancheTrials = 1000;
constexpr std::size_t kErrorTrials = 100;
constexpr std::size_t kErrorMessageBytes = 5 * camellia::kBlockSize;
constexpr std::size_t kCiphertextErrorByte = 17;  // second block (bytes 16..31)
constexpr std::size_t kCiphertextErrorBit = 3;
constexpr std::size_t kIvErrorByte = 5;
constexpr std::size_t kIvErrorBit = 2;
constexpr double kIdealAvalancheStddev = 5.656854249492381;

std::string hex(std::span<const std::uint8_t> bytes) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::uint8_t byte : bytes) out << std::setw(2) << static_cast<unsigned>(byte);
    return out.str();
}

Bytes randomBytes(std::mt19937_64& rng, std::size_t count) {
    Bytes result(count);
    for (auto& byte : result) byte = static_cast<std::uint8_t>(rng());
    return result;
}

std::size_t hammingDistance(std::span<const std::uint8_t> first,
                            std::span<const std::uint8_t> second) {
    std::size_t distance = 0;
    for (std::size_t i = 0; i < std::min(first.size(), second.size()); ++i) {
        distance += static_cast<std::size_t>(
            std::popcount(static_cast<unsigned>(first[i] ^ second[i])));
    }
    return distance;
}

struct Stats {
    double mean = 0;
    double stddev = 0;
    std::size_t minimum = 0;
    std::size_t maximum = 0;
};

Stats computeStats(const std::vector<std::size_t>& values) {
    Stats stats;
    if (values.empty()) return stats;
    const double sum = std::accumulate(values.begin(), values.end(), 0.0);
    stats.mean = sum / static_cast<double>(values.size());
    double variance = 0;
    for (std::size_t value : values) {
        const double diff = static_cast<double>(value) - stats.mean;
        variance += diff * diff;
    }
    stats.stddev = values.size() > 1
                       ? std::sqrt(variance / static_cast<double>(values.size() - 1))
                       : 0.0;
    stats.minimum = *std::min_element(values.begin(), values.end());
    stats.maximum = *std::max_element(values.begin(), values.end());
    return stats;
}

void writeAvalanche(const std::filesystem::path& directory, const std::string& name,
                    bool keyAvalanche) {
    std::mt19937_64 rng(kAvalancheSeed + (keyAvalanche ? 1 : 0));
    std::ofstream trialsFile(directory / (name + "_trials.csv"));
    trialsFile << "trial,bit_index,key_size,key_hex,plaintext_hex,hamming_distance\n";
    std::vector<std::size_t> distances;
    distances.reserve(kAvalancheTrials);
    std::array<std::size_t, 33> histogram{};

    for (std::size_t trial = 0; trial < kAvalancheTrials; ++trial) {
        const Bytes key = randomBytes(rng, 16);
        Block message{};
        const Bytes messageBytes = randomBytes(rng, 16);
        std::copy(messageBytes.begin(), messageBytes.end(), message.begin());
        const std::size_t bitIndex = static_cast<std::size_t>(rng() % 128);
        std::size_t distance = 0;

        if (keyAvalanche) {
            Bytes modifiedKey = key;
            modifiedKey[bitIndex / 8] ^= static_cast<std::uint8_t>(1u << (bitIndex % 8));
            const Camellia first(key);
            const Camellia second(modifiedKey);
            const Block ciphertextA = first.encryptBlock(message);
            const Block ciphertextB = second.encryptBlock(message);
            distance = hammingDistance(ciphertextA, ciphertextB);
        } else {
            Block modified = message;
            modified[bitIndex / 8] ^= static_cast<std::uint8_t>(1u << (bitIndex % 8));
            const Camellia cipher(key);
            const Block ciphertextA = cipher.encryptBlock(message);
            const Block ciphertextB = cipher.encryptBlock(modified);
            distance = hammingDistance(ciphertextA, ciphertextB);
        }

        distances.push_back(distance);
        const std::size_t bin = std::min<std::size_t>(distance / 4, histogram.size() - 1);
        ++histogram[bin];
        trialsFile << trial << ',' << bitIndex << ",128," << hex(key) << ',' << hex(message)
                   << ',' << distance << '\n';
    }

    const Stats stats = computeStats(distances);
    std::size_t within56to72 = 0;
    std::size_t within48to80 = 0;
    for (std::size_t value : distances) {
        if (value >= 56 && value <= 72) ++within56to72;
        if (value >= 48 && value <= 80) ++within48to80;
    }

    // The summary is truncated once in main(); each experiment appends a row.
    std::ofstream summary(directory / "avalanche_summary.csv", std::ios::app);
    summary << name << ',' << (kAvalancheSeed + (keyAvalanche ? 1 : 0)) << ',' << kAvalancheTrials
            << ',' << std::fixed << std::setprecision(4) << stats.mean << ',' << stats.stddev << ','
            << stats.minimum << ',' << stats.maximum << ','
            << (stats.mean / 128.0) << ',' << kIdealAvalancheStddev << ','
            << static_cast<double>(within56to72) / static_cast<double>(kAvalancheTrials) << ','
            << static_cast<double>(within48to80) / static_cast<double>(kAvalancheTrials) << '\n';

    std::ofstream histogramFile(directory / (name + "_histogram.csv"));
    histogramFile << "bin_low,bin_high,count\n";
    for (std::size_t bin = 0; bin < histogram.size(); ++bin) {
        const std::size_t low = bin * 4;
        const std::size_t high = std::min<std::size_t>(128, low + 3);
        histogramFile << low << ',' << high << ',' << histogram[bin] << '\n';
    }

    std::cout << name << ": trials=" << kAvalancheTrials << " mean=" << std::fixed
              << std::setprecision(2) << stats.mean << " stddev=" << stats.stddev
              << " min=" << stats.minimum << " max=" << stats.maximum
              << " mean_fraction=" << std::setprecision(4) << (stats.mean / 128.0)
              << " P(56..72)=" << std::setprecision(3)
              << static_cast<double>(within56to72) / static_cast<double>(kAvalancheTrials) << '\n';
}

struct ErrorResult {
    std::size_t differingBytes = 0;
    long firstDiffering = -1;
    long lastDiffering = -1;
    std::size_t affectedBlocks = 0;
    long firstAffectedBlock = -1;
    long lastAffectedBlock = -1;
    long resyncBlock = 0;
    std::vector<std::size_t> blockDistances;
};

ErrorResult compareBlocks(std::span<const std::uint8_t> original,
                          std::span<const std::uint8_t> recovered) {
    ErrorResult result;
    const std::size_t length = std::min(original.size(), recovered.size());
    const std::size_t blockCount =
        (length + camellia::kBlockSize - 1) / camellia::kBlockSize;
    result.blockDistances.assign(blockCount, 0);
    for (std::size_t i = 0; i < length; ++i) {
        const unsigned difference =
            static_cast<unsigned>(original[i] ^ recovered[i]);
        if (difference == 0) continue;
        ++result.differingBytes;
        result.blockDistances[i / camellia::kBlockSize] +=
            static_cast<std::size_t>(std::popcount(difference));
        if (result.firstDiffering < 0) result.firstDiffering = static_cast<long>(i);
        result.lastDiffering = static_cast<long>(i);
    }
    result.affectedBlocks =
        static_cast<std::size_t>(std::count_if(result.blockDistances.begin(),
                                               result.blockDistances.end(),
                                               [](std::size_t value) { return value != 0; }));
    if (result.firstDiffering >= 0) {
        result.firstAffectedBlock =
            result.firstDiffering / static_cast<long>(camellia::kBlockSize);
        result.lastAffectedBlock =
            result.lastDiffering / static_cast<long>(camellia::kBlockSize);
        const long next = result.lastAffectedBlock + 1;
        result.resyncBlock = next < static_cast<long>(blockCount) ? next : -1;
    }
    return result;
}

struct ErrorRun {
    Bytes ciphertext;
    Bytes recovered;
    ErrorResult result;
};

ErrorRun runErrorTrial(const Camellia& cipher, Mode mode, std::span<const std::uint8_t> message,
                       std::span<const std::uint8_t> iv, bool ivError, std::size_t bitIndex) {
    const camellia::Padding padding =
        camellia::modeRequiresPadding(mode) ? camellia::Padding::pkcs7
                                           : camellia::Padding::none;
    ErrorRun run;
    run.ciphertext = camellia::encrypt(cipher, mode, padding, message, iv);
    Bytes corruptedCiphertext = run.ciphertext;
    Bytes corruptedIv(iv.begin(), iv.end());
    if (ivError) {
        corruptedIv[bitIndex / 8] ^= static_cast<std::uint8_t>(1u << (bitIndex % 8));
    } else {
        corruptedCiphertext[bitIndex / 8] ^=
            static_cast<std::uint8_t>(1u << (bitIndex % 8));
    }
    run.recovered =
        camellia::decrypt(cipher, mode, padding, corruptedCiphertext, corruptedIv);
    run.result = compareBlocks(message, run.recovered);
    return run;
}

void writeErrorPropagation(const std::filesystem::path& directory) {
    const std::array<Mode, 5> modes = {Mode::ecb, Mode::cbc, Mode::cfb, Mode::ofb, Mode::ctr};

    // One common deterministic key/IV/message for the representative per-block
    // table.  With a 5-block message the corrupted ciphertext block is the
    // second block, far away from the PKCS#7 block used by ECB/CBC.
    std::mt19937_64 fixedRng(kErrorSeed);
    const Bytes fixedKey = randomBytes(fixedRng, 16);
    const Bytes fixedIv = randomBytes(fixedRng, camellia::kBlockSize);
    const Bytes fixedMessage = randomBytes(fixedRng, kErrorMessageBytes);
    const Camellia fixedCipher(fixedKey);
    const std::size_t ciphertextBitIndex =
        kCiphertextErrorByte * 8 + kCiphertextErrorBit;
    const std::size_t ivBitIndex = kIvErrorByte * 8 + kIvErrorBit;

    {
        std::ofstream parameters(directory / "error_propagation_parameters.csv");
        parameters << "parameter,value\n";
        parameters << "seed," << kErrorSeed << '\n';
        parameters << "key_hex," << hex(fixedKey) << '\n';
        parameters << "iv_hex," << hex(fixedIv) << '\n';
        parameters << "message_hex," << hex(fixedMessage) << '\n';
        parameters << "message_length," << kErrorMessageBytes << '\n';
        parameters << "ciphertext_error_bit_index," << ciphertextBitIndex << '\n';
        parameters << "iv_error_bit_index," << ivBitIndex << '\n';
    }

    std::ofstream blocksFile(directory / "error_propagation_representative_blocks.csv");
    blocksFile << "mode,error_source,bit_index,block_index,original_block_hex,"
                  "recovered_block_hex,hamming_distance\n";
    std::ofstream representativeFile(directory / "error_propagation_representative.csv");
    representativeFile << "mode,error_source,bit_index,message_length,differing_bytes,"
                          "affected_blocks,first_affected_block,last_affected_block,resync_block\n";

    for (Mode mode : modes) {
        for (const std::string errorSource : {"ciphertext", "iv"}) {
            if (errorSource == "iv" && !camellia::modeUsesIv(mode)) continue;
            const bool ivError = errorSource == "iv";
            const std::size_t bitIndex = ivError ? ivBitIndex : ciphertextBitIndex;
            const ErrorRun run =
                runErrorTrial(fixedCipher, mode, fixedMessage, fixedIv, ivError, bitIndex);
            representativeFile << camellia::modeName(mode) << ',' << errorSource << ','
                               << bitIndex << ',' << fixedMessage.size() << ','
                               << run.result.differingBytes << ',' << run.result.affectedBlocks
                               << ',' << run.result.firstAffectedBlock << ','
                               << run.result.lastAffectedBlock << ',' << run.result.resyncBlock
                               << '\n';
            for (std::size_t block = 0; block < run.result.blockDistances.size(); ++block) {
                const std::size_t offset = block * camellia::kBlockSize;
                const std::size_t length =
                    std::min(camellia::kBlockSize, fixedMessage.size() - offset);
                const auto original =
                    std::span<const std::uint8_t>(fixedMessage).subspan(offset, length);
                const auto recovered =
                    std::span<const std::uint8_t>(run.recovered).subspan(offset, length);
                blocksFile << camellia::modeName(mode) << ',' << errorSource << ',' << bitIndex
                           << ',' << block << ',' << hex(original) << ',' << hex(recovered) << ','
                           << run.result.blockDistances[block] << '\n';
            }
        }
    }

    // Aggregate over random keys/messages/IVs.  Ciphertext corruption is always
    // confined to the second ciphertext block; IV corruption to a random IV bit.
    std::ofstream trialsFile(directory / "error_propagation_trials.csv");
    trialsFile << "mode,error_source,trial,bit_index,error_block,message_length,differing_bytes,"
                  "first_differing,last_differing,affected_blocks,resync_block\n";
    std::ofstream summary(directory / "error_propagation_summary.csv");
    summary << "mode,error_source,seed,trials,mean_differing_bytes,min,max,"
               "mean_affected_blocks,note\n";

    for (std::size_t modeIndex = 0; modeIndex < modes.size(); ++modeIndex) {
        const Mode mode = modes[modeIndex];
        for (std::size_t sourceIndex = 0; sourceIndex < 2; ++sourceIndex) {
            const std::string errorSource = sourceIndex == 0 ? "ciphertext" : "iv";
            if (errorSource == "iv" && !camellia::modeUsesIv(mode)) {
                summary << camellia::modeName(mode) << ",iv,-,0,0.0000,0,0,0.0000,"
                           "IV is not used by ECB\n";
                continue;
            }
            const std::uint64_t seed = kErrorSeed + modeIndex * 2 + sourceIndex;
            std::mt19937_64 rng(seed);
            std::vector<std::size_t> differing;
            std::vector<std::size_t> blocks;
            for (std::size_t trial = 0; trial < kErrorTrials; ++trial) {
                const Bytes key = randomBytes(rng, 16);
                const Bytes message = randomBytes(rng, kErrorMessageBytes);
                const Bytes iv = randomBytes(rng, camellia::kBlockSize);
                const Camellia cipher(key);
                const bool ivError = errorSource == "iv";
                const std::size_t bitIndex =
                    ivError ? static_cast<std::size_t>(rng() % (iv.size() * 8))
                            : camellia::kBlockSize * 8 +
                                  static_cast<std::size_t>(rng() % (camellia::kBlockSize * 8));
                const ErrorRun run =
                    runErrorTrial(cipher, mode, message, iv, ivError, bitIndex);
                differing.push_back(run.result.differingBytes);
                blocks.push_back(run.result.affectedBlocks);
                trialsFile << camellia::modeName(mode) << ',' << errorSource << ',' << trial << ','
                           << bitIndex << ',' << (bitIndex / 8 / camellia::kBlockSize) << ','
                           << kErrorMessageBytes << ',' << run.result.differingBytes << ','
                           << run.result.firstDiffering << ',' << run.result.lastDiffering << ','
                           << run.result.affectedBlocks << ',' << run.result.resyncBlock << '\n';
            }
            const Stats stats = computeStats(differing);
            const Stats blockStats = computeStats(blocks);
            summary << camellia::modeName(mode) << ',' << errorSource << ',' << seed << ','
                    << kErrorTrials << ',' << std::fixed << std::setprecision(4) << stats.mean
                    << ',' << stats.minimum << ',' << stats.maximum << ',' << blockStats.mean
                    << ",random keys and messages\n";
        }
    }
    std::cout << "error propagation: representative per-block table plus " << modes.size()
              << " modes x 2 error sources x " << kErrorTrials
              << " randomised trials (ECB IV not applicable)\n";
}

void writeMisuse(const std::filesystem::path& directory) {
    std::mt19937_64 rng(kMisuseSeed);
    const Bytes key = randomBytes(rng, 16);
    const Bytes iv = randomBytes(rng, 16);
    const Camellia cipher(key);

    // 1. ECB leaks equality of plaintext blocks.  CBC does not.
    const Bytes repeated = [] {
        Bytes data;
        for (int block = 0; block < 4; ++block) {
            for (int i = 0; i < 16; ++i) data.push_back(static_cast<std::uint8_t>(0x40 + i));
        }
        return data;
    }();
    const Bytes ecb = camellia::raw::encrypt(cipher, Mode::ecb, repeated, {});
    const Bytes cbc = camellia::raw::encrypt(cipher, Mode::cbc, repeated, iv);
    {
        std::ofstream file(directory / "misuse_ecb_repeated_blocks.csv");
        file << "scheme,block_index,plaintext_block_hex,ciphertext_block_hex\n";
        for (std::size_t block = 0; block < 4; ++block) {
            const std::span<const std::uint8_t> plain(repeated.data() + block * 16, 16);
            const std::span<const std::uint8_t> ecbBlock(ecb.data() + block * 16, 16);
            const std::span<const std::uint8_t> cbcBlock(cbc.data() + block * 16, 16);
            file << "ECB," << block << ',' << hex(plain) << ',' << hex(ecbBlock) << '\n';
            file << "CBC," << block << ',' << hex(plain) << ',' << hex(cbcBlock) << '\n';
        }
    }
    const auto distinctBlocks = [](std::span<const std::uint8_t> data) {
        std::vector<std::string> seen;
        for (std::size_t offset = 0; offset + 16 <= data.size(); offset += 16) {
            seen.push_back(hex(data.subspan(offset, 16)));
        }
        std::sort(seen.begin(), seen.end());
        return static_cast<std::size_t>(std::unique(seen.begin(), seen.end()) - seen.begin());
    };
    const std::size_t ecbDistinct = distinctBlocks(ecb);
    const std::size_t cbcDistinct = distinctBlocks(cbc);

    // 2. IV reuse with CTR/OFB reuses the keystream; XOR of ciphertexts equals
    //    XOR of plaintexts, allowing recovery of one message from the other.
    const Bytes messageA = randomBytes(rng, 64);
    std::string known = "Known second message, reused IV!";
    known.resize(64, '.');
    const Bytes messageB(known.begin(), known.end());
    std::ofstream reuse(directory / "misuse_iv_reuse.csv");
    reuse << "mode,byte_index,xor_ciphertext,xor_plaintext,recovered_A_byte,actual_A_byte,match\n";
    std::size_t ctrMatches = 0;
    std::size_t ofbMatches = 0;
    for (Mode mode : {Mode::ctr, Mode::ofb}) {
        const Bytes encryptedA = camellia::raw::encrypt(cipher, mode, messageA, iv);
        const Bytes encryptedB = camellia::raw::encrypt(cipher, mode, messageB, iv);
        for (std::size_t i = 0; i < messageA.size(); ++i) {
            const std::uint8_t xorCipher = static_cast<std::uint8_t>(encryptedA[i] ^ encryptedB[i]);
            const std::uint8_t xorPlain = static_cast<std::uint8_t>(messageA[i] ^ messageB[i]);
            const std::uint8_t recovered = static_cast<std::uint8_t>(xorCipher ^ messageB[i]);
            const bool match = recovered == messageA[i];
            if (mode == Mode::ctr && match) ++ctrMatches;
            if (mode == Mode::ofb && match) ++ofbMatches;
            reuse << camellia::modeName(mode) << ',' << i << ','
                  << static_cast<unsigned>(xorCipher) << ',' << static_cast<unsigned>(xorPlain)
                  << ',' << static_cast<unsigned>(recovered) << ','
                  << static_cast<unsigned>(messageA[i]) << ',' << (match ? 1 : 0) << '\n';
        }
    }

    // 3. Controlled modification without the key.
    //    CTR: set a chosen plaintext fragment to a chosen value by XORing the
    //    corresponding ciphertext bytes with P_old xor P_target.
    //    CBC: set the first plaintext block by changing the IV to
    //    IV xor P_old xor P_target; the ciphertext itself stays unchanged.
    const Bytes controlledPlaintext = [] {
        Bytes data(5 * camellia::kBlockSize);
        for (std::size_t i = 0; i < data.size(); ++i) {
            data[i] = static_cast<std::uint8_t>(i);
        }
        return data;
    }();
    constexpr std::size_t kCtrTargetStart = 4;
    const std::string ctrTargetText = "BSU-2026";
    const Bytes ctrTarget(ctrTargetText.begin(), ctrTargetText.end());
    const std::string cbcTargetText = "BSU-CBC-TARGET!!";
    const Bytes cbcTarget(cbcTargetText.begin(), cbcTargetText.end());

    const Bytes ctrCiphertext =
        camellia::raw::encrypt(cipher, Mode::ctr, controlledPlaintext, iv);
    Bytes ctrModified = ctrCiphertext;
    for (std::size_t i = 0; i < ctrTarget.size(); ++i) {
        const std::size_t index = kCtrTargetStart + i;
        ctrModified[index] ^=
            static_cast<std::uint8_t>(controlledPlaintext[index] ^ ctrTarget[i]);
    }
    const Bytes ctrRecovered =
        camellia::raw::decrypt(cipher, Mode::ctr, ctrModified, iv);
    const bool ctrTargetMatched = std::equal(
        ctrTarget.begin(), ctrTarget.end(),
        std::span<const std::uint8_t>(ctrRecovered).subspan(kCtrTargetStart, ctrTarget.size()).begin());

    const Bytes cbcCiphertext =
        camellia::raw::encrypt(cipher, Mode::cbc, controlledPlaintext, iv);
    Bytes cbcModifiedIv = iv;
    for (std::size_t i = 0; i < cbcTarget.size(); ++i) {
        cbcModifiedIv[i] ^=
            static_cast<std::uint8_t>(controlledPlaintext[i] ^ cbcTarget[i]);
    }
    const Bytes cbcRecovered =
        camellia::raw::decrypt(cipher, Mode::cbc, cbcCiphertext, cbcModifiedIv);
    const bool cbcTargetMatched = std::equal(
        cbcTarget.begin(), cbcTarget.end(),
        std::span<const std::uint8_t>(cbcRecovered).first(cbcTarget.size()).begin());

    {
        std::ofstream file(directory / "misuse_controlled_modification.csv");
        file << "scheme,changed_input,change_region,plaintext_before_hex,"
                "plaintext_after_hex,target_hex,target_match,input_before_hex,input_after_hex\n";
        file << "CTR,ciphertext,bytes " << kCtrTargetStart << ".."
             << (kCtrTargetStart + ctrTarget.size() - 1) << ','
             << hex(std::span<const std::uint8_t>(controlledPlaintext)
                        .subspan(kCtrTargetStart, ctrTarget.size()))
             << ','
             << hex(std::span<const std::uint8_t>(ctrRecovered)
                        .subspan(kCtrTargetStart, ctrTarget.size()))
             << ',' << hex(ctrTarget) << ',' << (ctrTargetMatched ? 1 : 0) << ','
             << hex(std::span<const std::uint8_t>(ctrCiphertext)
                        .subspan(kCtrTargetStart, ctrTarget.size()))
             << ','
             << hex(std::span<const std::uint8_t>(ctrModified)
                        .subspan(kCtrTargetStart, ctrTarget.size()))
             << '\n';
        file << "CBC,IV,bytes 0..15,"
             << hex(std::span<const std::uint8_t>(controlledPlaintext).first(16)) << ','
             << hex(std::span<const std::uint8_t>(cbcRecovered).first(16)) << ','
             << hex(cbcTarget) << ',' << (cbcTargetMatched ? 1 : 0) << ',' << hex(iv) << ','
             << hex(cbcModifiedIv) << '\n';
    }

    std::ofstream summary(directory / "misuse_summary.csv");
    summary << "experiment,metric,value\n";
    summary << "run,seed," << kMisuseSeed << "\n";
    summary << "run,key_hex," << hex(key) << "\n";
    summary << "run,iv_hex," << hex(iv) << "\n";
    summary << "ecb_repeated_blocks,distinct_ecb_ciphertext_blocks," << ecbDistinct << "\n";
    summary << "ecb_repeated_blocks,distinct_cbc_ciphertext_blocks," << cbcDistinct << "\n";
    summary << "iv_reuse_ctr,recovered_bytes," << ctrMatches << "/64\n";
    summary << "iv_reuse_ofb,recovered_bytes," << ofbMatches << "/64\n";
    summary << "controlled_ctr,target_bytes_matched," << ctrTarget.size() << "/"
            << ctrTarget.size() << "\n";
    summary << "controlled_ctr,ciphertext_bytes_changed," << ctrTarget.size() << "\n";
    summary << "controlled_cbc_iv,target_block_matched," << cbcTarget.size() << "/"
            << cbcTarget.size() << "\n";
    summary << "controlled_cbc_iv,ciphertext_bytes_changed,0\n";
    summary << "controlled_ctr,observed_match," << (ctrTargetMatched ? 1 : 0) << "\n";
    summary << "controlled_cbc_iv,observed_match," << (cbcTargetMatched ? 1 : 0) << "\n";

    std::cout << "misuse: ECB distinct blocks " << ecbDistinct << "/4, CBC distinct blocks "
              << cbcDistinct << "/4, CTR IV reuse recovered " << ctrMatches
              << "/64, OFB IV reuse recovered " << ofbMatches << "/64, controlled CTR "
              << (ctrTargetMatched ? "ok" : "FAILED") << ", controlled CBC/IV "
              << (cbcTargetMatched ? "ok" : "FAILED") << '\n';
}

}  // namespace

int main(int argc, char** argv) {
    const std::filesystem::path directory =
        argc > 1 ? std::filesystem::path(argv[1]) : std::filesystem::path("experiments/results");
    std::filesystem::create_directories(directory);

    try {
        {
            std::ofstream summary(directory / "avalanche_summary.csv", std::ios::trunc);
            summary << "experiment,seed,trials,mean,stddev,min,max,mean_fraction,"
                       "ideal_stddev,fraction_56_72,fraction_48_80\n";
        }
        writeAvalanche(directory, "avalanche_plaintext", false);
        writeAvalanche(directory, "avalanche_key", true);
        writeErrorPropagation(directory);
        writeMisuse(directory);
    } catch (const std::exception& error) {
        std::cerr << "experiment error: " << error.what() << '\n';
        return 1;
    }

    std::cout << "results written to " << directory.string() << '\n';
    return 0;
}
