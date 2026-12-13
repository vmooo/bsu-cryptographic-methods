# Lab Work No. 3 — Camellia Block Cipher and Modes of Operation

Complete implementation of the Lab_3 assignment:

* Camellia block cipher with a 128-bit block and **128/192/256-bit keys**
  (18 rounds for 128-bit keys, 24 rounds for 192/256-bit keys);
* **ECB, CBC, CFB128, OFB and CTR** modes;
* **PKCS#7, ANSI X.923, ISO 10126 and ISO/IEC 7816-4** padding for ECB/CBC;
* binary-file command-line interface with strict error handling;
* automatic self-testing before any user data is processed;
* GoogleTest suite including an **independent OpenSSL EVP reference**;
* avalanche, error-propagation and mode-misuse experiments;
* mutation testing with a machine-readable log;
* report in [`REPORT.md`](REPORT.md).

Language: **C++23**. Build system: **CMake ≥ 3.31**, CTest. GoogleTest is
used for the test suite. OpenSSL is used **only** as an independent test
reference and never in the implementation.

---

## 1. Project structure

| Path | Description |
|---|---|
| `include/camellia/camellia.hpp` | Public types, errors, parsing helpers, `Camellia` block cipher. |
| `include/camellia/padding.hpp` | Padding API. |
| `include/camellia/modes.hpp` | Raw mode processor, streaming mode+padding processor, in-memory helpers. |
| `include/camellia/selftest.hpp` | Automatic self-test entry point. |
| `include/camellia/cli.hpp` | Command-line entry point. |
| `src/camellia.cpp` | Key schedule, F/FL/FLINV functions, block encrypt/decrypt, names/parsers. |
| `src/padding.cpp` | Four padding schemes with validation. |
| `src/modes.cpp` | ECB/CBC/CFB128/OFB/CTR, streaming, padding composition, STB CTR counter. |
| `src/selftest.cpp` | 87 static/dynamic/boundary/negative tests, 1100 dynamic round-trips. |
| `src/cli.cpp`, `src/main.cpp` | Binary-file CLI, automatic self-test, output cleanup. |
| `tests/` | GoogleTest suites: cipher, padding, modes, self-test, CLI, OpenSSL reference. |
| `experiments/experiments.cpp` | Avalanche, error propagation and misuse experiments. |
| `experiments/results/` | Machine-readable CSV data and generated SVG plots. |
| `scripts/plot_results.py` | Dependency-free SVG plot generator. |
| `scripts/mutation_test.py` | Mutation-test runner and logger. |
| `scripts/reproduce.sh` | One-command build, test, experiment and mutation workflow. |
| `conanfile.txt` | Optional Conan dependencies (`gtest`, `openssl`) for fully reproducible builds. |

---

## 2. Building

### 2.1. System packages (shortest path)

```bash
cmake -S lab3 -B lab3/build -DCMAKE_BUILD_TYPE=Release
cmake --build lab3/build -j"$(nproc)"
ctest --test-dir lab3/build --output-on-failure
```

If GoogleTest is not installed, CMake fetches it through `FetchContent`.
If OpenSSL development files are not found, the independent-reference test is
skipped with a CMake warning; all other tests still build and run.

To point CMake at an OpenSSL installation in a non-standard prefix:

```bash
cmake -S lab3 -B lab3/build -DCMAKE_BUILD_TYPE=Release \
      -DOPENSSL_ROOT_DIR=/path/to/openssl
```

### 2.2. Fully reproducible Conan build

```bash
cd lab3
conan install . --output-folder=build --build=missing -s build_type=Release
cmake --preset conan-release
cmake --build --preset conan-release
ctest --preset conan-release --output-on-failure
```

`conan install` generates `CMakeUserPresets.json` (ignored by Git) and places
the build in `build/Release`. The executable is then
`build/Release/lab3` instead of `build/lab3`.

### 2.3. Binaries

| Binary | Purpose |
|---|---|
| `lab3` | The required file-based command-line program. |
| `lab3_tests_*` | GoogleTest executables. |
| `lab3_experiments` | Runs all experiments and writes CSV data. |

---

## 3. Command-line interface

Default file names are exactly those required by the assignment:
`in.bin`, `key.bin`, `iv.bin`, `out.bin`.

```text
lab3 selftest [--verbose]

lab3 encrypt --mode MODE [--padding PAD] [--in FILE] [--key FILE]
             [--iv FILE] [--out FILE]
lab3 decrypt --mode MODE [--padding PAD] [--in FILE] [--key FILE]
             [--iv FILE] [--out FILE]
```

* `MODE`: `ECB`, `CBC`, `CFB`, `OFB`, `CTR`.
* `PAD`: `PKCS7`, `ANSI-X923`, `ISO10126`, `ISO7816-4`.
* The key must contain exactly 16, 24 or 32 bytes.
* `iv.bin` must contain exactly 16 bytes for CBC/CFB/OFB/CTR.
  ECB ignores the IV file entirely.
* ECB/CBC **require** one of the four paddings. CFB/OFB/CTR **reject**
  padding; omitting `--padding` selects `NONE` for them.
* The self-test runs automatically before every encrypt/decrypt operation.
  If it fails, no output is produced.

### 3.1. Example

```bash
printf 'The quick brown fox jumps over the lazy dog' > lab3/in.bin
head -c 16 /dev/urandom > lab3/key.bin
head -c 16 /dev/urandom > lab3/iv.bin

# CBC with PKCS#7
lab3/build/lab3 encrypt --mode CBC --padding PKCS7
lab3/build/lab3 decrypt --mode CBC --padding PKCS7 --in lab3/out.bin --out lab3/dec.bin
cmp lab3/in.bin lab3/dec.bin

# CFB, no padding, output length equals input length
lab3/build/lab3 encrypt --mode CFB --out lab3/cfb.bin
lab3/build/lab3 decrypt --mode CFB --in lab3/cfb.bin --out lab3/cfb.dec
cmp lab3/in.bin lab3/cfb.dec

# CTR, empty input is legal and produces an empty output
: > lab3/empty.bin
lab3/build/lab3 encrypt --mode CTR --in lab3/empty.bin --out lab3/empty.ctr
test ! -s lab3/empty.ctr
```

### 3.2. Error-handling guarantees

* Any failure returns a non-zero exit status and prints a diagnostic to stderr.
* Diagnostics are **never** written into `out.bin`.
* A stale or partially written output file is removed on failure.
* `--out` may not equal `--in`, `--key` or `--iv`; the input file is preserved.
* Empty or non-block-aligned ECB/CBC ciphertext is rejected.
* Malformed padding is rejected with a padding error.

Example:

```bash
lab3/build/lab3 decrypt --mode CBC --padding PKCS7 --in bad.bin
# stderr: error: ...
# exit status: 1
```

### 3.3. CTR convention

CTR follows **STB 34.101.31-2020**:

```text
s0 = E_K(IV)
s_{i+1} = inc_le(s_i)        # increment before every block
keystream_i = E_K(s_{i+1})
```

The counter is incremented as a 128-bit little-endian integer before the first
block too. This is deliberately **not** the OpenSSL EVP CTR convention
(big-endian counter starting at IV+1). The independent reference test therefore
constructs the same STB CTR from OpenSSL's single-block Camellia primitive.
CFB and OFB use full 16-byte feedback and support a short final segment.

---

## 4. Self-testing

The automatic self-test is implemented in `src/selftest.cpp` and is also
available explicitly:

```bash
lab3/build/lab3 selftest --verbose
```

It contains:

* 11 static Camellia known-answer tests (RFC 3713 and OpenSSL vectors,
  all three key sizes) plus decryption checks;
* 5 full-mode known-answer tests (ECB/CBC with PKCS#7, CFB128, OFB, STB CTR);
* known padding sequences and padding round-trips;
* **1100 dynamic trials**: 100 random round-trips for each of the 11 required
  mode/padding combinations, covering random keys of all three sizes and
  messages of 0…1024 bytes;
* boundary lengths `0, 1, B-1, B, B+1, 2B-1, 2B, 2B+1` with four byte patterns
  for every combination;
* chunked-I/O equivalence tests with chunk sizes `1, 2, 5, 13`;
* negative tests for invalid key/IV lengths, invalid mode/padding combinations,
  empty/misaligned ciphertext, and all malformed padding forms;
* CTR counter carry/wrap tests and explicit “first keystream uses `E(s1)`” tests.

The suite is deterministic. The built-in seed is:

```text
seed = 869193496018642825
```

The current summary is:

```text
self-test summary: 87/87 tests passed, dynamic trials=1100, seed=869193496018642825
```

### 4.1. GoogleTest suite

```bash
ctest --test-dir lab3/build --output-on-failure
```

The 42 tests cover:

* RFC 3713 / OpenSSL block-cipher vectors (128/192/256-bit keys);
* all modes and paddings, raw and padded APIs;
* streaming equivalence, boundary lengths, empty inputs;
* invalid combinations and malformed inputs;
* CLI round-trips, output cleanup and path protection;
* independent OpenSSL reference comparison;
* the complete self-test suite.

When OpenSSL development files are unavailable, the four independent-reference
tests are skipped and the remaining 38 tests still run.

### 4.2. Independent OpenSSL reference

The reference test (`tests/test_reference_openssl.cpp`) compares the
implementation against OpenSSL EVP:

* **300** random block-cipher cases across all three key sizes;
* **150 random cases per mode** (750 total) for ECB, CBC, CFB128, OFB and CTR;
* **120 random PKCS#7 cases each** for ECB and CBC with OpenSSL's built-in
  padding (240 total);
* detection of corrupted PKCS#7 ciphertext.

For CTR, OpenSSL provides only the big-endian EVP convention, so the test
independently implements the required STB little-endian construction on top of
OpenSSL's Camellia block primitive.

---

## 5. Experiments

Run the experiments and regenerate plots:

```bash
lab3/build/lab3_experiments lab3/experiments/results
python3 lab3/scripts/plot_results.py lab3/experiments/results
```

The whole workflow — configure, build, CTest, self-test, experiments, plots and
mutation testing — can be reproduced with:

```bash
lab3/scripts/reproduce.sh
# or, with a non-standard OpenSSL prefix:
OPENSSL_ROOT_DIR=/path/to/openssl lab3/scripts/reproduce.sh
```

All random experiments are seeded and the seed is written into the CSV files.

| Experiment | Seed | Trials |
|---|---:|---:|
| Plaintext avalanche | 11936158592857538561 | 1000 |
| Key avalanche | 11936158592857538562 | 1000 |
| Error propagation, representative run | 16677005342013390849 | 1 per mode/source |
| Error propagation, randomised | 16677005342013390849 + offsets | 100 per applicable mode/source |
| Mode misuse | 3557280755669270529 | deterministic |

### 5.1. Avalanche results

| Experiment | Mean `dH` | Mean `dH/b` | Std. dev. | Ideal std. dev. | Min | Max | Fraction in 56…72 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Plaintext bit flip | 64.14 / 128 | 0.5011 | 5.62 | 5.66 | 43 | 83 | 86.8 % |
| Key bit flip | 63.94 / 128 | 0.4995 | 5.72 | 5.66 | 45 | 81 | 85.8 % |

Both are close to the ideal binomial distribution with mean 64 and standard
deviation `sqrt(128·0.5·0.5) = 5.66`. Histograms:  
[plaintext](experiments/results/avalanche_plaintext_histogram.svg) ·
[key](experiments/results/avalanche_key_histogram.svg).

### 5.2. Error propagation

The representative experiment uses one fixed key, IV and 80-byte message
(five blocks) for all modes and flips **bit 139** — byte 17, bit 3 — of the
**second ciphertext block**. ECB/CBC use PKCS#7, so the corrupted block is far
from the padding block. A second experiment repeats the corruption over 100
random keys/messages/IVs per applicable mode/source. `ECB` does not use an IV.

Per-block Hamming distance `dH` for the representative run:

| Mode | Error source | Block 0 | Block 1 | Block 2 | Block 3 | Block 4 | Decryption correct again |
|---|---|---:|---:|---:|---:|---:|---|
| ECB | ciphertext block 1 | 0 | 67 | 0 | 0 | 0 | block 2 |
| CBC | ciphertext block 1 | 0 | 59 | 1 | 0 | 0 | block 3 |
| CFB | ciphertext block 1 | 0 | 1 | 62 | 0 | 0 | block 3 |
| OFB | ciphertext block 1 | 0 | 1 | 0 | 0 | 0 | block 2 |
| CTR | ciphertext block 1 | 0 | 1 | 0 | 0 | 0 | block 2 |
| CBC | IV bit 42 | 1 | 0 | 0 | 0 | 0 | block 1 |
| CFB | IV bit 42 | 64 | 0 | 0 | 0 | 0 | block 1 |
| OFB | IV bit 42 | 64 | 71 | 67 | 69 | 53 | never |
| CTR | IV bit 42 | 61 | 58 | 58 | 57 | 67 | never |

Random-key aggregate over 100 trials per applicable mode/source cell (number
of differing bytes out of 80 and affected blocks out of 5):

| Mode | Ciphertext error | IV error |
|---|---:|---:|
| ECB | 15.96 bytes / 1.00 blocks | not applicable |
| CBC | 16.97 bytes / 2.00 blocks | 1.00 bytes / 1.00 blocks |
| CFB | 16.94 bytes / 2.00 blocks | 15.94 bytes / 1.00 blocks |
| OFB | 1.00 bytes / 1.00 blocks | 79.61 bytes / 5.00 blocks |
| CTR | 1.00 bytes / 1.00 blocks | 79.65 bytes / 5.00 blocks |

This matches the mode formulas: ECB errors stay in one block; CBC randomizes
the current block and flips the same bit in the next; CFB flips the same bit
in the current block and randomizes the next; OFB/CTR ciphertext errors change
exactly the flipped bit; OFB/CTR IV errors change the whole keystream. In CTR
the IV is first encrypted (`s0 = E(IV)`), so changing the IV changes every
counter state, not just one block. Plots:  
[bytes](experiments/results/error_propagation_bytes.svg) ·
[blocks](experiments/results/error_propagation_blocks.svg) ·
[per-block Hamming distance](experiments/results/error_propagation_per_block.svg) ·
[per-block data](experiments/results/error_propagation_representative_blocks.csv).

### 5.3. Mode-misuse demonstrations

* **ECB leaks repeated plaintext blocks.** Four identical plaintext blocks
  produce **1** distinct ECB ciphertext block but **4** distinct CBC blocks.
* **IV reuse breaks CTR and OFB.** Encrypting two different messages with the
  same key and IV allows recovery of **64/64** bytes of the first message from
  the second one, because `C1 xor C2 = P1 xor P2`.
* **Controlled modification without the key.**
  * CTR: the eight plaintext bytes 4…11 were forced from `0405060708090a0b`
    to `4253552d32303236` (`BSU-2026`) by XORing the corresponding
    ciphertext bytes with `P_old xor P_target`; 8 ciphertext bytes changed and
    the target matched **8/8**.
  * CBC: the first plaintext block was forced from
    `000102030405060708090a0b0c0d0e0f` to
    `4253552d4342432d5441524745542121` (`BSU-CBC-TARGET!!`) by changing
    only the IV; the ciphertext was **not** modified and the target matched
    **16/16**.

Data: `misuse_ecb_repeated_blocks.csv`, `misuse_iv_reuse.csv`,
`misuse_controlled_modification.csv`, `misuse_summary.csv`.

### 5.4. Machine-readable result files

```text
experiments/results/
├── avalanche_plaintext_trials.csv
├── avalanche_plaintext_histogram.csv
├── avalanche_key_trials.csv
├── avalanche_key_histogram.csv
├── avalanche_summary.csv
├── error_propagation_parameters.csv
├── error_propagation_representative_blocks.csv
├── error_propagation_representative.csv
├── error_propagation_trials.csv
├── error_propagation_summary.csv
├── misuse_ecb_repeated_blocks.csv
├── misuse_iv_reuse.csv
├── misuse_controlled_modification.csv
├── misuse_summary.csv
└── *.svg
```

---

## 6. Mutation testing

```bash
python3 lab3/scripts/mutation_test.py
```

Each mutation is applied to a temporary copy of the sources, compiled, and
checked with `lab3 selftest`. The baseline (unmodified) build must pass; every
mutation must fail. The current log is in
[`experiments/mutation_log.md`](experiments/mutation_log.md) and
`experiments/mutation_log.csv`.

| Mutation | Category | Detected |
|---|---|---|
| Baseline (no mutation) | — | self-test passes (exit 0) |
| `key_schedule_rotation` | cipher / key schedule | yes |
| `sbox2_rotation` | cipher / key schedule | yes |
| `cfb_feedback_plaintext` | mode | yes |
| `ctr_missing_increment` | mode | yes |
| `cbc_decrypt_feedback` | mode | yes |
| `pkcs7_wrong_length_byte` | padding | yes |
| `iso7816_wrong_marker` | padding | yes |

All seven semantic mutations are detected by static known-answer tests,
mode reference tests or padding tests.

---

## 7. Reproducibility notes

* All test vectors and their sources are recorded in `src/selftest.cpp` and
  `tests/`.
* Dynamic self-tests use the fixed seed shown above.
* Experiments use the seeds recorded in `experiments/results/*.csv`.
* The plots are produced by a pure-Python script with no third-party
  dependencies.
* `conanfile.txt` pins `gtest/1.15.0` and `openssl/3.6.5` for a fully
  reproducible external-reference build.
* The main implementation depends only on the C++ standard library.

## 8. Report

See [`REPORT.md`](REPORT.md) for the assignment report, result interpretation
and the mapping between requirements and implementation.
