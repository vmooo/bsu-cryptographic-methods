# Report — Lab Work No. 3: Camellia Block Cipher and Modes of Operation

## 1. Assignment

Implement the Camellia block cipher and the modes ECB, CBC, CFB128, OFB and CTR,
with four padding schemes for ECB/CBC, a binary-file command-line interface,
automatic self-testing, an independent-reference comparison, experiments,
mutation testing and documentation.

The implementation is written in C++23 and depends only on the standard
library. OpenSSL is used exclusively as an independent test oracle. The build
uses CMake/CTest and GoogleTest; an optional `conanfile.txt` pins the external
test dependencies.

---

## 2. Cryptographic implementation

### 2.1. Camellia

The cipher is implemented from the specification in RFC 3713:

* 128-bit block, represented as two 64-bit big-endian halves;
* key sizes 16, 24 and 32 bytes;
* 18 rounds for 128-bit keys and 24 rounds for 192/256-bit keys;
* key schedule with `KL`, `KR`, `KA`, `KB`, six sigma constants and
  rotations by the RFC-defined amounts;
* F-function with the four S-boxes `SBOX1` and the 8-bit rotations that define
  `SBOX2`, `SBOX3`, `SBOX4`;
* FL/FLINV layers after rounds 6 and 12 (128-bit keys) or 6, 12 and 18
  (192/256-bit keys);
* decryption by the reversed subkey schedule with swapped whitenings.

RFC 3713 Appendix A vectors for all three key sizes pass in both directions.
Additional OpenSSL KAT vectors are included. `Camellia::rounds()` exposes
18/24 so tests can verify the mandatory round count.

### 2.2. Modes

| Mode | Processing | Padding | Final short segment |
|---|---|---|---|
| ECB | independent blocks | required | rejected |
| CBC | block chaining | required | rejected |
| CFB128 | full-block feedback, decrypt feedback uses ciphertext | forbidden | prefix of `E(state)` |
| OFB | full-block feedback | forbidden | prefix of `E(state)` |
| CTR | STB 34.101.31-2020 | forbidden | prefix of `E(s_i)` |

CTR is implemented exactly as required by the assignment:

```text
s0 = E_K(IV)
s_{i+1} = inc_le(s_i)       (increment before the first block as well)
keystream_i = E_K(s_{i+1})
```

The counter is a 128-bit little-endian integer and the carry out of the most
significant byte is discarded. This differs from OpenSSL EVP CTR, which uses a
big-endian counter. The independent reference test therefore constructs the
STB CTR from OpenSSL's Camellia block primitive rather than using EVP CTR.

### 2.3. Padding

All four required schemes are implemented and validated:

| Scheme | Filler | Length byte |
|---|---|---|
| PKCS#7 | all bytes equal to `p` | `p` |
| ANSI X.923 | zero bytes | `p` |
| ISO 10126 | random bytes from `/dev/urandom` | `p` |
| ISO/IEC 7816-4 | `0x80` then zero bytes | — |

Padding is always added, including for empty messages and block-aligned
messages. Removal checks the exact structure and rejects malformed input.
ISO 10126 accepts any filler values, as required by the standard.

### 2.4. Streaming and CLI

Modes and padding are composed by `StreamProcessor`. I/O chunk boundaries do
not affect the result: the self-test and GoogleTest suite compare whole-message
and chunked processing with chunk sizes 1, 2, 5 and 13 bytes.

The CLI reads and writes arbitrary binary files using the required default
names `in.bin`, `key.bin`, `iv.bin`, `out.bin`. It validates key and IV lengths,
mode/padding combinations, input alignment and padding, and never writes
diagnostics to the output file. On failure the output path is removed, and the
output path is rejected if it equals the input, key or IV path.

---

## 3. Self-testing

The automatic self-test is executed before every encrypt/decrypt operation and
can also be run with `lab3 selftest`. A failed self-test prevents all data
processing.

The suite contains 87 tests and 1100 dynamic trials:

* static block-cipher KATs (RFC 3713 and OpenSSL) for 128/192/256-bit keys;
* static mode KATs for all five modes;
* 100 random round-trips for each of the 11 required combinations
  (ECB and CBC × four paddings, plus CFB, OFB, CTR);
* boundary lengths and patterns, empty inputs, block-aligned inputs;
* chunked-I/O equivalence;
* negative tests for all documented error classes;
* CTR counter carry/wrap and first-keystream tests.

Result:

```text
self-test summary: 87/87 tests passed, dynamic trials=1100,
seed=869193496018642825
```

### 3.1. GoogleTest and independent reference

`ctest --test-dir lab3/build --output-on-failure` runs 42 tests. The OpenSSL
reference suite performs:

* 300 random block-cipher comparisons over all key sizes;
* 150 random comparisons per mode (750 total) for ECB, CBC, CFB128, OFB, CTR;
* 120 random PKCS#7 comparisons each for ECB and CBC (240 total);
* a corrupted-padding detection test.

All tests pass. Without OpenSSL development files the four reference tests are
skipped and the remaining 38 tests run. The static mode known-answer values in
`test_modes.cpp` were generated independently with OpenSSL 3.5.9 EVP
(`camellia-128-ecb/cbc/cfb/ofb`, no padding); the CTR value follows the
STB 34.101.31-2020 convention and was produced from OpenSSL's single-block
Camellia primitive. The plaintext extends the NIST SP 800-38A multi-block
example.

---

## 4. Experiments

All experiments are seeded and write machine-readable CSV files. The data in
this report were produced by:

```bash
lab3/build/lab3_experiments lab3/experiments/results
python3 lab3/scripts/plot_results.py lab3/experiments/results
```

### 4.1. Avalanche

**Expected result before measuring.** For an ideal block cipher the two
ciphertexts of a 128-bit block should behave like 128 independent fair bits:
the expected Hamming distance is `b/2 = 64`, with standard deviation
`sqrt(128 · 0.5 · 0.5) = 5.657`. A single trial is a binomial sample, so
values around 50–80 bits are normal even for a good cipher. Agreement with the
mean does not by itself prove cryptographic strength.

For each of 1000 trials a new random key and plaintext block were generated;
then one uniformly chosen plaintext bit (respectively key bit) was flipped and
the Hamming distance between the two ciphertexts was recorded. Camellia-128
was used.

| Experiment | Seed | Mean `dH` | Mean `dH/b` | Std. dev. | Ideal std. dev. | Min | Max | Fraction 56…72 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Plaintext avalanche | 11936158592857538561 | 64.136 | 0.5011 | 5.624 | 5.657 | 43 | 83 | 86.8 % |
| Key avalanche | 11936158592857538562 | 63.938 | 0.4995 | 5.719 | 5.657 | 45 | 81 | 85.8 % |

The measured means are within `0.14` bits of the ideal 64, and the standard
deviations are within `0.07` bits of the ideal 5.657. The full per-trial data
and 4-bit histogram bins are in `avalanche_*_trials.csv` and
`avalanche_*_histogram.csv`.

![Plaintext avalanche histogram](experiments/results/avalanche_plaintext_histogram.svg)

![Key avalanche histogram](experiments/results/avalanche_key_histogram.svg)

### 4.2. Error propagation

**Expected result before measuring.** From the mode formulas, corrupting one
bit of the second ciphertext block should produce:

* ECB — one random block, all other blocks correct;
* CBC — one random block and one predictable bit flip in the next block;
* CFB — one predictable bit flip in the corrupted block and one random next
  block;
* OFB/CTR — exactly the same one-bit change in one block (the keystream is
  independent of the ciphertext).

For an IV bit, CBC and CFB should affect only the first block, while OFB and
CTR should change the entire keystream because the IV initializes the internal
state. ECB does not use an IV.

A representative experiment used one fixed key, IV and 80-byte message for all
five modes and flipped **bit 139** — byte 17, bit 3 — of the **second
ciphertext block**. ECB/CBC used PKCS#7, so this block is far away from the
padding block. The parameters are in `error_propagation_parameters.csv`, and
the per-block data are in `error_propagation_representative_blocks.csv`. The representative
seed is `16677005342013390849`; the aggregate seeds are listed per row in
`error_propagation_summary.csv`.

| Mode | Error source | Block 0 | Block 1 | Block 2 | Block 3 | Block 4 | Correct again from |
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

The block values are Hamming distances in bits. Values such as 67, 59 or 62
for a “random” block are not required to be exactly 64: they are samples from
a binomial distribution. The second experiment repeated the corruption for
100 random keys/messages/IVs per applicable mode/source:

| Mode | Ciphertext error (bytes/blocks) | IV error (bytes/blocks) |
|---|---:|---:|
| ECB | 15.96 / 1.00 | not applicable |
| CBC | 16.97 / 2.00 | 1.00 / 1.00 |
| CFB | 16.94 / 2.00 | 15.94 / 1.00 |
| OFB | 1.00 / 1.00 | 79.61 / 5.00 |
| CTR | 1.00 / 1.00 | 79.65 / 5.00 |

Interpretation:

* **ECB** — a ciphertext error stays in one block. The IV is ignored.
* **CBC** — a ciphertext error randomizes the corresponding block and flips
  the same bit in the following block. An IV error changes exactly the same
  bit in the first block.
* **CFB** — a ciphertext error flips one bit in the current block and
  randomizes the next block; after that the feedback is correct again. An IV
  error randomizes only the first block.
* **OFB** — the keystream does not depend on the ciphertext, so a ciphertext
  error changes exactly one bit. An IV error changes the whole keystream.
* **CTR** — the same as OFB for ciphertext errors. In the adopted STB scheme
  the IV is first encrypted, `s0 = E(IV)`, so a changed IV changes every
  counter state and the whole keystream.

In summary, the predictable changes are the bit flips in the same position
(CBC/CFB ciphertext, CBC IV, OFB/CTR ciphertext), while the random changes are
the decrypted blocks or whole keystreams that depend on `E_K`.

![Error propagation in bytes](experiments/results/error_propagation_bytes.svg)

![Error propagation in blocks](experiments/results/error_propagation_blocks.svg)

![Representative per-block Hamming distance](experiments/results/error_propagation_per_block.svg)

### 4.3. Mode-misuse demonstrations

The deterministic misuse run uses seed `3557280755669270529`; its key and IV
are recorded in `misuse_summary.csv`.

**ECB leaks repeated plaintext blocks.** Four identical plaintext blocks
produced one distinct ECB ciphertext block and four distinct CBC ciphertext
blocks. This is the classic ECB pattern leak: an attacker can see equality and
repetition in structured data.

**IV reuse breaks CTR and OFB.** Two different 64-byte messages were encrypted
under the same key and IV. For both CTR and OFB, recovering the first message
from the second using `C1 xor C2 xor P2` succeeded for **64/64 bytes**. Since
the keystream is identical, reusing an IV destroys confidentiality.

**Controlled modification without the key.** Two variants were demonstrated:

* **CTR.** The known plaintext bytes 4…11 were
  `04 05 06 07 08 09 0a 0b`. XORing the corresponding ciphertext bytes by
  `P_old xor “BSU-2026”` changed 8 ciphertext bytes from
  `1db62f9dcd1e65a6` to `5be07cb7f7275d9b`; decryption then produced
  `42 53 55 2d 32 30 32 36` (`BSU-2026`) — an **8/8** byte match.
* **CBC.** Only the IV was changed, from
  `9269315ababaec0661e8b21944e958e3` to
  `d03b6674fdfda92c3da0ea550db077cd`. The ciphertext was left unchanged.
  The first plaintext block changed from
  `000102030405060708090a0b0c0d0e0f` to
  `4253552d4342432d5441524745542121` (`BSU-CBC-TARGET!!`) — a **16/16**
  byte match.

In both cases decryption succeeds because the modes provide no integrity or
authenticity check. These demonstrations show why ECB should not be used for
structured data, why CTR/OFB IVs must never be reused, and why unauthenticated
encryption must be combined with a MAC or an authenticated mode.

---

## 5. Mutation testing

`scripts/mutation_test.py` builds seven semantic mutants in temporary
directories and runs `lab3 selftest` for each. The unmodified baseline passes;
every mutant is detected.

| Mutation | Category | Detected by |
|---|---|---|
| `key_schedule_rotation` | cipher/key schedule | RFC 3713 block KAT |
| `sbox2_rotation` | cipher/key schedule | RFC 3713 block KAT |
| `cfb_feedback_plaintext` | mode | CFB mode KAT |
| `ctr_missing_increment` | mode | STB CTR KAT |
| `cbc_decrypt_feedback` | mode | CBC/PKCS#7 KAT |
| `pkcs7_wrong_length_byte` | padding | ECB/PKCS#7 KAT |
| `iso7816_wrong_marker` | padding | ISO 7816-4 padding KAT |

The full log, including the first failing test and its parameters, is in
`experiments/mutation_log.csv` and `experiments/mutation_log.md`. This
demonstrates that the tests detect realistic faults in all three required
categories: cipher/key schedule, mode logic and padding.

---

## 6. Requirement checklist

| Requirement | Status |
|---|---|
| Camellia, 128-bit block, 18/24 rounds, 128/192/256-bit keys | implemented and KAT-tested |
| No round reduction | full round counts enforced |
| ECB/CBC with all four paddings, padding always added | implemented and tested |
| CFB128/OFB/CTR without padding, output length = input length | implemented and tested |
| Empty CFB/OFB/CTR input → empty output | tested |
| CFB/OFB/CTR partial final segment | implemented and OpenSSL-checked |
| CTR per STB 34.101.31-2020 | implemented and independently checked |
| Binary file CLI with `in.bin`, `key.bin`, `iv.bin`, `out.bin` | implemented |
| Exact 16-byte IV validation, ECB ignores IV | implemented and tested |
| Non-zero exit, diagnostics to console, no partial output | implemented and tested |
| Remove stale/partial output, output ≠ input | implemented and tested |
| Automatic self-test with static/dynamic/boundary/negative cases | 87 tests, 1100 dynamic trials |
| Self-test logs include test name, parameters and reason | `[FAIL] name [parameters]: reason` |
| Reproducible random tests by seed | fixed seed recorded |
| ≥100 dynamic trials per 11 combinations | 100 each (1100 total) |
| ≥100 independent-reference cases per mode | 150 each |
| ≥3 mutations across cipher/schedule, mode, padding | 7 mutations, all detected |
| Two avalanche experiments with ≥1000 trials and histograms | 1000 each, CSV + SVG |
| Error propagation for ciphertext and IV, all 5 modes | per-block table + 100 random trials per applicable cell |
| Three mode-misuse demos | ECB repetition, IV reuse, controlled modification |
| README with exact commands | `README.md` |
| Report, data, seeds, plots, mutation log | this report and `experiments/` |

---

## 7. Limitations and security notes

This is an educational implementation, not a production cryptographic library.
It is not constant-time and does not attempt to resist cache-timing or
power-analysis attacks. No authentication tag is provided; the mode-misuse
experiments show why unauthenticated encryption should be combined with a MAC
or an authenticated mode in real systems. ISO 10126 padding uses the operating
system random source, so ciphertexts for that padding scheme are not
deterministic; all deterministic tests use a fixed filler callback.
