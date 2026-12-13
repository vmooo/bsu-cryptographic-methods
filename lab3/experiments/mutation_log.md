# Mutation-test log

Each row is a separate temporary build; detection means `lab3 selftest`
returned a non-zero status.  The baseline row confirms that the unmodified
build passes the same command.

| Mutation | Category | File | Compile | Exit | Detected | Detected by |
|---|---|---|---|---|---|---|
| `baseline` | none | `-` | yes | 0 | n/a | self-test summary: 87/87 tests passed, dynamic trials=1100, seed=869193496018642825 |
| `key_schedule_rotation` | cipher/key schedule | `src/camellia.cpp` | yes | 1 | yes | [FAIL] cipher.static.encrypt [vector=0 source=RFC 3713 Appendix A, 128-bit key key=0123456789abcdeffedcba98765 |
| `sbox2_rotation` | cipher/key schedule | `src/camellia.cpp` | yes | 1 | yes | [FAIL] cipher.static.encrypt [vector=0 source=RFC 3713 Appendix A, 128-bit key key=0123456789abcdeffedcba98765 |
| `cfb_feedback_plaintext` | mode | `src/modes.cpp` | yes | 1 | yes | [FAIL] mode.static.encrypt [mode=CFB padding=NONE source=OpenSSL 3.5.9: CFB128 (full-block feedback)]: mode en |
| `ctr_missing_increment` | mode | `src/modes.cpp` | yes | 1 | yes | [FAIL] mode.static.encrypt [mode=CTR padding=NONE source=Independent Python/OpenSSL block reference: STB CTR c |
| `cbc_decrypt_feedback` | mode | `src/modes.cpp` | yes | 1 | yes | [FAIL] mode.static.decrypt [mode=CBC padding=PKCS7 source=OpenSSL 3.5.9: CBC + PKCS#7]: PKCS#7 length byte 252 |
| `pkcs7_wrong_length_byte` | padding | `src/padding.cpp` | yes | 1 | yes | [FAIL] mode.static.encrypt [mode=ECB padding=PKCS7 source=OpenSSL 3.5.9: 3 blocks + PKCS#7 block]: mode encryp |
| `iso7816_wrong_marker` | padding | `src/padding.cpp` | yes | 1 | yes | [FAIL] padding.add.known [padding=ISO7816-4 L=3 B=16]: padded byte sequence differs |
