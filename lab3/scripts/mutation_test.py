#!/usr/bin/env python3
"""Run semantic mutation tests against the lab3 self-test suite.

Each mutation is applied to a temporary copy of the sources, compiled with the
same C++23 flags as the main build, and checked with `lab3 selftest`.  The
self-test must fail for every mutation; the log is written to
experiments/mutation_log.{csv,md}.
"""

from __future__ import annotations

import csv
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LAB3 = Path(__file__).resolve().parents[1]
LOG_DIR = LAB3 / "experiments"

MUTATIONS = [
    {
        "name": "baseline",
        "category": "none",
        "file": "",
        "description": "Unmodified sources; the self-test must pass.",
        "old": None,
        "new": None,
    },
    {
        "name": "key_schedule_rotation",
        "category": "cipher/key schedule",
        "file": "src/camellia.cpp",
        "description": "128-bit key schedule: rotate KA by 110 instead of 111 bits for KW[2].",
        "old": "hi(rot(ka, 111)), lo(rot(ka, 111))};",
        "new": "hi(rot(ka, 110)), lo(rot(ka, 111))};",
    },
    {
        "name": "sbox2_rotation",
        "category": "cipher/key schedule",
        "file": "src/camellia.cpp",
        "description": "SBOX2 uses rotate-left 2 instead of rotate-left 1.",
        "old": "for (std::size_t i = 0; i < table.size(); ++i) table[i] = rol8(kSbox1[i], 1);",
        "new": "for (std::size_t i = 0; i < table.size(); ++i) table[i] = rol8(kSbox1[i], 2);",
    },
    {
        "name": "cfb_feedback_plaintext",
        "category": "mode",
        "file": "src/modes.cpp",
        "description": "CFB feedback uses the input block (plaintext during encryption) instead of ciphertext.",
        "old": "state_ = direction_ == Direction::encrypt ? out : in;",
        "new": "state_ = in;",
    },
    {
        "name": "ctr_missing_increment",
        "category": "mode",
        "file": "src/modes.cpp",
        "description": "CTR does not increment the counter before each block.",
        "old": "        case Mode::ctr: {\n            incrementCounterLe(state_);\n            const Block keystream = cipher_.encryptBlock(state_);",
        "new": "        case Mode::ctr: {\n            const Block keystream = cipher_.encryptBlock(state_);",
    },
    {
        "name": "cbc_decrypt_feedback",
        "category": "mode",
        "file": "src/modes.cpp",
        "description": "CBC decryption feeds back the decrypted block instead of the ciphertext block.",
        "old": "                Block out = cipher_.decryptBlock(in);\n                xorInPlace(out, state_);\n                state_ = in;",
        "new": "                Block out = cipher_.decryptBlock(in);\n                xorInPlace(out, state_);\n                state_ = out;",
    },
    {
        "name": "pkcs7_wrong_length_byte",
        "category": "padding",
        "file": "src/padding.cpp",
        "description": "PKCS#7 fills the padding bytes with p-1 instead of p.",
        "old": "        case Padding::pkcs7:\n            std::fill(result.begin() + static_cast<std::ptrdiff_t>(start), result.end(),\n                      static_cast<std::uint8_t>(p));",
        "new": "        case Padding::pkcs7:\n            std::fill(result.begin() + static_cast<std::ptrdiff_t>(start), result.end(),\n                      static_cast<std::uint8_t>(p - 1));",
    },
    {
        "name": "iso7816_wrong_marker",
        "category": "padding",
        "file": "src/padding.cpp",
        "description": "ISO/IEC 7816-4 writes marker 0x81 instead of 0x80.",
        "old": "            result[start] = 0x80;",
        "new": "            result[start] = 0x81;",
    },
]


def run(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, check=False)


def build_and_test(root: Path) -> tuple[bool, int, str]:
    sources = sorted(str(path) for path in (root / "src").glob("*.cpp"))
    compile_result = run(
        ["g++", "-std=c++23", "-O2", "-w", "-I", str(root / "include"), *sources,
         "-o", str(root / "lab3_mutant")],
        root,
    )
    if compile_result.returncode != 0:
        return False, compile_result.returncode, compile_result.stdout[-2000:]
    result = run([str(root / "lab3_mutant"), "selftest"], root)
    return True, result.returncode, result.stdout


def main() -> int:
    if shutil.which("g++") is None:
        print("g++ not found", file=sys.stderr)
        return 1
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, str]] = []
    workdir = Path(tempfile.mkdtemp(prefix="lab3_mutation_", dir="/tmp"))

    try:
        for mutation in MUTATIONS:
            target = workdir / mutation["name"]
            shutil.copytree(LAB3 / "include", target / "include")
            shutil.copytree(LAB3 / "src", target / "src")
            if mutation["old"] is not None:
                source = (target / mutation["file"]).read_text(encoding="utf-8")
                count = source.count(mutation["old"])
                if count != 1:
                    raise SystemExit(
                        f"mutation {mutation['name']}: expected exactly one match, found {count}"
                    )
                source = source.replace(mutation["old"], mutation["new"])
                (target / mutation["file"]).write_text(source, encoding="utf-8")

            compile_ok, exit_code, output = build_and_test(target)
            detected = bool(compile_ok and exit_code != 0)
            detected_by = ""
            for line in output.splitlines():
                if line.startswith("[FAIL]"):
                    detected_by = line.strip()
                    break
            if not detected_by:
                for line in output.splitlines():
                    if "self-test failed" in line or "self-test summary" in line:
                        detected_by = line.strip()
            rows.append(
                {
                    "kind": "baseline" if mutation["name"] == "baseline" else "mutation",
                    "mutation": mutation["name"],
                    "category": mutation["category"],
                    "file": mutation["file"],
                    "description": mutation["description"],
                    "compile_ok": "yes" if compile_ok else "no",
                    "exit_code": str(exit_code),
                    "detected": "n/a" if mutation["name"] == "baseline" else (
                        "yes" if detected else "no"
                    ),
                    "detected_by": detected_by,
                }
            )
            print(
                f"{mutation['name']}: compile={'ok' if compile_ok else 'FAILED'} "
                f"exit={exit_code} detected={'yes' if detected else 'no'}"
            )

        with (LOG_DIR / "mutation_log.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

        lines = [
            "# Mutation-test log",
            "",
            "Each row is a separate temporary build; detection means `lab3 selftest`",
            "returned a non-zero status.  The baseline row confirms that the unmodified",
            "build passes the same command.",
            "",
            "| Mutation | Category | File | Compile | Exit | Detected | Detected by |",
            "|---|---|---|---|---|---|---|",
        ]
        for row in rows:
            lines.append(
                f"| `{row['mutation']}` | {row['category']} | `{row['file'] or '-'}` | "
                f"{row['compile_ok']} | {row['exit_code']} | {row['detected']} | "
                f"{row['detected_by'][:110]} |"
            )
        (LOG_DIR / "mutation_log.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"logs written to {LOG_DIR / 'mutation_log.csv'} and mutation_log.md")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
