# Lab Work No. 2 — Arithmetic in Fields of Characteristic 2

Implementation of the mandatory part: arithmetic in `F_{2^m} = F_2[x]/(f(x))`
for an arbitrary irreducible modulus `f(x)` of degree `1 ≤ m ≤ 32`.

Language: **C++20** (tested on clang). Build system: **CMake ≥ 4.1**.
No external dependencies.

---

## 1. Project Structure

| File | Description |
|------|-------------|
| `gf2m.h` | Public interface: `Field` class, command parsing, `run()` entry point. |
| `gf2m.cpp` | Field implementation, `input.txt`/`polynomial.txt` parsing, driver, error handling. |
| `selftest.cpp` | Self-testing: static tests and algebraic property checks. |
| `main.cpp` | `main()` — calls `gf2m::run()`. |
| `CMakeLists.txt` | Build configuration, CTest integration, generation of sample `polynomial.txt`/`input.txt` files. |

---

## 2. Building and Running

```bash
cmake -B build
cmake --build build
```
