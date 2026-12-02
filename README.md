# Cryptographic Methods

Implementations of cryptographic algorithms studied at Belarusian State University (BSU).

---

## Laboratory Works

### Lab 1 — Classical Cryptosystems
Software implementations of six classical ciphers illustrating foundational encryption techniques:
* **Shift Cipher** 
* **Affine Cipher**
* **Simple Substitution Cipher**
* **Hill Cipher** 
* **Permutation Cipher** 
* **Vigenère Cipher**

---

### Lab 2 — Arithmetic in Fields of Characteristic 2 (`GF(2^m)`)
Implementation of finite field arithmetic in $\mathbb{F}_{2^m} = \mathbb{F}_2[x]/(f(x))$ for an arbitrary irreducible modulus $f(x)$ of degree $1 \le m \le 32$.

* **Tech Stack:** C++20, CMake $\ge$ 4.1, CTest, Doxygen (zero external dependencies)
* **Key Features:** Polynomial field operations, file-based command execution (`polynomial.txt`, `input.txt`), and an automated algebraic self-test suite.
