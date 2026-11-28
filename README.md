# merkle-tree-cpp

[![C++20 CI](https://github.com/n2vo/merkle-tree-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/n2vo/merkle-tree-cpp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus)

A lightweight, modern **C++20 Merkle Tree** library backed by **OpenSSL 3.0+ (`EVP`)** SHA-256 hashing.

## Features

- **Modern OpenSSL `EVP` API:** Uses `EVP_Digest*` with RAII (`std::unique_ptr`) cleanup—no deprecated `SHA256_*` calls.
- **RFC 6962 Domain Separation:** Prepends `0x00` to leaf hashes and `0x01` to internal node hashes to prevent second-preimage attacks.
- **Batch & Incremental Construction:** Build a tree upfront from a vector of blocks or append leaves incrementally in \(O(\log N)\) time via `add_leaf()`.
- **Inclusion Proofs & Serialization:** Generate Merkle proofs (`get_proof`), verify them statically without the full tree (`verify_proof`), and serialize/deserialize proofs into a compact 33-byte-per-node binary or hex format.
- **Zero OpenSSL Header Leakage:** Public consumers only include standard C++20 headers (`MerkleTree.hpp`).

## Project Structure

```text
merkle-tree-cpp/
├── CMakeLists.txt
├── Makefile
├── include/
│   └── MerkleTree.hpp
├── src/
│   ├── MerkleTree.cpp
│   └── main.cpp
└── tests/
    └── test_merkle.cpp
```

## Prerequisites

- **C++20 compiler** (`g++` 10+ or `clang++` 13+)
- **OpenSSL 3.0+** development headers
  - **macOS (Homebrew):** `brew install openssl@3`
  - **Ubuntu / Debian:** `sudo apt install libssl-dev`
  - **Fedora / RHEL:** `sudo dnf install openssl-devel`

## Build & Test

### Option 1: CMake + CTest (Recommended)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
./build/merkle
```

### Option 2: Makefile

```bash
make test   # Build and run unit tests
make run    # Build and run demo binary
make clean  # Remove build artifacts
```

## Quick-Start Usage

```cpp
#include "MerkleTree.hpp"

#include <iostream>
#include <string>
#include <vector>

int main() {
    merkle::MerkleTree tree;

    // 1. Add leaves incrementally
    std::vector<std::string> txs = {"tx1: Alice->Bob", "tx2: Bob->Charlie", "tx3: Charlie->Dave"};
    for (const auto& tx : txs) {
        tree.add_leaf(std::vector<uint8_t>(tx.begin(), tx.end()));
    }

    std::cout << "Merkle Root: " << merkle::MerkleTree::to_hex(tree.root()) << "\n";

    // 2. Generate and serialize an inclusion proof for leaf index 1
    auto proof = tree.get_proof(1);
    auto serialized = merkle::MerkleTree::serialize_proof(proof);
    auto proof_hex = merkle::MerkleTree::to_hex(serialized);

    // 3. Deserialize and verify the proof against the expected root
    auto restored = merkle::MerkleTree::deserialize_proof(
        merkle::MerkleTree::from_hex(proof_hex)
    );

    std::vector<uint8_t> target(txs.at(1).begin(), txs.at(1).end());
    bool valid = merkle::MerkleTree::verify_proof(target, restored, tree.root());

    std::cout << "Proof valid: " << std::boolalpha << valid << "\n";
    return 0;
}
```

## Proof Wire Format

`serialize_proof()` encodes each `ProofNode` as **33 bytes**:

| Offset | Size | Description |
| :--- | :--- | :--- |
| `0` | 1 byte | Sibling position flag (`0x01` = left sibling, `0x00` = right sibling) |
| `1..32` | 32 bytes | SHA-256 digest of the sibling node |
