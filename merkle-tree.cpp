#include <array>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

// 1. Modern replacement for: typedef struct { unsigned char h[HLEN]; } hash_t;
constexpr std::size_t HLEN = 32; // 32 bytes (256 bits)
using Hash = std::array<uint8_t, HLEN>;

// Function signature for any cryptographic hash function (e.g., SHA-256)
using HashFn = std::function<Hash(std::span<const uint8_t>)>;

// Struct to represent a single step in an inclusion proof
struct ProofNode {
    Hash hash;
    bool is_left; // True if this sibling sits on the left side during hashing
};

class MerkleTree {
public:
    // Construct a Merkle tree from raw data blocks
    MerkleTree(const std::vector<std::vector<uint8_t>>& data_blocks, HashFn hash_fn)
        : hash_fn_(std::move(hash_fn)) {
        if (data_blocks.empty()) {
            throw std::invalid_argument("Cannot build a Merkle tree from empty data.");
        }

        // Level 0: Hash all raw data blocks into leaf nodes
        std::vector<Hash> current_level;
        current_level.reserve(data_blocks.size());
        for (const auto& block : data_blocks) {
            current_level.push_back(hash_fn_(block));
        }
        levels_.push_back(current_level);

        // Build upward until only the root hash remains
        while (current_level.size() > 1) {
            // Duplicate the last node if there is an odd number of nodes
            if (current_level.size() % 2 != 0) {
                current_level.push_back(current_level.back());
            }

            std::vector<Hash> next_level;
            next_level.reserve(current_level.size() / 2);

            for (std::size_t i = 0; i < current_level.size(); i += 2) {
                next_level.push_back(hash_pair(current_level[i], current_level[i + 1]));
            }

            levels_.push_back(next_level);
            current_level = std::move(next_level);
        }
    }

    // Get the Merkle Root
    [[nodiscard]] const Hash& root() const {
        return levels_.back().front();
    }

    // Generate a Merkle inclusion proof for the leaf at `index`
    [[nodiscard]] std::vector<ProofNode> get_proof(std::size_t index) const {
        if (index >= levels_[0].size()) {
            throw std::out_of_range("Leaf index out of range.");
        }

        std::vector<ProofNode> proof;
        std::size_t current_idx = index;

        // Traverse from leaf level up to the level just below the root
        for (std::size_t level = 0; level < levels_.size() - 1; ++level) {
            const auto& nodes = levels_[level];
            bool is_right_child = (current_idx % 2 != 0);
            std::size_t sibling_idx = is_right_child ? current_idx - 1 : current_idx + 1;

            // Handle odd-length levels where the last node duplicates itself
            Hash sibling_hash = (sibling_idx < nodes.size()) ? nodes[sibling_idx] : nodes[current_idx];

            proof.push_back(ProofNode{
                .hash = sibling_hash,
                .is_left = is_right_child // If we are right, sibling is left
            });

            current_idx /= 2;
        }

        return proof;
    }

    // Static verifier: verifies a proof against an expected root without needing the full tree
    [[nodiscard]] static bool verify_proof(
        std::span<const uint8_t> data,
        const std::vector<ProofNode>& proof,
        const Hash& expected_root,
        const HashFn& hash_fn
    ) {
        Hash computed = hash_fn(data);

        for (const auto& step : proof) {
            std::array<uint8_t, HLEN * 2> combined{};
            if (step.is_left) {
                std::copy(step.hash.begin(), step.hash.end(), combined.begin());
                std::copy(computed.begin(), computed.end(), combined.begin() + HLEN);
            } else {
                std::copy(computed.begin(), computed.end(), combined.begin());
                std::copy(step.hash.begin(), step.hash.end(), combined.begin() + HLEN);
            }
            computed = hash_fn(combined);
        }

        // Direct == comparison works automatically with std::array!
        return computed == expected_root;
    }

private:
    HashFn hash_fn_;
    std::vector<std::vector<Hash>> levels_;

    [[nodiscard]] Hash hash_pair(const Hash& left, const Hash& right) const {
        std::array<uint8_t, HLEN * 2> combined{};
        std::copy(left.begin(), left.end(), combined.begin());
        std::copy(right.begin(), right.end(), combined.begin() + HLEN);
        return hash_fn_(combined);
    }
};

// --- Example Usage & Helpers ---

// Dummy non-cryptographic hash for demonstration (replace with OpenSSL SHA256)
Hash mock_sha256(std::span<const uint8_t> input) {
    Hash out{};
    uint64_t seed = 0xcbf29ce484222325ULL;
    for (uint8_t b : input) {
        seed ^= b;
        seed *= 0x100000001b3ULL;
    }
    for (std::size_t i = 0; i < HLEN; ++i) {
        out[i] = static_cast<uint8_t>((seed >> ((i % 8) * 8)) ^ (i * 31));
    }
    return out;
}

std::string to_hex(const Hash& h) {
    std::ostringstream oss;
    for (uint8_t byte : h) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    }
    return oss.str();
}

int main() {
    std::vector<std::string> transactions = {"tx1: Alice->Bob", "tx2: Bob->Charlie", "tx3: Charlie->Dave"};
    std::vector<std::vector<uint8_t>> raw_blocks;
    for (const auto& tx : transactions) {
        raw_blocks.emplace_back(tx.begin(), tx.end());
    }

    // Build tree
    MerkleTree tree(raw_blocks, mock_sha256);
    std::cout << "Merkle Root: " << to_hex(tree.root()) << "\n";

    // Generate & verify proof for "tx2: Bob->Charlie" (index 1)
    auto proof = tree.get_proof(1);
    bool valid = MerkleTree::verify_proof(raw_blocks[1], proof, tree.root(), mock_sha256);
    std::cout << "Proof valid: " << std::boolalpha << valid << "\n";

    return 0;
}

