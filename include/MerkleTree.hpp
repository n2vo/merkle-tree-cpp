#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace merkle {

constexpr std::size_t HLEN = 32; // SHA-256 digest size in bytes
using Hash = std::array<uint8_t, HLEN>;

struct ProofNode {
    Hash hash;
    bool is_left;

    bool operator==(const ProofNode&) const = default;
};

class MerkleTree {
public:
    MerkleTree() = default;
    explicit MerkleTree(const std::vector<std::vector<uint8_t>>& data_blocks);

    // Append a single leaf in O(log N) time
    void add_leaf(std::span<const uint8_t> data);

    [[nodiscard]] bool empty() const noexcept;
    [[nodiscard]] const Hash& root() const;
    [[nodiscard]] std::size_t leaf_count() const noexcept;
    [[nodiscard]] std::vector<ProofNode> get_proof(std::size_t index) const;

    [[nodiscard]] static bool verify_proof(
        std::span<const uint8_t> data,
        const std::vector<ProofNode>& proof,
        const Hash& expected_root
    );

    // Proof binary serialization (33 bytes per node: 1-byte direction + 32-byte hash)
    [[nodiscard]] static std::vector<uint8_t> serialize_proof(const std::vector<ProofNode>& proof);
    [[nodiscard]] static std::vector<ProofNode> deserialize_proof(std::span<const uint8_t> bytes);

    // Hex utilities
    [[nodiscard]] static std::string to_hex(std::span<const uint8_t> bytes);
    [[nodiscard]] static std::vector<uint8_t> from_hex(std::string_view hex);

private:
    std::vector<std::vector<Hash>> levels_;

    [[nodiscard]] static Hash hash_leaf(std::span<const uint8_t> data);
    [[nodiscard]] static Hash hash_node(const Hash& left, const Hash& right);
};

} // namespace merkle

