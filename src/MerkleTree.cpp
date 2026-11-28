#include "MerkleTree.hpp"

#include <openssl/evp.h>
#include <algorithm>
#include <iomanip>
#include <initializer_list>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace merkle {

namespace {

struct EvpCtxDeleter {
    void operator()(EVP_MD_CTX* ctx) const noexcept {
        EVP_MD_CTX_free(ctx);
    }
};
using EvpCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpCtxDeleter>;

Hash sha256_multi(std::initializer_list<std::span<const uint8_t>> chunks) {
    EvpCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        throw std::runtime_error("Failed to allocate EVP_MD_CTX");
    }

    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("EVP_DigestInit_ex failed");
    }

    for (const auto& chunk : chunks) {
        if (!chunk.empty()) {
            if (EVP_DigestUpdate(ctx.get(), chunk.data(), chunk.size()) != 1) {
                throw std::runtime_error("EVP_DigestUpdate failed");
            }
        }
    }

    Hash digest{};
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &out_len) != 1 || out_len != HLEN) {
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }

    return digest;
}

uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    throw std::invalid_argument("Invalid hex character");
}

} // namespace

MerkleTree::MerkleTree(const std::vector<std::vector<uint8_t>>& data_blocks) {
    if (data_blocks.empty()) {
        throw std::invalid_argument("Cannot build a Merkle tree from empty data.");
    }

    std::vector<Hash> current_level;
    current_level.reserve(data_blocks.size());
    for (const auto& block : data_blocks) {
        current_level.push_back(hash_leaf(block));
    }
    levels_.push_back(std::move(current_level));

    // Keep unpadded levels; promote odd rightmost nodes unchanged (avoids CVE-2012-2459)
    while (levels_.back().size() > 1) {
        const auto& prev = levels_.back();
        std::vector<Hash> next_level;
        next_level.reserve((prev.size() + 1) / 2);

        for (std::size_t i = 0; i < prev.size(); i += 2) {
            if (i + 1 < prev.size()) {
                next_level.push_back(hash_node(prev.at(i), prev.at(i + 1)));
            } else {
                next_level.push_back(prev.at(i)); // promote unpaired node
            }
        }
        levels_.push_back(std::move(next_level));
    }
}

void MerkleTree::add_leaf(std::span<const uint8_t> data) {
    Hash current = hash_leaf(data);

    if (levels_.empty()) {
        levels_.push_back({current});
        return;
    }

    levels_.front().push_back(current);

    for (std::size_t lvl = 0; lvl < levels_.size(); ++lvl) {
        const auto& nodes = levels_.at(lvl);
        if (nodes.size() <= 1) {
            break;
        }

        // Recompute the rightmost parent on lvl + 1
        std::size_t right_idx = nodes.size() - 1;
        bool is_odd_count = (nodes.size() % 2 != 0);
        Hash parent = is_odd_count
            ? nodes.at(right_idx)                                    // promote unpaired node
            : hash_node(nodes.at(right_idx - 1), nodes.at(right_idx));

        if (lvl + 1 == levels_.size()) {
            levels_.push_back({parent});
            break;
        }

        auto& next_nodes = levels_.at(lvl + 1);
        std::size_t expected_parent_count = (nodes.size() + 1) / 2;
        if (next_nodes.size() < expected_parent_count) {
            next_nodes.push_back(parent);
        } else {
            next_nodes.back() = parent;
        }
    }
}

bool MerkleTree::empty() const noexcept {
    return levels_.empty();
}

const Hash& MerkleTree::root() const {
    if (levels_.empty()) {
        throw std::logic_error("Cannot get root of an empty Merkle tree.");
    }
    return levels_.back().front();
}

std::size_t MerkleTree::leaf_count() const noexcept {
    return levels_.empty() ? 0 : levels_.front().size();
}

std::vector<ProofNode> MerkleTree::get_proof(std::size_t index) const {
    if (levels_.empty() || index >= levels_.front().size()) {
        throw std::out_of_range("Leaf index out of range.");
    }

    std::vector<ProofNode> proof;
    std::size_t current_idx = index;

    for (std::size_t level = 0; level < levels_.size() - 1; ++level) {
        const auto& nodes = levels_.at(level);
        bool is_right_child = (current_idx % 2 != 0);
        std::size_t sibling_idx = is_right_child ? current_idx - 1 : current_idx + 1;

        if (sibling_idx < nodes.size()) { // promoted nodes contribute no proof step
            proof.push_back(ProofNode{
                .hash = nodes.at(sibling_idx),
                .is_left = is_right_child
            });
        }

        current_idx /= 2;
    }

    return proof;
}

bool MerkleTree::verify_proof(
    std::span<const uint8_t> data,
    const std::vector<ProofNode>& proof,
    const Hash& expected_root
) {
    Hash computed = hash_leaf(data);

    for (const auto& step : proof) {
        computed = step.is_left
            ? hash_node(step.hash, computed)
            : hash_node(computed, step.hash);
    }

    return computed == expected_root;
}

std::vector<uint8_t> MerkleTree::serialize_proof(const std::vector<ProofNode>& proof) {
    constexpr std::size_t kNodeBytes = 1 + HLEN;
    std::vector<uint8_t> out;
    out.reserve(proof.size() * kNodeBytes);

    for (const auto& node : proof) {
        out.push_back(node.is_left ? 0x01 : 0x00);
        out.insert(out.end(), node.hash.begin(), node.hash.end());
    }
    return out;
}

std::vector<ProofNode> MerkleTree::deserialize_proof(std::span<const uint8_t> bytes) {
    constexpr std::size_t kNodeBytes = 1 + HLEN;
    if (bytes.size() % kNodeBytes != 0) {
        throw std::invalid_argument("Serialized proof byte length must be a multiple of 33.");
    }

    std::vector<ProofNode> proof;
    proof.reserve(bytes.size() / kNodeBytes);

    for (std::size_t offset = 0; offset < bytes.size(); offset += kNodeBytes) {
        uint8_t dir = bytes[offset];
        if (dir != 0x00 && dir != 0x01) {
            throw std::invalid_argument("Invalid direction flag in serialized proof.");
        }

        ProofNode node{};
        node.is_left = (dir == 0x01);
        std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset + 1), HLEN, node.hash.begin());
        proof.push_back(node);
    }
    return proof;
}

std::string MerkleTree::to_hex(std::span<const uint8_t> bytes) {
    std::ostringstream oss;
    for (uint8_t byte : bytes) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    }
    return oss.str();
}

std::vector<uint8_t> MerkleTree::from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("Hex string must have an even length.");
    }

    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        uint8_t high = hex_nibble(hex[i]);
        uint8_t low = hex_nibble(hex[i + 1]);
        out.push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return out;
}

Hash MerkleTree::hash_leaf(std::span<const uint8_t> data) {
    constexpr uint8_t prefix = 0x00;
    return sha256_multi({std::span(&prefix, 1), data});
}

Hash MerkleTree::hash_node(const Hash& left, const Hash& right) {
    constexpr uint8_t prefix = 0x01;
    return sha256_multi({std::span(&prefix, 1), left, right});
}

} // namespace merkle

