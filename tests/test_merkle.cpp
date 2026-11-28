#include "MerkleTree.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> to_bytes(const std::string& s) {
    return {s.begin(), s.end()};
}

void test_empty_tree_throws() {
    bool threw = false;
    try {
        merkle::MerkleTree tree(std::vector<std::vector<uint8_t>>{});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw && "Empty tree must throw std::invalid_argument");
}

void test_single_leaf() {
    std::vector<std::vector<uint8_t>> blocks = {to_bytes("only_leaf")};
    merkle::MerkleTree tree(blocks);

    assert(tree.leaf_count() == 1);
    auto proof = tree.get_proof(0);
    assert(proof.empty() && "Single-leaf tree should have an empty proof path");
    assert(merkle::MerkleTree::verify_proof(blocks.at(0), proof, tree.root()));
    assert(!merkle::MerkleTree::verify_proof(to_bytes("tampered"), proof, tree.root()));
}

void test_odd_and_even_trees() {
    for (std::size_t count : {2, 3, 4, 5, 7, 8, 13}) {
        std::vector<std::vector<uint8_t>> blocks;
        for (std::size_t i = 0; i < count; ++i) {
            blocks.push_back(to_bytes("item_" + std::to_string(i)));
        }

        merkle::MerkleTree tree(blocks);
        assert(tree.leaf_count() == count);

        for (std::size_t i = 0; i < count; ++i) {
            auto proof = tree.get_proof(i);
            assert(merkle::MerkleTree::verify_proof(blocks.at(i), proof, tree.root()));
        }
    }
}

void test_tamper_detection() {
    std::vector<std::vector<uint8_t>> blocks = {
        to_bytes("tx1"), to_bytes("tx2"), to_bytes("tx3"), to_bytes("tx4")
    };
    merkle::MerkleTree tree(blocks);
    auto proof = tree.get_proof(1);

    // 1. Tampered leaf data
    assert(!merkle::MerkleTree::verify_proof(to_bytes("tx2_fake"), proof, tree.root()));

    // 2. Tampered proof sibling hash
    auto bad_hash_proof = proof;
    bad_hash_proof.at(0).hash.at(0) ^= 0xFF;
    assert(!merkle::MerkleTree::verify_proof(blocks.at(1), bad_hash_proof, tree.root()));

    // 3. Flipped left/right direction
    auto flipped_dir_proof = proof;
    flipped_dir_proof.at(0).is_left = !flipped_dir_proof.at(0).is_left;
    assert(!merkle::MerkleTree::verify_proof(blocks.at(1), flipped_dir_proof, tree.root()));

    // 4. Wrong root
    auto wrong_root = tree.root();
    wrong_root.at(0) ^= 0x01;
    assert(!merkle::MerkleTree::verify_proof(blocks.at(1), proof, wrong_root));
}

void test_out_of_bounds() {
    std::vector<std::vector<uint8_t>> blocks = {
        to_bytes("a"), to_bytes("b"), to_bytes("c"), to_bytes("d")
    };
    merkle::MerkleTree tree(blocks);

    bool threw = false;
    try {
        [[maybe_unused]] auto p = tree.get_proof(4);
    } catch (const std::out_of_range&) {
        threw = true;
    }
    assert(threw && "Out-of-range index must throw std::out_of_range");
}

void test_incremental_add_leaf() {
    merkle::MerkleTree inc_tree;
    assert(inc_tree.empty());

    std::vector<std::vector<uint8_t>> blocks;
    for (int i = 0; i < 9; ++i) {
        auto item = to_bytes("stream_tx_" + std::to_string(i));
        blocks.push_back(item);
        inc_tree.add_leaf(item);

        // Incremental tree must match a batch-built tree at every single step
        merkle::MerkleTree batch_tree(blocks);
        assert(inc_tree.leaf_count() == batch_tree.leaf_count());
        assert(inc_tree.root() == batch_tree.root());
    }
}

void test_proof_serialization() {
    std::vector<std::vector<uint8_t>> blocks = {
        to_bytes("tx1"), to_bytes("tx2"), to_bytes("tx3"), to_bytes("tx4"), to_bytes("tx5")
    };
    merkle::MerkleTree tree(blocks);
    auto proof = tree.get_proof(2);

    // Round-trip: Proof -> Bytes -> Hex -> Bytes -> Proof
    auto raw = merkle::MerkleTree::serialize_proof(proof);
    auto hex = merkle::MerkleTree::to_hex(raw);
    auto decoded_raw = merkle::MerkleTree::from_hex(hex);
    auto restored_proof = merkle::MerkleTree::deserialize_proof(decoded_raw);

    assert(restored_proof == proof);
    assert(merkle::MerkleTree::verify_proof(blocks.at(2), restored_proof, tree.root()));
}

void test_odd_node_no_duplication_collision() {
    // CVE-2012-2459: duplicating the odd node makes [a,b,c] and [a,b,c,c] share a root
    std::vector<std::vector<uint8_t>> three = {to_bytes("a"), to_bytes("b"), to_bytes("c")};
    std::vector<std::vector<uint8_t>> four  = {to_bytes("a"), to_bytes("b"), to_bytes("c"), to_bytes("c")};
    merkle::MerkleTree t3(three);
    merkle::MerkleTree t4(four);

    assert(t3.root() != t4.root() && "Distinct leaf lists must not share a root");
    assert(!merkle::MerkleTree::verify_proof(four.at(3), t4.get_proof(3), t3.root()));
}

} // namespace

int main() {
    test_empty_tree_throws();
    test_single_leaf();
    test_odd_and_even_trees();
    test_tamper_detection();
    test_out_of_bounds();
    test_incremental_add_leaf();
    test_proof_serialization();
    test_odd_node_no_duplication_collision();

    std::cout << "All MerkleTree unit tests passed!\n";
    return 0;
}

