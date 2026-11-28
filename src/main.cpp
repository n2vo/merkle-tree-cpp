#include "MerkleTree.hpp"

#include <iostream>
#include <string>
#include <vector>

int main() {
    try {
        std::vector<std::string> items = {
            "tx1: Alice -> Bob",
            "tx2: Bob -> Charlie",
            "tx3: Charlie -> Dave",
            "tx4: Dave -> Eve"
        };

        std::vector<std::vector<uint8_t>> blocks;
        for (const auto& s : items) {
            blocks.emplace_back(s.begin(), s.end());
        }

        merkle::MerkleTree tree(blocks);
        std::cout << "Leaves:      " << tree.leaf_count() << "\n";
        std::cout << "Merkle Root: " << merkle::MerkleTree::to_hex(tree.root()) << "\n";

        // Verify leaf at index 3 (tests the fixed bounds check on a 4-leaf tree)
        auto proof = tree.get_proof(3);
        bool valid = merkle::MerkleTree::verify_proof(blocks.at(3), proof, tree.root());
        std::cout << "Proof valid: " << std::boolalpha << valid << "\n";

    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}

