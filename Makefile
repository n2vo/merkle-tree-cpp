CXX      := g++
CXXFLAGS := -std=c++20 -O2 -UNDEBUG -Wall -Wextra -Iinclude

# Automatically detect Homebrew OpenSSL on macOS
BREW_SSL := $(shell brew --prefix openssl@3 2>/dev/null)
ifneq ($(BREW_SSL),)
    CXXFLAGS += -I$(BREW_SSL)/include
    LDFLAGS  += -L$(BREW_SSL)/lib
endif

LDLIBS   	:= -lcrypto
TARGET		:= merkle
TEST_TARGET := test_merkle

LIB_SRC		:= src/MerkleTree.cpp
LIB_OBJ		:= $(LIB_SRC:.cpp=.o)
MAIN_OBJ	:= src/main.o
TEST_OBJ	:= tests/test_merkle.o

all: $(TARGET)

$(TARGET): $(LIB_OBJ) $(MAIN_OBJ)
	$(CXX) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_TARGET): $(LIB_OBJ) $(TEST_OBJ)
	$(CXX) $(LDFLAGS) -o $@ $^ $(LDLIBS)

src/%.o: src/%.cpp include/MerkleTree.hpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

tests/%.o: tests/%.cpp include/MerkleTree.hpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

run: $(TARGET)
	./$(TARGET)

test: $(TEST_TARGET)
	./$(TEST_TARGET)

clean:
	rm -f $(LIB_OBJ) $(MAIN_OBJ) $(TEST_OBJ) $(TARGET) $(TEST_TARGET)

.PHONY: all run test clean

