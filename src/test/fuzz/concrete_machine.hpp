// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include "analysis_context.hpp"
#include "crab/type_encoding.hpp"
#include "ir/syntax.hpp"

namespace prevail::fuzz {

/// The random choices of a scenario. A seed gives the same choices everywhere, so nothing here uses the distributions
/// or the shuffle of the standard library, which differ between implementations.
class Random final {
    std::mt19937_64 engine;

  public:
    explicit Random(const uint64_t seed) : engine{seed} {}

    uint64_t bits() { return engine(); }
    uint64_t below(const uint64_t n) { return engine() % n; }
    bool one_in(const uint64_t n) { return below(n) == 0; }

    template <typename T>
    T pick(const std::initializer_list<T> options) {
        return options.begin()[below(options.size())];
    }

    /// Any number, but mostly one near an edge of a range.
    uint64_t number();
};

/// What a register, or a cell of the stack, holds in one run.
struct ConcreteValue {
    TypeEncoding type = T_UNINIT;
    /// The number, the position of a pointer in its region (in two's complement), or the descriptor of a map.
    uint64_t bits{};

    // Of a pointer to a map value:
    uint64_t region_address{};
    int64_t region_size{};

    static ConcreteValue number(const uint64_t n) { return {T_NUM, n}; }
    static ConcreteValue pointer(const TypeEncoding type, const int64_t position) {
        return {type, static_cast<uint64_t>(position)};
    }

    [[nodiscard]]
    int64_t position() const {
        return static_cast<int64_t>(bits);
    }
    [[nodiscard]]
    bool is_number() const {
        return type == T_NUM;
    }
    [[nodiscard]]
    bool is_pointer() const {
        return type != T_NUM && type != T_UNINIT && type != T_MAP;
    }
    /// The 64 bits that the program would see. The addresses of the regions are arbitrary, but fixed and far apart.
    [[nodiscard]]
    uint64_t address() const;

    bool operator==(const ConcreteValue&) const = default;
};

/// One byte of the stack that the run has written.
struct StackByte {
    /// The byte of a number, or nothing for a byte of anything else.
    std::optional<uint8_t> number;
    /// Byte `index` of `whole`, which store number `store` wrote as eight bytes.
    ConcreteValue whole;
    int index{};
    uint64_t store{};
};

/// The state of one run.
struct ConcreteState {
    std::array<ConcreteValue, 11> registers;
    std::map<int64_t, StackByte> stack;
    int64_t packet_size{};
    int64_t meta_offset{};
    int64_t data_meta_offset{};
    /// How often the run has come to the head of a loop, by the name that the analysis gives to this number. One that
    /// is not in the map is 0.
    std::map<std::string, int64_t> loop_counters;

    /// How many consecutive bytes of the stack, from `offset` upwards, hold numbers.
    [[nodiscard]]
    int64_t numeric_bytes_from(int64_t offset) const;

    /// What a load of `width` bytes at `offset` gives, or nothing if this is neither a number nor a whole pointer.
    [[nodiscard]]
    std::optional<ConcreteValue> cell(int64_t offset, int width) const;
};
std::string to_string(const ConcreteState& state);

/// The program did something that the verifier must not accept.
struct UnsafeOperation final : std::runtime_error {
    using std::runtime_error::runtime_error;
};

/// The run leaves what the machine models. Nothing can be said about it from here on.
struct NotModelled final : std::exception {};

/// Runs instructions on concrete states. This is a second description of what instructions do, written from the
/// instruction set and not from the transfer functions, and it shares no code with them.
class ConcreteMachine final {
    const AnalysisContext& context;
    Random& random;
    uint64_t stores{};

    ConcreteValue load(const ConcreteState& state, const ConcreteValue& base, int64_t offset, int width);
    void store(ConcreteState& state, const ConcreteValue& base, int64_t offset, int width, const ConcreteValue& value);
    void require_in_bounds(const ConcreteState& state, const ConcreteValue& base, int64_t start, int width) const;

    void run(ConcreteState& state, const Bin& bin) const;
    void run(ConcreteState& state, const Un& un) const;
    void run(ConcreteState& state, const Mem& mem);
    void run(ConcreteState& state, const Atomic& atomic);
    void run(ConcreteState& state, const Call& call);

  public:
    ConcreteMachine(const AnalysisContext& context, Random& random) : context{context}, random{random} {}

    /// Executes `ins`. Returns whether the run gets past it: it does not get past an `assume` that is false.
    /// Jumps are not instructions of the machine. It has the conditions that they are replaced by.
    /// Throws UnsafeOperation or NotModelled.
    bool step(ConcreteState& state, const Instruction& ins);

    /// Writes eight bytes at `offset` of the stack.
    void spill(ConcreteState& state, int64_t offset, const ConcreteValue& value);
};

} // namespace prevail::fuzz
