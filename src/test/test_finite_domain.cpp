// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <catch2/catch_all.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <random>
#include <vector>

#include "arith/dsl_syntax.hpp"
#include "crab/finite_domain.hpp"
#include "crab/interval.hpp"
#include "crab/var_registry.hpp"

using namespace prevail;

// FiniteDomain against the arithmetic of the machine: whatever a register holds before an operation, the state after it
// must contain what the register holds then.

namespace {

using Op = Bin::Op;
using Cond = Condition::Op;

const std::vector ARITHMETIC{Op::ADD, Op::SUB, Op::MUL, Op::UDIV, Op::UMOD, Op::SDIV,   Op::SMOD,    Op::OR,
                             Op::AND, Op::XOR, Op::LSH, Op::RSH,  Op::ARSH, Op::MOVSX8, Op::MOVSX16, Op::MOVSX32};
const std::vector COMPARISONS{Cond::EQ, Cond::NE, Cond::SET, Cond::NSET, Cond::LT,  Cond::LE,
                              Cond::GT, Cond::GE, Cond::SLT, Cond::SLE,  Cond::SGT, Cond::SGE};

template <typename U, typename S>
U run(const Op op, const U a, const U b) {
    constexpr int width = std::numeric_limits<U>::digits;
    const S sa = static_cast<S>(a), sb = static_cast<S>(b);
    const int count = static_cast<int>(b & (width - 1));
    switch (op) {
    case Op::ADD: return a + b;
    case Op::SUB: return a - b;
    case Op::MUL: return a * b;
    case Op::UDIV: return b == 0 ? 0 : a / b;
    case Op::UMOD: return b == 0 ? a : a % b;
    // The smallest number divided by -1 does not fit, and is itself.
    case Op::SDIV: return b == 0 ? 0 : sb == -1 ? U{0} - a : static_cast<U>(sa / sb);
    case Op::SMOD: return b == 0 ? a : sb == -1 ? 0 : static_cast<U>(sa % sb);
    case Op::OR: return a | b;
    case Op::AND: return a & b;
    case Op::XOR: return a ^ b;
    case Op::LSH: return a << count;
    case Op::RSH: return a >> count;
    case Op::ARSH: return static_cast<U>(sa >> count);
    case Op::MOVSX8: return static_cast<U>(static_cast<S>(static_cast<int8_t>(b)));
    case Op::MOVSX16: return static_cast<U>(static_cast<S>(static_cast<int16_t>(b)));
    case Op::MOVSX32: return static_cast<U>(static_cast<S>(static_cast<int32_t>(b)));
    case Op::MOV: return b;
    }
    std::unreachable();
}

uint64_t run(const Op op, const uint64_t a, const uint64_t b, const int width) {
    return width == 64 ? run<uint64_t, int64_t>(op, a, b)
                       : run<uint32_t, int32_t>(op, static_cast<uint32_t>(a), static_cast<uint32_t>(b));
}

template <typename U, typename S>
bool holds(const Cond op, const U a, const U b) {
    const S sa = static_cast<S>(a), sb = static_cast<S>(b);
    switch (op) {
    case Cond::EQ: return a == b;
    case Cond::NE: return a != b;
    case Cond::SET: return (a & b) != 0;
    case Cond::NSET: return (a & b) == 0;
    case Cond::LT: return a < b;
    case Cond::LE: return a <= b;
    case Cond::GT: return a > b;
    case Cond::GE: return a >= b;
    case Cond::SLT: return sa < sb;
    case Cond::SLE: return sa <= sb;
    case Cond::SGT: return sa > sb;
    case Cond::SGE: return sa >= sb;
    }
    std::unreachable();
}

bool holds(const Cond op, const uint64_t a, const uint64_t b, const bool is64) {
    return is64 ? holds<uint64_t, int64_t>(op, a, b)
                : holds<uint32_t, int32_t>(op, static_cast<uint32_t>(a), static_cast<uint32_t>(b));
}

// An assertion that is cheap if it holds.
void expect(const bool condition) {
    if (!condition) {
        FAIL("a constraint that holds is refuted");
    }
}

class Generator {
    std::mt19937_64 random{1};

  public:
    uint64_t below(const uint64_t n) { return random() % n; }

    // Most numbers are close to one where a view or a width ends.
    uint64_t number() {
        static constexpr uint64_t corners[]{0,          1ULL << 7,  1ULL << 8,  1ULL << 15,
                                            1ULL << 16, 1ULL << 31, 1ULL << 32, 0xffffffff80000000,
                                            1ULL << 63, 100,        1ULL << 33, 0xffffffff00000000};
        switch (below(8)) {
        case 0: return random();
        case 1: return random() >> below(64);
        default: return corners[below(std::size(corners))] + below(7) - 3;
        }
    }

    // A number that is some distance from `n` in the order of the view, without passing its end.
    template <typename T>
    std::pair<T, T> around(const T n) {
        const auto distance = [&]() -> uint64_t { return below(3) == 0 ? 0 : below(2) ? below(5) : number(); };
        const uint64_t down =
            std::min(distance(), static_cast<uint64_t>(n) - static_cast<uint64_t>(std::numeric_limits<T>::min()));
        const uint64_t up =
            std::min(distance(), static_cast<uint64_t>(std::numeric_limits<T>::max()) - static_cast<uint64_t>(n));
        return {static_cast<T>(static_cast<uint64_t>(n) - down), static_cast<T>(static_cast<uint64_t>(n) + up)};
    }

    // Learn something true of a register that holds `n`.
    void learn(FiniteDomain& state, const RegPack& reg, const uint64_t n) {
        using namespace dsl_syntax;
        if (below(3) != 0) {
            const auto [lb, ub] = around(static_cast<int64_t>(n));
            expect(state.add_constraint(reg.svalue >= lb) && state.add_constraint(reg.svalue <= ub));
        }
        if (below(3) != 0) {
            const auto [lb, ub] = around(n);
            expect(state.add_constraint(reg.uvalue >= Number{lb}) && state.add_constraint(reg.uvalue <= Number{ub}));
        }
    }
};

bool contains(const FiniteDomain& state, const RegPack& reg, const uint64_t n) {
    return state.eval_interval(reg.svalue).contains(Number{static_cast<int64_t>(n)}) &&
           state.eval_interval(reg.uvalue).contains(Number{n});
}

// Whether the state admits these values together, which is more than each of them alone.
bool admits(const FiniteDomain& state, const RegPack& x, const uint64_t a, const RegPack& y, const uint64_t b) {
    using namespace dsl_syntax;
    FiniteDomain copy = state;
    return copy.add_constraint(x.svalue == static_cast<int64_t>(a)) &&
           copy.add_constraint(y.svalue == static_cast<int64_t>(b)) && contains(copy, x, a) && contains(copy, y, b);
}

// A state in which x holds `a` and y holds `b`, and some of what is true of them is known.
FiniteDomain some_state(Generator& g, const RegPack& x, const uint64_t a, const RegPack& y, const uint64_t b) {
    using namespace dsl_syntax;
    FiniteDomain state;
    g.learn(state, x, a);
    g.learn(state, y, b);
    if (g.below(3) == 0) {
        const Number distance = Number{static_cast<int64_t>(a)} - Number{static_cast<int64_t>(b)};
        expect(state.add_constraint(x.svalue - y.svalue <= distance + Number{g.below(3)}));
    }
    if (g.below(6) == 0 && a <= b) {
        expect(state.add_constraint(x.uvalue - y.uvalue <= 0));
    }
    return state;
}

const RegPack x = reg_pack(Reg{1});
const RegPack y = reg_pack(Reg{2});

} // namespace

TEST_CASE("the result of an operation is in the state after it", "[finite_domain]") {
    Generator g;
    for (int i = 0; i < 60000; i++) {
        const Op op = ARITHMETIC[g.below(ARITHMETIC.size())];
        const int width = g.below(2) ? 64 : 32;
        const bool is_sign_extension = op == Op::MOVSX8 || op == Op::MOVSX16 || op == Op::MOVSX32;
        const bool has_register = g.below(2) || is_sign_extension;
        const uint64_t a = g.number();
        const uint64_t b = has_register ? g.number() : static_cast<uint64_t>(static_cast<int32_t>(g.number()));
        FiniteDomain state = some_state(g, x, a, y, b);
        const FiniteDomain before = state;
        if (has_register) {
            state.apply(op, x.svalue, y.svalue, width);
        } else {
            state.apply(op, x.svalue, static_cast<int64_t>(b), width);
        }
        const uint64_t result = run(op, a, b, width);
        if (!contains(state, x, result) || !admits(state, x, result, y, b)) {
            CAPTURE(static_cast<int>(op), width, has_register, a, b, result, before, state);
            FAIL("the state does not contain the result");
        }
    }
}

TEST_CASE("an operation on a register and itself", "[finite_domain]") {
    Generator g;
    for (int i = 0; i < 10000; i++) {
        const Op op = ARITHMETIC[g.below(ARITHMETIC.size())];
        const int width = g.below(2) ? 64 : 32;
        const uint64_t a = g.number();
        FiniteDomain state = some_state(g, x, a, y, a);
        state.apply(op, x.svalue, x.svalue, width);
        if (!admits(state, x, run(op, a, a, width), y, a)) {
            CAPTURE(static_cast<int>(op), width, a, state);
            FAIL("the state does not contain the result");
        }
    }
}

TEST_CASE("negation and truncation", "[finite_domain]") {
    Generator g;
    for (int i = 0; i < 10000; i++) {
        const uint64_t a = g.number();
        const int width = g.below(2) ? 64 : 32;
        FiniteDomain state = some_state(g, x, a, y, a);
        CAPTURE(width, a);
        FiniteDomain negated = state;
        negated.negate(x.svalue, width);
        REQUIRE(admits(negated, x, run(Op::SUB, 0, a, width), y, a));
        const int bits = 8 << g.below(3);
        state.truncate(x.svalue, bits);
        REQUIRE(admits(state, x, a & ((1ULL << bits) - 1), y, a));
        REQUIRE(state.eval_interval(x.uvalue) <= Interval::unsigned_int(bits));
    }
}

TEST_CASE("a comparison keeps the registers that satisfy it", "[finite_domain]") {
    Generator g;
    int refuted = 0;
    for (int i = 0; i < 60000; i++) {
        const Cond op = COMPARISONS[g.below(COMPARISONS.size())];
        const bool is64 = g.below(2);
        const bool has_register = g.below(2);
        const uint64_t a = g.number();
        const uint64_t b = has_register ? g.number() : static_cast<uint64_t>(static_cast<int32_t>(g.number()));
        FiniteDomain state = some_state(g, x, a, y, b);
        const FiniteDomain before = state;
        const bool possible = has_register ? state.assume(op, is64, x.svalue, y.svalue)
                                           : state.assume(op, is64, x.svalue, static_cast<int64_t>(b));
        if (!holds(op, a, b, is64)) {
            refuted += !possible;
        } else if (!possible || !admits(state, x, a, y, b)) {
            CAPTURE(static_cast<int>(op), is64, has_register, a, b, before, possible, state);
            FAIL("the state does not contain registers that satisfy the condition");
        }
    }
    // The states are precise enough to refute some of the comparisons that do not hold.
    CHECK(refuted > 3000);
}

TEST_CASE("a comparison of known numbers is decided", "[finite_domain]") {
    Generator g;
    for (int i = 0; i < 10000; i++) {
        const Cond op = COMPARISONS[g.below(COMPARISONS.size())];
        const bool is64 = g.below(2);
        const uint64_t a = g.number(), b = g.below(4) ? g.number() : a;
        FiniteDomain state;
        state.assign_number(x.svalue, Number{a});
        state.assign_number(y.svalue, Number{b});
        CAPTURE(static_cast<int>(op), is64, a, b);
        REQUIRE(state.assume(op, is64, x.svalue, y.svalue) == holds(op, a, b, is64));
    }
}

TEST_CASE("the lattice operations on numbers", "[finite_domain]") {
    Generator g;
    for (int i = 0; i < 20000; i++) {
        const uint64_t a = g.number(), b = g.number(), c = g.number(), d = g.number();
        const FiniteDomain left = some_state(g, x, a, y, b);
        const FiniteDomain right = some_state(g, x, c, y, d);
        CAPTURE(a, b, c, d);
        const FiniteDomain joined = left | right;
        REQUIRE(left <= joined);
        REQUIRE(right <= joined);
        const FiniteDomain widened = left.widen(joined);
        REQUIRE(joined <= widened);
        for (const FiniteDomain& state : {joined, widened}) {
            REQUIRE(admits(state, x, a, y, b));
            REQUIRE(admits(state, x, c, y, d));
        }
        // Two states with a common element.
        const FiniteDomain other = some_state(g, x, a, y, b);
        const auto met = left.meet(other);
        REQUIRE(met);
        REQUIRE(admits(*met, x, a, y, b));
        REQUIRE(*met <= left);
        REQUIRE(*met <= other);
        const auto narrowed = widened.narrow(joined);
        REQUIRE(narrowed);
        REQUIRE(admits(*narrowed, x, a, y, b));
        REQUIRE(admits(*narrowed, x, c, y, d));
    }
}

TEST_CASE("widening the states of a number ends", "[finite_domain]") {
    Generator g;
    for (int i = 0; i < 3000; i++) {
        FiniteDomain state = some_state(g, x, g.number(), y, g.number());
        int changes = 0;
        for (int k = 0; k < 60; k++) {
            const FiniteDomain next = state | some_state(g, x, g.number(), y, g.number());
            if (!(next <= state)) {
                changes++;
                state = state.widen(next);
            }
        }
        // Two bounds of each view of two numbers, and one of each difference, may be given up one at a time.
        REQUIRE(changes <= 10);
    }
}

TEST_CASE("the unsigned view of a number follows from the signed one", "[finite_domain]") {
    using namespace dsl_syntax;
    const Number two_64 = Number::max_uint(64) + 1;
    FiniteDomain state;
    SECTION("equal views mean that it is not negative") {
        REQUIRE(state.add_constraint(eq(x.uvalue, x.svalue)));
        REQUIRE(state.entail(x.svalue >= 0));
        REQUIRE(!state.intersect(x.svalue == -1));
    }
    SECTION("an unsigned interval below 2^63") {
        REQUIRE(state.add_constraint(x.uvalue <= 9));
        REQUIRE(state.eval_interval(x.svalue) == Interval{0, 9});
        REQUIRE(state.entail(eq(x.uvalue, x.svalue)));
    }
    SECTION("an unsigned interval above 2^63") {
        REQUIRE(state.add_constraint(x.uvalue >= two_64 - 9));
        REQUIRE(state.eval_interval(x.svalue) == Interval{-9, -1});
    }
    SECTION("numbers with a hole at zero") {
        REQUIRE(state.assume(Cond::NE, true, x.svalue, int64_t{0}));
        REQUIRE(state.eval_interval(x.svalue).is_top());
        REQUIRE(state.eval_interval(x.uvalue) == Interval{Number{1}, two_64 - 1});
        REQUIRE(!state.intersect(x.svalue == 0));
        FiniteDomain copy = state;
        copy.assign(y.svalue, x.svalue);
        REQUIRE(copy.eval_interval(y.uvalue).lb() == Number{1});
        REQUIRE(state.add_constraint(x.svalue >= 0));
        REQUIRE(state.eval_interval(x.svalue).lb() == Number{1});
    }
    SECTION("a join of a positive and a negative number is not zero") {
        FiniteDomain other;
        state.assign_number(x.svalue, 1);
        other.assign_number(x.svalue, -1);
        const FiniteDomain joined = state | other;
        REQUIRE(joined.eval_interval(x.svalue) == Interval{-1, 1});
        REQUIRE(joined.eval_interval(x.uvalue) == Interval{Number{1}, two_64 - 1});
    }
    SECTION("unsigned order below 2^63 is signed order") {
        REQUIRE(state.add_constraint(y.uvalue <= 100));
        REQUIRE(state.assume(Cond::LT, true, x.svalue, y.svalue));
        REQUIRE(state.entail(x.svalue - y.svalue < 0));
        REQUIRE(state.entail(x.uvalue - y.uvalue < 0));
        REQUIRE(state.eval_interval(x.svalue) == Interval{0, 99});
    }
    SECTION("a uvalue is not set to what no number of the svalue satisfies") {
        state.set(x.svalue, Interval{-3, 1});
        state.set(x.uvalue, Interval{Number{2}, two_64 - 4});
        REQUIRE(state.eval_interval(x.svalue) == Interval{-3, 1});
        REQUIRE(state.eval_interval(x.uvalue) == Interval::unsigned_int(64));
        state.set(x.uvalue, Interval{Number{2}, two_64 - 3});
        REQUIRE(state.eval_interval(x.svalue) == Interval{-3});
    }
    SECTION("contradicting views leave no number") {
        REQUIRE(state.add_constraint(x.svalue == 1));
        REQUIRE(!state.add_constraint(x.uvalue == 2));
    }
}
