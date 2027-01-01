// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <catch2/catch_all.hpp>

#include <optional>
#include <utility>

#include "arith/dsl_syntax.hpp"
#include "crab/array_domain.hpp"
#include "crab/var_registry.hpp"

using namespace prevail;

static constexpr Reg r1{1};

TEST_CASE("numeric byte queries outside the stack window fail closed", "[array_domain]") {
    ArrayDomain stack{8};
    stack.initialize_numbers(0, 8);

    REQUIRE(stack.all_num_width(Interval{0}, Interval{8}));
    REQUIRE_FALSE(stack.all_num_width(Interval{8}, Interval{4}));
    REQUIRE_FALSE(stack.all_num_width(Interval{16}, Interval{4}));
    REQUIRE_FALSE(stack.all_num_width(Interval{-8}, Interval{4}));
    REQUIRE_FALSE(stack.all_num_lb_ub(Interval{8}, Interval{12}));
    REQUIRE_FALSE(stack.all_num_lb_ub(Interval{16}, Interval{20}));
    REQUIRE_FALSE(stack.all_num_lb_ub(Interval{-8}, Interval{-4}));
}

TEST_CASE("numeric byte queries that reach outside the stack window fail closed", "[array_domain]") {
    ArrayDomain stack{8};
    stack.initialize_numbers(0, 8);

    REQUIRE_FALSE(stack.all_num_width(Interval{4}, Interval{8}));
    REQUIRE_FALSE(stack.all_num_width(Interval{-4}, Interval{8}));
    REQUIRE_FALSE(stack.all_num_width(Interval{0, 4}, Interval{8}));
    REQUIRE_FALSE(stack.all_num_width(Interval::top(), Interval{1}));
}

TEST_CASE("weak store outside the stack window is a no-op", "[array_domain]") {
    ArrayDomain stack{8};
    TypeToNumDomain state;
    stack.initialize_numbers(0, 8);

    REQUIRE_FALSE(stack.store(state, Interval{16}, 4, /*is_num=*/false, /*big_endian=*/false));
    REQUIRE(stack.all_num_width(Interval{0}, Interval{8}));
}

TEST_CASE("weak store of a non-number spans the byte width, not the upper bound", "[array_domain]") {
    ArrayDomain stack{64};
    TypeToNumDomain state;
    stack.initialize_numbers(0, 64);

    // Weak update (non-singleton index) of a non-numeric value over bytes
    // [8, 20). Only that range must become non-numeric; the bug passed the
    // upper bound (20) as the width and clobbered [8, 28) instead.
    REQUIRE_FALSE(stack.store(state, Interval{8, 16}, 4, /*is_num=*/false, /*big_endian=*/false));

    REQUIRE_FALSE(stack.all_num_width(Interval{8}, Interval{4})); // [8, 12): targeted, non-numeric
    REQUIRE(stack.all_num_width(Interval{20}, Interval{4}));      // [20, 24): untouched, still numeric
    REQUIRE(stack.all_num_width(Interval{24}, Interval{4}));      // [24, 28): untouched, still numeric
}

TEST_CASE("stack access at a constant offset outside the window has no cell", "[array_domain]") {
    // Regression for an InternalError thrown when a stack pointer is walked out of
    // bounds (below the frame) across loop iterations: the resulting negative constant
    // offset reached Number::narrow<Index>() (an unsigned type) and threw, crashing the
    // analysis instead of letting the assertion checker reject the out-of-bounds access.
    // The array domain must handle such offsets gracefully (there is no cell there).
    ArrayDomain stack{8};
    TypeToNumDomain state;
    stack.initialize_numbers(0, 8);
    const Interval width{8};

    for (const Interval& addr : {Interval{-8}, Interval{8}, Interval{4}, Interval{int64_t{1} << 40}}) {
        REQUIRE_FALSE(stack.store(state, addr, 8, /*is_num=*/true, /*big_endian=*/false));
        REQUIRE_NOTHROW(stack.store_numbers(state, addr, width, /*surely=*/true, /*big_endian=*/false));

        // Nothing is known of what is loaded, not even that the next load finds the same.
        state.assign_pointer(r1, T_CTX);
        REQUIRE_NOTHROW(stack.load(state, r1, addr, 8, /*is_num=*/false, /*big_endian=*/false));
        REQUIRE_FALSE(state.is_initialized(r1));
        for (const Location& location : state.types().locations()) {
            REQUIRE_FALSE(location.cell_range());
        }
    }
    // The numeric bytes that are not written must be untouched by the out-of-bounds operations.
    REQUIRE(stack.all_num_width(Interval{0}, Interval{8}));
    REQUIRE_NOTHROW(stack.havoc(state, Interval{-8}, width, /*big_endian=*/false));
    REQUIRE(stack.all_num_width(Interval{0}, Interval{8}));
}

// A stack of 8 bytes that hold the number 42.
static std::pair<TypeToNumDomain, ArrayDomain> stack_of_42() {
    ArrayDomain stack{8};
    TypeToNumDomain state;
    const std::optional<Location> cell = stack.store(state, Interval{0}, 8, /*is_num=*/true, /*big_endian=*/false);
    REQUIRE(cell.has_value());
    state.assign_number(*cell);
    state.assign((*cell)[DataKind::svalues], 42);
    state.assign((*cell)[DataKind::uvalues], 42);
    return {state, stack};
}

static Interval load_number(TypeToNumDomain& state, ArrayDomain& stack, const Interval& addr, const int width) {
    stack.load(state, r1, addr, width, stack.all_num_width(addr, Interval{width}), /*big_endian=*/false);
    return state.eval_interval(reg_pack(r1).svalue);
}

TEST_CASE("out-of-bounds negative offset write preserves the in-bounds cell value", "[array_domain]") {
    // A negative constant offset must not be routed through the symbolic kill path:
    // the inclusive range `[-8] | ([-8] + [8]) = [-8, 0]` overlaps the tracked cell
    // [0, 8) and would erase its value. The access of 8 bytes at -8 covers bytes
    // [-8, 0), which does not include byte 0, so the cell must survive intact.
    auto [state, stack] = stack_of_42();
    stack.havoc(state, Interval{-8}, Interval{8}, /*big_endian=*/false);
    (void)stack.store(state, Interval{-8}, 8, /*is_num=*/true, /*big_endian=*/false);
    REQUIRE(load_number(state, stack, Interval{0}, 8) == Interval{42});
}

TEST_CASE("negative offset write forgets cells on possible partial overlap", "[array_domain]") {
    auto [state, stack] = stack_of_42();

    SECTION("constant width crosses into the stack") {
        // The write covers [-4, 4), so bytes [0, 4) of the tracked cell may change.
        stack.havoc(state, Interval{-4}, Interval{8}, /*big_endian=*/false);
    }

    SECTION("uncertain width may cross into the stack") {
        // Width 8 covers [-8, 0), but width 16 covers [-8, 8). The weak update
        // must account for the overlapping alternative.
        stack.havoc(state, Interval{-8}, Interval{8, 16}, /*big_endian=*/false);
    }
    REQUIRE_FALSE(load_number(state, stack, Interval{0}, 8).is_singleton());
}

TEST_CASE("a write forgets the type and all fields of every cell that it may touch", "[array_domain]") {
    ArrayDomain stack{64};
    TypeToNumDomain state;
    state.assign_pointer(r1, T_PACKET);
    state.assign(reg_pack(r1).packet_offset, 14);
    const std::optional<Location> cell = stack.store(state, Interval{8}, 8, /*is_num=*/false, /*big_endian=*/false);
    REQUIRE(cell.has_value());
    state.assign(*cell, r1);

    const auto reload = [&] {
        state.havoc(r1);
        stack.load(state, r1, Interval{8}, 8, stack.all_num_width(Interval{8}, Interval{8}), /*big_endian=*/false);
        return state.get_type(r1);
    };
    REQUIRE(reload() == T_PACKET);
    REQUIRE(state.eval_interval(reg_pack(r1).packet_offset) == Interval{14});

    SECTION("a number over one byte") { (void)stack.store(state, Interval{15}, 1, true, false); }
    SECTION("a number at an unknown address") { (void)stack.store(state, Interval{0, 32}, 4, true, false); }
    SECTION("a helper that may write") { stack.store_numbers(state, Interval{0}, Interval{0, 64}, true, false); }
    SECTION("anything") { stack.havoc(state, Interval{12}, Interval{8}, false); }
    REQUIRE_FALSE(reload().has_value());
    REQUIRE(state.eval_interval((*cell)[DataKind::packet_offsets]).is_top());

    // Not all of the bytes are numbers now, so they may not be loaded as one.
    REQUIRE_FALSE(stack.all_num_width(Interval{8}, Interval{8}));
}

TEST_CASE("numbers surely written make bytes numeric, numbers perhaps written do not", "[array_domain]") {
    ArrayDomain stack{64};
    TypeToNumDomain state;
    stack.store_numbers(state, Interval{8}, Interval{8}, /*surely=*/false, false);
    REQUIRE_FALSE(stack.all_num_width(Interval{8}, Interval{8}));
    stack.store_numbers(state, Interval{8}, Interval{8, 16}, /*surely=*/true, false);
    REQUIRE_FALSE(stack.all_num_width(Interval{8}, Interval{8}));
    stack.store_numbers(state, Interval{8}, Interval{8}, /*surely=*/true, false);
    REQUIRE(stack.all_num_width(Interval{8}, Interval{8}));
}

TEST_CASE("a cell of a state described from outside is forgotten when it is overwritten", "[array_domain]") {
    using namespace dsl_syntax;
    ArrayDomain stack{8};
    TypeToNumDomain state;
    const Location cell = Location::cell(0, 8);
    state.restrict_to(cell, TS_NUM);
    state.assume(cell[DataKind::svalues] == 42);
    stack.initialize_numbers(0, 8);
    stack.track(cell);

    REQUIRE(load_number(state, stack, Interval{0}, 8) == Interval{42});
    (void)stack.store(state, Interval{4}, 1, /*is_num=*/true, /*big_endian=*/false);
    REQUIRE_FALSE(load_number(state, stack, Interval{0}, 8).is_singleton());
    // The bytes below the one that was written are known still.
    REQUIRE(load_number(state, stack, Interval{0}, 4) == Interval{42});
}

TEST_CASE("numeric size of an offset that may leave the stack window is zero", "[array_domain]") {
    // Regression for a signed overflow in min_all_num_size: both bounds of the offset
    // fit an int32, but their difference does not, so ub - lb wrapped negative and the
    // function reported INT_MAX numeric bytes above a pointer about which nothing is known.
    ArrayDomain stack{8};
    stack.initialize_numbers(0, 8);

    REQUIRE(stack.min_all_num_size(Interval{0, 8}) == 0);
    REQUIRE(stack.min_all_num_size(Interval{0, 4}) == 4);
    REQUIRE(stack.min_all_num_size(Interval{4}) == 4);

    REQUIRE(stack.min_all_num_size(Interval{-2, 2147483647}) == 0);
    REQUIRE(stack.min_all_num_size(Interval{-2, 8}) == 0);
    REQUIRE(stack.min_all_num_size(Interval{0, 16}) == 0);
    REQUIRE(stack.min_all_num_size(Interval::top()) == 0);
}

TEST_CASE("BitsetDomain::all_num fails closed on negative or reversed or out-of-range bounds", "[array_domain]") {
    BitsetDomain bs(512);
    bs.reset(0, 64);
    REQUIRE(bs.all_num(0, 64));
    REQUIRE(bs.all_num(0, 0));
    REQUIRE(bs.all_num(10, 10));
    REQUIRE(bs.all_num(512, 512));
    REQUIRE_FALSE(bs.all_num(-1, -1));
    REQUIRE_FALSE(bs.all_num(513, 513));
    REQUIRE_FALSE(bs.all_num(600, 608));
    REQUIRE_FALSE(bs.all_num(-10, -5));
    REQUIRE_FALSE(bs.all_num(20, 10));
    REQUIRE_FALSE(bs.all_num(-4, 4));
}

TEST_CASE("ArrayDomain::all_num_width and all_num_lb_ub reject negative widths or reversed ranges or bottom",
          "[array_domain]") {
    ArrayDomain stack{64};
    stack.initialize_numbers(0, 64);
    REQUIRE_FALSE(stack.all_num_width(Interval{16}, Interval{-8}));
    REQUIRE_FALSE(stack.all_num_width(Interval{16}, Interval{-8, 8}));
    REQUIRE_FALSE(stack.all_num_lb_ub(Interval{32}, Interval{16}));
    REQUIRE_FALSE(stack.all_num_lb_ub(Interval::bottom(), Interval{0, 8}));
    REQUIRE_FALSE(stack.all_num_lb_ub(Interval{0, 8}, Interval::bottom()));
}
