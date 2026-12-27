// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <random>
#include <vector>

#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "crab/var_registry.hpp"
#include "crab/widening_basis.hpp"

using namespace prevail;
using namespace dsl_syntax;

static ZoneDomain zone(const std::vector<LinearConstraint>& constraints) {
    ZoneDomain res;
    for (const LinearConstraint& constraint : constraints) {
        REQUIRE(res.add_constraint(constraint));
    }
    return res;
}

static const Variable x = reg_pack(0).svalue;
static const Variable y = reg_pack(1).svalue;
static const Variable z = reg_pack(2).svalue;

TEST_CASE("a widening keeps the constraints that the next state satisfies", "[widening]") {
    WideningBasis basis{zone({x <= 5, x >= 0, y - x <= 1})};
    basis.widen(zone({x <= 6, x >= 0, y - x <= 0}), {});

    const ZoneDomain res = basis.closed();
    CHECK(res.eval_interval(x) == Interval{0, PLUS_INFINITY});
    CHECK(res.entail(y - x <= 1));
    CHECK_FALSE(res.entail(y - x <= 0));
}

TEST_CASE("a widening starts from the constraints that were kept, not from what follows from them", "[widening]") {
    // y-x<=-5 is dropped. That y-x<=0 follows from the other two.
    WideningBasis basis{zone({z - x <= 0, y - z <= 0, y - x <= -5})};
    const ZoneDomain second = zone({z - x <= 0, y - z <= 0});
    basis.widen(second, {});
    CHECK(basis.covers(second));
    CHECK(basis.closed().entail(y - x <= 0));

    // Nor does a state that violates only the derived constraint satisfy what was kept.
    CHECK_FALSE(basis.covers(zone({y - x <= 3})));

    // A widening by a state without one of the two leaves nothing for it to follow from.
    basis.widen(zone({z - x <= 0, y - z <= 1}), {});
    CHECK(basis.closed().entail(z - x <= 0));
    CHECK_FALSE(basis.closed().entail(y - x <= 1));
}

TEST_CASE("a widening keeps what holds only through a variable that disappears", "[widening]") {
    WideningBasis basis{zone({z - x <= 0, y - z <= 0, y - x <= -5})};
    basis.widen(zone({z - x <= 0, y - z <= 0}), {});

    // The next state knows nothing of z, but still that y-x<=0.
    const ZoneDomain next = zone({y - x <= 0});
    basis.widen(next, {});
    CHECK(basis.covers(next));
    CHECK(basis.closed().entail(y - x <= 0));
}

TEST_CASE("a widening adds the limits that it is given", "[widening]") {
    WideningBasis basis{zone({x >= 0, x <= 5})};
    basis.widen(zone({x >= 0, x <= 6}), {x <= 100});
    CHECK(basis.closed().eval_interval(x) == Interval{0, 100});

    // From then on they are constraints like the others.
    basis.widen(zone({x >= 0, x <= 7}), {});
    CHECK(basis.closed().eval_interval(x) == Interval{0, 100});
    basis.widen(zone({x >= 0, x <= 101}), {});
    CHECK(basis.closed().eval_interval(x) == Interval{0, PLUS_INFINITY});
}

// Without WideningBasis, i.e. if each widening starts from the closed result of the one before, sequences like these
// can go on for as long as there are larger states to come.
TEST_CASE("a sequence of widenings covers every state and ends", "[widening]") {
    const std::vector variables{x, y, z, reg_pack(3).svalue, reg_pack(4).svalue, variable_registry.packet_size()};
    std::mt19937_64 random{1}; // the same sequence with any standard library, unlike its distributions
    const auto below = [&](const uint64_t n) { return static_cast<int64_t>(random() % n); };

    // A zone around the point `at`: each constraint holds there, with some room.
    const auto random_zone = [&](const std::vector<int64_t>& at, const int64_t room) {
        ZoneDomain res;
        for (int i = 0; i < 9; i++) {
            const size_t a = below(variables.size());
            const size_t b = below(variables.size());
            if (a == b) {
                REQUIRE(res.add_constraint(variables[a] >= at[a] - below(room)));
            } else if (i % 3 == 0) {
                REQUIRE(res.add_constraint(variables[a] <= at[a] + below(room)));
            } else {
                REQUIRE(res.add_constraint(variables[a] - variables[b] <= at[a] - at[b] + below(room)));
            }
        }
        return res;
    };

    for (int sequence = 0; sequence < 300; sequence++) {
        std::vector<int64_t> at(variables.size(), 0);
        const ZoneDomain first = random_zone(at, 4);
        WideningBasis basis{first};
        std::vector<ZoneDomain> seen{first};
        int widenings = 0;
        // Every state is a little larger than the one before, and further away.
        for (int step = 1; step <= 60; step++) {
            for (int64_t& coordinate : at) {
                coordinate += below(3);
            }
            const ZoneDomain next = seen.back() | random_zone(at, 4 + step);
            seen.push_back(next);
            if (basis.covers(next)) {
                continue;
            }
            const ZoneDomain before = basis.closed();
            basis.widen(next, {});
            widenings++;
            REQUIRE(basis.covers(next));
            const ZoneDomain after = basis.closed();
            CHECK(before <= after);
            CHECK(next <= after);
        }
        // Each widening drops at least one of the constraints of the first state. Closed, it has at most one for
        // each ordered pair of variables, and two for each variable alone.
        CHECK(widenings <= static_cast<int>(variables.size() * (variables.size() + 1)));
        CHECK(std::ranges::all_of(seen, [&](const ZoneDomain& state) { return state <= basis.closed(); }));
    }
}
