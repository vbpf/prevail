// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "crab/var_registry.hpp"
#include "crab/zone_domain.hpp"

using namespace prevail;

TEST_CASE("Zone differences combine relational and individual bounds", "[zone]") {
    using namespace dsl_syntax;
    ZoneDomain zone;
    const Variable x = variable_registry.reg_pack(0).svalue;
    const Variable y = variable_registry.reg_pack(1).svalue;
    zone.set(x, Interval{10, 20});
    CHECK(zone.eval_interval(x - y).is_top());
    zone.set(y, Interval{10, 20});
    CHECK(zone.eval_interval(x - y) == Interval{-10, 10});

    REQUIRE(zone.add_constraint(x - y <= 3));
    CHECK(zone.eval_interval(x - y + 5) == Interval{-5, 8});
    CHECK(zone.eval_interval(y - x + 5) == Interval{2, 15});
    CHECK(zone.eval_interval(x + y) == Interval{20, 40});
    CHECK(zone.eval_interval(2 * x - y) == Interval{0, 30});
    CHECK(zone.eval_interval(x - 2 * y) == Interval{-30, 0});
}

TEST_CASE("Advancing a stack pointer keeps the relation to its saved numeric size", "[zone]") {
    using namespace dsl_syntax;
    ZoneDomain zone;
    const Variable advance = variable_registry.reg_pack(0).svalue;
    const Variable size = variable_registry.reg_pack(1).stack_numeric_size;
    const Variable saved_size = variable_registry.reg_pack(2).stack_numeric_size;
    zone.set(advance, Interval{10, 20});
    zone.assign(size, advance + 4);
    zone.assign(saved_size, size);

    REQUIRE(zone.eval_interval(size - advance) == Interval{4});
    zone.assign(size, size - advance);
    CHECK(zone.eval_interval(size) == Interval{4, PLUS_INFINITY});
    CHECK(zone.eval_interval(size - saved_size) == Interval{-20, -10});
}

TEST_CASE("A disequality excludes only the difference it names", "[zone]") {
    using namespace dsl_syntax;
    ZoneDomain zone;
    const Variable x = variable_registry.reg_pack(0).svalue;
    const Variable y = variable_registry.reg_pack(1).svalue;
    REQUIRE(zone.add_constraint(x - y <= 4));
    REQUIRE(zone.intersect(x - y != 4));
    REQUIRE(zone.add_constraint(x - y >= 4));
    CHECK(zone.intersect(x - y != 0));
    CHECK_FALSE(zone.add_constraint(x - y != 4));
}
