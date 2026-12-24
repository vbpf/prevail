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

// An invariant is read by people and compared by the YAML tests in its printed form only, so the printed form
// must not state more than the domain holds, and must not leave out a relation that it does hold.
TEST_CASE("A bound of zero on a difference is printed as an inequality", "[zone]") {
    using namespace dsl_syntax;
    ZoneDomain zone;
    const Variable x = variable_registry.reg_pack(0).svalue;
    const Variable y = variable_registry.reg_pack(1).svalue;
    zone.set(x, Interval{0, 100});
    zone.set(y, Interval{0, 100});

    // Which of the two names is printed first must not matter.
    SECTION("x <= y") {
        REQUIRE(zone.add_constraint(x <= y));
        CHECK(zone.to_set() == StringInvariant{{"r0.svalue=[0, 100]", "r1.svalue=[0, 100]", "r0.svalue-r1.svalue<=0"}});
    }
    SECTION("y <= x") {
        REQUIRE(zone.add_constraint(y <= x));
        CHECK(zone.to_set() == StringInvariant{{"r0.svalue=[0, 100]", "r1.svalue=[0, 100]", "r1.svalue-r0.svalue<=0"}});
    }
    SECTION("x <= y <= x + 3") {
        REQUIRE(zone.add_constraint(x <= y));
        REQUIRE(zone.add_constraint(y <= x + 3));
        CHECK(zone.to_set() == StringInvariant{{"r0.svalue=[0, 100]", "r1.svalue=[0, 100]", "r0.svalue-r1.svalue<=0",
                                                "r1.svalue-r0.svalue<=3"}});
    }
    SECTION("both make an equality") {
        REQUIRE(zone.add_constraint(x <= y));
        REQUIRE(zone.add_constraint(y <= x));
        CHECK(zone.to_set() == StringInvariant{{"r0.svalue=[0, 100]", "r1.svalue=r0.svalue"}});
    }
}
