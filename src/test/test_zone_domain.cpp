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
}
