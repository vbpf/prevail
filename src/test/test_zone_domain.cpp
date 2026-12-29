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
    const Variable x = reg_pack(0).svalue;
    const Variable y = reg_pack(1).svalue;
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
    const Variable advance = reg_pack(0).svalue;
    const Variable size = reg_pack(1).stack_numeric_size;
    const Variable saved_size = reg_pack(2).stack_numeric_size;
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
    const Variable x = reg_pack(0).svalue;
    const Variable y = reg_pack(1).svalue;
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
    const Variable x = reg_pack(0).svalue;
    const Variable y = reg_pack(1).svalue;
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

TEST_CASE("ZoneDomain widen garbage collects disconnected vertices and subsumes join", "[zone]") {
    ZoneDomain::clear_thread_local_state();
    const Variable x = reg_pack(1).svalue;
    const Variable y = reg_pack(2).svalue;

    ZoneDomain a, b;
    a.set(x, Interval{MINUS_INFINITY, Bound{5}});
    a.set(y, Interval{0, 10});
    b.set(x, Interval{Bound{0}, PLUS_INFINITY});
    b.set(y, Interval{0, 10});

    const ZoneDomain joined = a | b;
    const ZoneDomain widened = a.widen(b);
    REQUIRE(joined <= widened);
    REQUIRE(a <= widened);
    REQUIRE(b <= widened);

    ZoneDomain only_y;
    only_y.set(y, Interval{0, 10});
    REQUIRE(only_y <= widened);
    REQUIRE(widened <= only_y);
}

TEST_CASE("ZoneDomain meet preserves tighter bounds below minus derived_weight_limit", "[zone]") {
    using namespace dsl_syntax;
    ZoneDomain::clear_thread_local_state();
    const Variable v2 = reg_pack(2).svalue;
    const Variable v3 = reg_pack(3).svalue;
    constexpr Int128 p65 = static_cast<Int128>(1) << 65;

    ZoneDomain z, z2;
    z.set(v2, Interval{Bound{Number{p65 + 100}}, PLUS_INFINITY});
    z.set(v3, Interval{Bound{Number{0}}, PLUS_INFINITY});
    z2.set(v2, Interval{Bound{Number{p65}}, PLUS_INFINITY});
    z2.set(v3, Interval{Bound{Number{0}}, Bound{Number{10}}});
    REQUIRE(z2.add_constraint(v3 - v2 <= Number{-p65}));

    const auto m = z.meet(z2);
    REQUIRE(m.has_value());
    REQUIRE(*m <= z);
    REQUIRE(*m <= z2);
    REQUIRE(m->eval_interval(v2).lb() >= Bound{Number{p65 + 100}});
}

TEST_CASE("ZoneDomain join subsumes operands when derived_weight drops a bound edge", "[zone]") {
    using namespace dsl_syntax;
    ZoneDomain::clear_thread_local_state();
    const Variable vr2 = reg_pack(2).svalue;
    const Variable vr3 = reg_pack(3).svalue;
    const Variable vr5 = reg_pack(5).svalue;
    const Number p64{static_cast<Int128>(1) << 64};

    SECTION("dropped lower bound with negative upper bound") {
        ZoneDomain z1;
        z1.set(vr2, Interval{MINUS_INFINITY, Bound{-p64 + 5}});
        z1.assign(vr3, vr2 - p64);
        REQUIRE(z1.add_constraint(vr2 >= -p64 - 5));
        z1.set(vr5, Interval{-p64 - 5, -p64 + 5});
        ZoneDomain z2 = z1;
        z2.assign(vr5, vr2 - Number{20});
        const ZoneDomain j = z1 | z2;
        REQUIRE(z1 <= j);
        REQUIRE(z2 <= j);
    }
    SECTION("dropped upper bound with negative lower bound") {
        ZoneDomain z1;
        z1.set(vr2, Interval{Bound{p64 - 5}, PLUS_INFINITY});
        z1.assign(vr3, vr2 + p64);
        REQUIRE(z1.add_constraint(vr2 <= p64 + 5));
        z1.set(vr5, Interval{p64 - 5, p64 + 5});
        ZoneDomain z2 = z1;
        z2.assign(vr5, vr2 + Number{20});
        const ZoneDomain j = z1 | z2;
        REQUIRE(z1 <= j);
        REQUIRE(z2 <= j);
    }
}

TEST_CASE("ZoneDomain::rename clears destination when source is untracked", "[zone]") {
    ZoneDomain::clear_thread_local_state();
    ZoneDomain z;
    const Variable v0 = reg_pack(0).svalue;
    const Variable v5 = reg_pack(5).svalue;
    z.set(v5, Interval{5, 5});
    z.rename({{v0, v5}});
    REQUIRE(z.eval_interval(v5).is_top());
}

TEST_CASE("ZoneDomain positive difference cycle does not insert self-loops or break widen", "[zone]") {
    using namespace dsl_syntax;
    ZoneDomain::clear_thread_local_state();
    const Variable x = reg_pack(1).svalue;
    const Variable y = reg_pack(2).svalue;
    const Variable w = reg_pack(3).svalue;
    const Variable v = reg_pack(4).svalue;

    ZoneDomain z;
    z.set(x, Interval{-10, 10});
    z.set(y, Interval{-10, 10});
    z.set(w, Interval{-10, 10});
    REQUIRE(z.add_constraint(y - x <= 5));
    REQUIRE(z.add_constraint(x - w <= 5));
    REQUIRE(z.add_constraint(w - y <= 5));
    REQUIRE_FALSE(z.to_set().contains("r1.svalue-r1.svalue<=15"));

    z.assign(v, x + Number{100});
    ZoneDomain z2 = z;
    z2.assign(y, y + Number{5});
    const ZoneDomain wid = z.widen(z2);
    const ZoneDomain joined = z | z2;
    REQUIRE(z <= wid);
    REQUIRE(z2 <= wid);
    REQUIRE(joined <= wid);

    ZoneDomain eq1, eq2;
    eq1.set(x, Interval{-10, 10});
    eq1.set(y, Interval{-10, 10});
    eq1.set(w, Interval{-10, 10});
    REQUIRE(eq1.add_constraint(y - x <= 5));
    REQUIRE(eq1.add_constraint(x - w <= 5));
    REQUIRE(eq1.add_constraint(w - y <= 5));
    eq1.havoc(y);
    eq1.havoc(w);
    eq2.set(x, Interval{-10, 10});
    eq2.set(y, Interval{-10, 10});
    eq2.set(w, Interval{-10, 10});
    REQUIRE(eq2.add_constraint(y - x <= 3));
    REQUIRE(eq2.add_constraint(x - w <= 3));
    REQUIRE(eq2.add_constraint(w - y <= 3));
    eq2.havoc(y);
    eq2.havoc(w);
    REQUIRE(eq1 <= eq2);
    REQUIRE(eq2 <= eq1);
}
