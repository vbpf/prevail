// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "crab/ebpf_domain.hpp"

using namespace prevail;

using TypeRestrictions = std::vector<std::pair<Location, TypeSet>>;

// Assert that the domain defined by `specific_csts` is subsumed by the one from `general_csts`.
// (i.e., specific <= general)
static void require_subsumes(const TypeRestrictions& specific_type, const std::vector<LinearConstraint>& specific_csts,
                             const TypeRestrictions& general_type, const std::vector<LinearConstraint>& general_csts) {
    const EbpfDomain specific = EbpfDomain::from_constraints(specific_type, specific_csts);
    const EbpfDomain general = EbpfDomain::from_constraints(general_type, general_csts);
    REQUIRE(specific <= general);
}

// Assert that the domain defined by `a_csts` is NOT subsumed by the one from `b_csts`.
static void require_not_subsumes(const TypeRestrictions& a_type, const std::vector<LinearConstraint>& a_csts,
                                 const TypeRestrictions& b_type, const std::vector<LinearConstraint>& b_csts) {
    const EbpfDomain a = EbpfDomain::from_constraints(a_type, a_csts);
    const EbpfDomain b = EbpfDomain::from_constraints(b_type, b_csts);
    REQUIRE(!(a <= b));
}

static const RegPack r0 = reg_pack(0);
static const Location r0_type = Reg{0};
static const RegPack r1 = reg_pack(1);
static const Location r1_type = Reg{1};

TEST_CASE("Basic subsumption properties", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // Identical domains subsume each other.
    require_subsumes({{r0_type, TypeSet{T_NUM}}}, {}, {{r0_type, TypeSet{T_NUM}}}, {});

    // Anything is subsumed by top.
    require_subsumes({{r0_type, TypeSet{T_NUM}}}, {r0.svalue == 5}, {}, {});

    // Top is not subsumed by anything but top.
    require_not_subsumes({}, {}, {{r0_type, TypeSet{T_NUM}}}, {});
}

TEST_CASE("Straightforward value and type subsumption", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // A specific value is subsumed by a range containing it.
    require_subsumes({{r0_type, TypeSet{T_NUM}}}, {r0.svalue == 5}, {{r0_type, TypeSet{T_NUM}}},
                     {r0.svalue >= 0, r0.svalue <= 10});
    require_not_subsumes({{r0_type, TypeSet{T_NUM}}}, {r0.svalue >= 0, r0.svalue <= 10}, {{r0_type, TypeSet{T_NUM}}},
                         {r0.svalue == 5});

    // A sub-range is subsumed by a super-range.
    require_subsumes({{r0_type, TypeSet{T_NUM}}}, {r0.svalue >= 2, r0.svalue <= 8}, {{r0_type, TypeSet{T_NUM}}},
                     {r0.svalue >= 0, r0.svalue <= 10});

    // A specific type is subsumed by a type range containing it.
    require_subsumes({{r0_type, TypeSet{T_PACKET}}}, {}, {{r0_type, TypeSet{T_NUM, T_CTX, T_PACKET, T_STACK}}}, {});
    require_not_subsumes({{r0_type, TypeSet{T_NUM, T_CTX, T_PACKET, T_STACK}}}, {}, {{r0_type, TypeSet{T_PACKET}}}, {});

    // Relational constraints must also hold.
    require_subsumes({{r0_type, TypeSet{T_NUM}}, {r1_type, TypeSet{T_NUM}}}, {eq(r0.svalue, r1.svalue), r0.svalue == 5},
                     {{r0_type, TypeSet{T_NUM}}, {r1_type, TypeSet{T_NUM}}}, {eq(r0.svalue, r1.svalue)});
    require_not_subsumes({{r0_type, TypeSet{T_NUM}}, {r1_type, TypeSet{T_NUM}}}, {eq(r0.svalue, r1.svalue)},
                         {{r0_type, TypeSet{T_NUM}}, {r1_type, TypeSet{T_NUM}}}, {r0.svalue >= 0});
}

TEST_CASE("Subsumption of unrelated or disjoint domains", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    require_not_subsumes({{r0_type, TypeSet{T_NUM}}}, {r0.svalue == 1}, {{r0_type, TypeSet{T_NUM}}}, {r0.svalue == 2});
    require_not_subsumes({{r0_type, TypeSet{T_PACKET}}}, {}, {{r0_type, TypeSet{T_STACK}}}, {});
    require_not_subsumes({{r0_type, TypeSet{T_NUM}}}, {r0.svalue >= 0, r0.svalue <= 5}, {{r0_type, TypeSet{T_NUM}}},
                         {r0.svalue >= 3, r0.svalue <= 8});
}

TEST_CASE("Subsumption with absent type-specific variables", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // This is the core of the bug fix.
    // The specific domain has type T_NUM. For this type, `packet_offset` is an irrelevant (bottom) variable.
    // The general domain includes T_PACKET and has a constraint on `packet_offset`.
    // The check `specific <= general` should pass because bottom is subsumed by any constraint.
    require_subsumes({{r0_type, TypeSet{T_NUM}}}, {}, {{r0_type, TypeSet{T_NUM, T_PACKET}}}, {r0.packet_offset == 5});

    // The reverse must not be true. The `general` domain has a non-bottom `packet_offset`, which
    // is not subsumed by the `specific` domain's bottom `packet_offset`.
    require_not_subsumes({{r0_type, TypeSet{T_NUM, T_PACKET}}}, {r0.packet_offset == 5}, {{r0_type, TypeSet{T_NUM}}},
                         {});

    // Same test with stack-related variables.
    require_subsumes({{r0_type, TypeSet{T_NUM}}}, {}, {{r0_type, TypeSet{T_NUM, T_CTX, T_PACKET, T_STACK}}},
                     {r0.stack_offset == 128, r0.stack_numeric_size == 8});
    require_not_subsumes({{r0_type, TypeSet{T_NUM, T_CTX, T_PACKET, T_STACK}}},
                         {r0.stack_offset == 128, r0.stack_numeric_size == 8}, {{r0_type, TypeSet{T_NUM}}}, {});
}

TEST_CASE("Subsumption with present type-specific variables", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // Standard subsumption check when the relevant type-specific variables are active in both domains.
    require_subsumes({{r0_type, TypeSet{T_PACKET}}}, {r0.packet_offset == 8}, {{r0_type, TypeSet{T_PACKET}}},
                     {r0.packet_offset >= 0, r0.packet_offset <= 16});
    require_not_subsumes({{r0_type, TypeSet{T_PACKET}}}, {r0.packet_offset >= 0, r0.packet_offset <= 16},
                         {{r0_type, TypeSet{T_PACKET}}}, {r0.packet_offset == 8});

    // Check with multiple active type-specific variables.
    const TypeRestrictions type_general_domain{{r0_type, TypeSet{T_PACKET, T_STACK}}};
    const auto general_domain = {r0.packet_offset >= 0, r0.stack_offset >= 0};
    // The specific domain has only T_PACKET, so stack_offset is bottom and is subsumed.
    require_subsumes({{r0_type, TypeSet{T_PACKET}}}, {r0.packet_offset == 8}, type_general_domain, general_domain);
    // The reverse is not true, as `general_domain` has a non-bottom `stack_offset`.
    require_not_subsumes(type_general_domain, general_domain, {{r0_type, TypeSet{T_PACKET}}}, {r0.packet_offset == 8});
}

TEST_CASE("Subsumption keeps what an absent type-specific variable implies", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // A pointer offset does not wrap, and past 2^65 the zone does not store the bound on r1.stack_offset that follows
    // from r0.svalue. Setting r0.svalue aside, because r0 is no number on the left, must not lose that bound.
    const Number limit = Number{1} << 65;
    const TypeRestrictions stack{{r0_type, TypeSet{T_STACK}}, {r1_type, TypeSet{T_STACK}}};
    const TypeRestrictions number_or_stack{{r0_type, TypeSet{T_NUM, T_STACK}}, {r1_type, TypeSet{T_STACK}}};

    // Implied: r1.stack_offset >= 2^65 + 200.
    const std::vector lower{r0.svalue >= 1100, r0.svalue - r1.stack_offset <= -(limit - 900)};
    require_not_subsumes(stack, {r1.stack_offset == limit + 100}, number_or_stack, lower);

    // Implied: r1.stack_offset <= 2^65 + 90.
    const std::vector upper{r0.svalue <= 300, r1.stack_offset - r0.svalue <= limit - 210};
    require_not_subsumes(stack, {r1.stack_offset <= limit + 200}, number_or_stack, upper);
    require_subsumes(stack, {r1.stack_offset <= limit + 90}, number_or_stack, upper);

    // Implied: r1.stack_offset - r2.stack_offset <= 2^65.
    const RegPack r2 = reg_pack(2);
    const std::vector relation{r0.svalue - r2.stack_offset <= limit - 1, r1.stack_offset - r0.svalue <= 1};
    require_not_subsumes(stack, {r1.stack_offset - r2.stack_offset <= limit + 1}, number_or_stack, relation);
    require_subsumes(stack, {r1.stack_offset - r2.stack_offset <= limit}, number_or_stack, relation);

    // A state that still holds the variable is below itself.
    require_subsumes(stack, lower, stack, lower);
    require_subsumes(stack, upper, stack, upper);
    require_subsumes(stack, relation, stack, relation);
}

TEST_CASE("Subsumption keeps what a chain of absent type-specific variables implies", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // The only path between the two offsets leads through both numbers. Setting one of them aside adds an edge that
    // setting the other one aside must use, whichever comes first.
    const Number limit = Number{1} << 65;
    const RegPack r2 = reg_pack(2);
    const RegPack r3 = reg_pack(3);
    const auto [first, second] = GENERATE_COPY(std::pair{r0.svalue, r1.svalue}, std::pair{r1.svalue, r0.svalue});
    CAPTURE(first, second);
    const TypeRestrictions stack{{r0_type, TypeSet{T_STACK}},
                                 {r1_type, TypeSet{T_STACK}},
                                 {Reg{2}, TypeSet{T_STACK}},
                                 {Reg{3}, TypeSet{T_STACK}}};
    const TypeRestrictions numbers_or_stack{{r0_type, TypeSet{T_NUM, T_STACK}},
                                            {r1_type, TypeSet{T_NUM, T_STACK}},
                                            {Reg{2}, TypeSet{T_STACK}},
                                            {Reg{3}, TypeSet{T_STACK}}};

    // Implied: r3.stack_offset - r2.stack_offset <= 2^66.
    const std::vector chain{first - r2.stack_offset <= limit - 1, second - first <= 2,
                            r3.stack_offset - second <= limit - 1};
    require_subsumes(stack, {r3.stack_offset - r2.stack_offset <= limit + limit}, numbers_or_stack, chain);
    require_not_subsumes(stack, {r3.stack_offset - r2.stack_offset <= limit + limit + 1}, numbers_or_stack, chain);
}

TEST_CASE("Subsumption pairs three-edge left checks with chained projection on the right", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // On the right, r3.stack_offset - r2.stack_offset <= 2^66 - 10 is implied only by a chain through two absent
    // fields (r0.svalue and r1.svalue), projected out in succession in either elimination order. On the left, the
    // intermediate bound edge through r4.stack_offset reaches >= 2^65 and is dropped by derived_weight(), so
    // subsumption succeeds only when the 3-edge checks in SplitDBM::is_subsumed_by() and right-side project_out()
    // work together.
    const Number limit = Number{1} << 65;
    const RegPack r2 = reg_pack(2);
    const RegPack r3 = reg_pack(3);
    const RegPack r4 = reg_pack(4);
    const auto [first, second] = GENERATE_COPY(std::pair{r0.svalue, r1.svalue}, std::pair{r1.svalue, r0.svalue});
    CAPTURE(first, second);
    const TypeRestrictions stack{{r0_type, TypeSet{T_STACK}},
                                 {r1_type, TypeSet{T_STACK}},
                                 {Reg{2}, TypeSet{T_STACK}},
                                 {Reg{3}, TypeSet{T_STACK}},
                                 {Reg{4}, TypeSet{T_STACK}}};
    const TypeRestrictions numbers_or_stack{{r0_type, TypeSet{T_NUM, T_STACK}},
                                            {r1_type, TypeSet{T_NUM, T_STACK}},
                                            {Reg{2}, TypeSet{T_STACK}},
                                            {Reg{3}, TypeSet{T_STACK}},
                                            {Reg{4}, TypeSet{T_STACK}}};

    // Each 2-hop sum is 2^65 + 10 >= 2^65 (dropped on construction); projecting both absent fields retains
    // r3.stack_offset - r2.stack_offset <= 2^66 - 10.
    const std::vector chain{first - r2.stack_offset <= limit - 20, second - first <= 30,
                            r3.stack_offset - second <= limit - 20};

    SECTION("dropped lower bound with negative upper bound") {
        // r2 -> r4 (limit - 1) and r4 -> 0 (limit - 1) drop r2 -> 0 at 2^66 - 2 >= 2^65.
        // With 0 -> r3 (-8), the 3-edge path r2 -> r4 -> 0 -> r3 has weight 2^66 - 10.
        require_subsumes(
            stack,
            {r4.stack_offset - r2.stack_offset <= limit - 1, r4.stack_offset >= -(limit - 1), r3.stack_offset <= -8},
            numbers_or_stack, chain);
        require_not_subsumes(
            stack,
            {r4.stack_offset - r2.stack_offset <= limit - 1, r4.stack_offset >= -(limit - 1), r3.stack_offset <= -7},
            numbers_or_stack, chain);
    }

    SECTION("dropped upper bound with negative lower bound") {
        // 0 -> r4 (limit - 1) and r4 -> r3 (limit - 1) drop 0 -> r3 at 2^66 - 2 >= 2^65.
        // With r2 -> 0 (-8), the 3-edge path r2 -> 0 -> r4 -> r3 has weight 2^66 - 10.
        require_subsumes(
            stack, {r3.stack_offset - r4.stack_offset <= limit - 1, r4.stack_offset <= limit - 1, r2.stack_offset >= 8},
            numbers_or_stack, chain);
        require_not_subsumes(
            stack, {r3.stack_offset - r4.stack_offset <= limit - 1, r4.stack_offset <= limit - 1, r2.stack_offset >= 7},
            numbers_or_stack, chain);
    }
}

TEST_CASE("Subsumption keeps what an absent type-specific variable implies after widening", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    const RegPack r2 = reg_pack(2);
    const TypeRestrictions stack{{r0_type, TypeSet{T_STACK}}};
    const TypeRestrictions number_or_stack{{r0_type, TypeSet{T_NUM, T_STACK}}};
    const auto state = [](const TypeRestrictions& types, const std::vector<LinearConstraint>& csts) {
        return EbpfDomain::from_constraints(types, csts);
    };

    // Widening leaves a zone unclosed with small weights too. After the join, r2.uvalue - r1.uvalue <= 20 follows from
    // the bounds and has no edge of its own. Widening drops the bound of r2.uvalue, and then only the path through
    // r0.svalue implies the relation.
    EbpfDomain joined = state(number_or_stack, {r1.uvalue == 0, r0.svalue == 5, r2.uvalue == 20});
    joined |= state(number_or_stack, {r1.uvalue == 10, r0.svalue >= 0, r0.svalue <= 10, r2.uvalue == 0});
    const EbpfDomain widened =
        joined.widen(state(number_or_stack, {r1.uvalue >= 0, r1.uvalue <= 10, r0.svalue >= 0, r0.svalue <= 10,
                                             r2.uvalue >= 0, r0.svalue - r1.uvalue <= 5, r2.uvalue - r0.svalue <= 15}));
    REQUIRE(state(stack, {r1.uvalue == 0, r2.uvalue == 20}) <= widened);
    REQUIRE_FALSE(state(stack, {r1.uvalue == 0, r2.uvalue == 25}) <= widened);
}

TEST_CASE("Edge case subsumption with bottom and mixed types", "[subsumption][lattice]") {
    using namespace dsl_syntax;
    // Bottom is subsumed by anything.
    require_subsumes({}, {r0.svalue > 0, r0.svalue < 0}, {{r0_type, TypeSet{T_NUM}}}, {});
    require_subsumes({}, {r0.svalue > 0, r0.svalue < 0}, {}, {});

    // Nothing (except bottom) is subsumed by bottom.
    require_not_subsumes({{r0_type, TypeSet{T_NUM}}}, {}, {}, {r0.svalue > 0, r0.svalue < 0});

    // A single, specific type should be subsumed by a wider type range.
    require_subsumes({{r0_type, TypeSet{T_SHARED}}}, {r0.shared_offset == 16},
                     {{r0_type, TypeSet{T_NUM, T_CTX, T_PACKET, T_STACK, T_SHARED}}}, {});

    // A wider type range is not subsumed by a single type, even if the offset is unconstrained.
    require_not_subsumes({{r0_type, TypeSet{T_NUM, T_CTX, T_PACKET, T_STACK, T_SHARED}}}, {},
                         {{r0_type, TypeSet{T_SHARED}}}, {});
}
