// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <catch2/catch_all.hpp>

#include <string>
#include <vector>

#include "arith/dsl_syntax.hpp"
#include "crab/type_to_num.hpp"

using namespace prevail;

static constexpr Reg r0{0};
static constexpr Reg r1{1};

TEST_CASE("TypeToNumDomain register assignment clears stale destination kind values", "[type_to_num]") {
    using namespace dsl_syntax;

    TypeToNumDomain dom;
    const RegPack dst = reg_pack(r0);
    const RegPack src = reg_pack(r1);

    dom.assign_number(r0);
    dom.assign(dst.svalue, 7);

    dom.assign_pointer(r1, T_SHARED);
    dom.assign(src.shared_offset, 4);
    dom.assign(src.shared_region_size, 16);

    dom.assign(r0, r1);

    REQUIRE(dom.get_type(r0) == T_SHARED);
    REQUIRE(dom.eval_interval(dst.uvalue) == Interval::unsigned_int(64));
    REQUIRE(dom.eval_interval(dst.shared_offset) == Interval{4});
    REQUIRE(dom.entail(eq(dst.shared_region_size, src.shared_region_size)));
    REQUIRE(dom.entail(dst.shared_region_size >= 16));
    REQUIRE(dom.eval_interval(dst.svalue).is_top());
}

TEST_CASE("TypeToNumDomain meet keeps only the interval of a kind value of a type alternative", "[type_to_num]") {
    using namespace dsl_syntax;

    const RegPack alt = reg_pack(r0);
    const RegPack num = reg_pack(r1);

    // r0.svalue describes r0 only where it is a number, so both operands contain "r0 is a ctx pointer, r1 is -4096":
    // the first with r0.svalue=0, the second with r0.svalue=4104.
    TypeToNumDomain related;
    related.restrict_to(r0, TypeSet{T_NUM, T_CTX});
    related.assign_number(r1);
    related.set(num.svalue, Interval{-4096, 8});
    related.assign(alt.svalue, num.svalue + 4096);

    TypeToNumDomain constant;
    constant.restrict_to(r0, TypeSet{T_NUM, T_CTX});
    constant.assign_number(r1);
    constant.set(num.svalue, Interval{-4096, 8});
    constant.assign(alt.svalue, 4104);

    for (const TypeToNumDomain& res : {related & constant, constant & related}) {
        REQUIRE(res.eval_interval(alt.svalue) == Interval{4104});
        REQUIRE(res.eval_interval(num.svalue) == Interval{-4096, 8});
    }

    // Disjoint intervals rule out the number alternative, not the ctx pointer.
    constant.assign(alt.svalue, 4105);
    for (const TypeToNumDomain& res : {related & constant, constant & related}) {
        REQUIRE_FALSE(res.is_bottom());
        REQUIRE(res.eval_interval(num.svalue) == Interval{-4096, 8});
    }

    // Once the type is certain, the variable means the same in both operands.
    constant.assign(alt.svalue, 4104);
    related.restrict_to(r0, TS_NUM);
    for (const TypeToNumDomain& res : {related & constant, constant & related}) {
        REQUIRE(res.get_type(r0) == T_NUM);
        REQUIRE(res.eval_interval(num.svalue) == Interval{8});
    }
}

TEST_CASE("TypeToNumDomain meet drops kind values of a type the type meet rules out", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    using namespace dsl_syntax;

    // The number alternative of the first operand is dead in the second: its stale svalue must not refute the meet.
    TypeToNumDomain left;
    left.restrict_to(r0, TypeSet{T_NUM, T_CTX});
    left.assign(pack.ctx_offset, 0);
    left.assign(pack.svalue, 0);

    TypeToNumDomain right;
    right.assign_pointer(r0, T_CTX);
    right.assign(pack.ctx_offset, 0);
    right.add_unguarded(pack.svalue == 1);

    for (const TypeToNumDomain& res : {left & right, right & left}) {
        REQUIRE_FALSE(res.is_bottom());
        REQUIRE(res.get_type(r0) == T_CTX);
        REQUIRE(res.eval_interval(pack.ctx_offset) == Interval{0});
        REQUIRE(res.eval_interval(pack.svalue).is_top());
    }
}

TEST_CASE("TypeToNumDomain self assignment keeps kind values", "[type_to_num]") {
    TypeToNumDomain dom;
    const RegPack pack = reg_pack(r0);

    dom.assign_number(r0);
    dom.assign(pack.svalue, -3);

    dom.assign(r0, r0);

    REQUIRE(dom.get_type(r0) == T_NUM);
    REQUIRE(dom.eval_interval(pack.svalue) == Interval{-3});
    REQUIRE(dom.eval_interval(pack.uvalue) == Interval{Number::max_uint(64) - 2});
}

// r0 is either the number 0 or a pointer to the start of the context.
static TypeToNumDomain zero_or_ctx() {
    TypeToNumDomain dom;
    dom.restrict_to(r0, TypeSet{T_NUM, T_CTX});
    dom.assign(reg_pack(r0).svalue, 0);
    dom.assign(reg_pack(r0).ctx_offset, 0);
    return dom;
}

TEST_CASE("TypeToNumDomain narrow forgets kind values of removed types", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    TypeToNumDomain ctx;
    ctx.assign_pointer(r0, T_CTX);
    ctx.assign(pack.ctx_offset, 0);

    const TypeToNumDomain res = zero_or_ctx().narrow(ctx);

    REQUIRE(res.get_type(r0) == T_CTX);
    REQUIRE(res.eval_interval(pack.ctx_offset) == Interval{0});
    REQUIRE(res.eval_interval(pack.svalue).is_top());
}

TEST_CASE("TypeToNumDomain meet forgets kind values of removed types", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    TypeToNumDomain ctx;
    ctx.assign_pointer(r0, T_CTX);
    ctx.assign(pack.ctx_offset, 0);

    for (const TypeToNumDomain& res : {zero_or_ctx() & ctx, ctx & zero_or_ctx()}) {
        REQUIRE(res.get_type(r0) == T_CTX);
        REQUIRE(res.eval_interval(pack.ctx_offset) == Interval{0});
        REQUIRE(res.eval_interval(pack.svalue).is_top());
    }
}

TEST_CASE("TypeToNumDomain meet ignores conflicts on kind values of removed types", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    using namespace dsl_syntax;

    // svalue=0 describes the number alternative only, so it does not contradict what is known about the pointer.
    TypeToNumDomain ctx;
    ctx.assign_pointer(r0, T_CTX);
    ctx.assign(pack.ctx_offset, 0);
    ctx.add_unguarded(pack.svalue == 4096);

    for (const TypeToNumDomain& res : {zero_or_ctx() & ctx, ctx & zero_or_ctx()}) {
        REQUIRE_FALSE(res.is_bottom());
        REQUIRE(res.get_type(r0) == T_CTX);
        REQUIRE(res.eval_interval(pack.ctx_offset) == Interval{0});
    }
}

TEST_CASE("split_by_type decides the type of every copy and forgets the fields of the others", "[type_to_num]") {
    const RegPack pack = reg_pack(r1);

    TypeToNumDomain dom = zero_or_ctx();
    dom.assign(r1, r0);
    REQUIRE(dom.same_type(r0, r1));

    split_by_type(dom, r0, [&](TypeToNumDomain& state, const TypeEncoding type) {
        REQUIRE(state.get_type(r1) == type);
        REQUIRE(state.eval_interval(pack.svalue).is_top() == (type != T_NUM));
        REQUIRE(state.eval_interval(pack.ctx_offset).is_top() == (type != T_CTX));
        if (type == T_NUM) {
            state.set_to_bottom();
        }
    });

    REQUIRE(dom.get_type(r1) == T_CTX);
    REQUIRE(dom.eval_interval(pack.ctx_offset) == Interval{0});
    REQUIRE(dom.eval_interval(pack.svalue).is_top());
}

TEST_CASE("split_by_type of an uninitialized location has one part of no type", "[type_to_num]") {
    TypeToNumDomain dom;
    dom.assign_number(r1);
    std::vector<TypeEncoding> seen;
    split_by_type(dom, r0, [&](TypeToNumDomain&, const TypeEncoding type) { seen.push_back(type); });
    REQUIRE(seen == std::vector{T_UNINIT});
    REQUIRE(dom.get_type(r1) == T_NUM);
}

TEST_CASE("A field of a ruled out type does not come back with the type", "[type_to_num]") {
    const RegPack pack = reg_pack(r1);
    TypeToNumDomain dom = zero_or_ctx();
    dom.assign(r1, r0);
    dom.restrict_to(r0, TypeSet{T_CTX});
    REQUIRE(dom.eval_interval(pack.svalue).is_top());

    // r1 is a number in some states again, but not the number 0 that it was in the states that were ruled out.
    TypeToNumDomain number;
    number.assign_number(r1);
    number.set(pack.svalue, Interval{5, 6});
    dom |= number;
    REQUIRE(dom.iterate_types(r1) == std::vector{T_NUM, T_CTX});
    REQUIRE(dom.eval_interval(pack.svalue) == Interval{5, 6});
}

TEST_CASE("A number that is not zero is so beside a pointer", "[type_to_num][null]") {
    using namespace dsl_syntax;
    TypeToNumDomain number;
    number.assign_number(r0);
    number.assume_comparison(Condition::Op::NE, true, r0, int64_t{0});
    TypeToNumDomain pointer;
    pointer.assign_pointer(r0, T_CTX);
    pointer.assign(reg_pack(r0).ctx_offset, 0);

    TypeToNumDomain joined = number;
    joined |= pointer;
    TypeToNumDomain joined_other_way = pointer;
    joined_other_way |= number;
    TypeToNumDomain ordinary = number;
    ordinary.assign_number(r0);
    ordinary |= pointer;
    for (const TypeToNumDomain& res :
         {joined, joined_other_way, pointer.widen(joined), joined & ordinary, ordinary & joined, joined & joined}) {
        CHECK(res.iterate_types(r0) == std::vector{T_NUM, T_CTX});
        CHECK(res.eval_interval(reg_pack(r0).uvalue).lb() == Number{1});
        CHECK(res.eval_interval(reg_pack(r0).ctx_offset) == Interval{0});
        CHECK(number <= res);
        CHECK(pointer <= res);
    }
}

TEST_CASE("A field of a type that its location cannot have is not assigned", "[type_to_num]") {
    TypeToNumDomain dom;
    dom.assign_pointer(r0, T_CTX);
    dom.assign(reg_pack(r0).svalue, 7);
    dom.set(reg_pack(r0).uvalue, Interval{7});
    REQUIRE(dom.eval_interval(reg_pack(r0).svalue).is_top());
    REQUIRE(dom.eval_interval(reg_pack(r0).uvalue) == Interval::unsigned_int(64));
}

TEST_CASE("assume does not relate what always has a meaning through what may have none", "[type_to_num]") {
    using namespace dsl_syntax;
    constexpr Reg r2{2};
    const Variable x = reg_pack(r0).svalue;
    const Variable low = reg_pack(r1).svalue;
    const Variable high = reg_pack(r2).svalue;
    const LinearConstraint crossed = high - low <= -1;

    TypeToNumDomain dom = zero_or_ctx();
    dom.set(x, Interval{0, 100});
    for (const Reg& number : {r1, r2}) {
        dom.assign_number(number);
        dom.set(reg_pack(number).svalue, Interval{0, 100});
    }

    // Where r0 is the context, nothing is assumed: r1=9 and r2=1 remains possible.
    TypeToNumDomain guarded = dom;
    guarded.assume(low - x <= 0);
    guarded.assume(x - high <= 0);
    REQUIRE(guarded.intersect(crossed));
    REQUIRE(guarded.iterate_types(r0) == std::vector{T_NUM, T_CTX});

    // Added without regard to the guard, the two constraints refute that state.
    TypeToNumDomain unguarded = dom;
    unguarded.add_unguarded(low - x <= 0);
    unguarded.add_unguarded(x - high <= 0);
    REQUIRE_FALSE(unguarded.intersect(crossed));

    // Where r0 is a number, both say the same.
    guarded.restrict_to(r0, TS_NUM);
    guarded.assume(low - x <= 0);
    guarded.assume(x - high <= 0);
    REQUIRE_FALSE(guarded.intersect(crossed));
}

TEST_CASE("assume rules out an alternative that it contradicts, and not the state", "[type_to_num]") {
    using namespace dsl_syntax;
    TypeToNumDomain dom = zero_or_ctx();
    dom.assume(reg_pack(r0).svalue >= 1);
    REQUIRE_FALSE(dom.is_bottom());
    REQUIRE(dom.get_type(r0) == T_CTX);

    // A constraint on a type that is not there says nothing.
    dom.assume(reg_pack(r0).svalue >= 1);
    REQUIRE(dom.get_type(r0) == T_CTX);
    REQUIRE(dom.eval_interval(reg_pack(r0).svalue).is_top());

    dom.assume(reg_pack(r0).ctx_offset >= 1);
    REQUIRE(dom.is_bottom());
}

TEST_CASE("A constraint is entailed as it is exactly if it is where its variables have a meaning", "[type_to_num]") {
    using namespace dsl_syntax;
    const TypeToNumDomain dom = zero_or_ctx();
    TypeToNumDomain number = dom;
    number.restrict_to(r0, TS_NUM);
    for (const LinearConstraint& cst : {reg_pack(r0).svalue <= 0, reg_pack(r0).svalue >= 1, reg_pack(r0).svalue <= 5}) {
        REQUIRE(dom.entail(cst) == number.entail(cst));
        REQUIRE(dom.intersect(cst) == number.intersect(cst));
    }
}

TEST_CASE("A field gets the value of an expression only if it has one wherever the field does", "[type_to_num]") {
    using namespace dsl_syntax;
    constexpr Reg r2{2};
    TypeToNumDomain dom = zero_or_ctx();
    dom.assign(r1, r0);
    dom.assign_number(r2);

    // r0.svalue is no value of r2 where r0 is the context: r2=1 is possible there.
    dom.assign(reg_pack(r2).svalue, reg_pack(r0).svalue);
    REQUIRE(dom.eval_interval(reg_pack(r2).svalue).is_top());

    // r1 is a copy of r0, so one is a number where the other is.
    dom.assign(reg_pack(r1).svalue, reg_pack(r0).svalue + 1);
    REQUIRE(dom.eval_interval(reg_pack(r1).svalue) == Interval{1});
}

// The result of a map lookup in `reg`: null, or a pointer to the start of an 8-byte value.
static void assign_lookup_result(TypeToNumDomain& dom, const Reg& reg) {
    dom.assign_pointer(reg, T_SHARED, true);
    dom.assign(reg_pack(reg).shared_offset, 0);
    dom.assign(reg_pack(reg).shared_region_size, 8);
}

TEST_CASE("A pointer that may be null is the number 0 or a pointer", "[type_to_num][null]") {
    using namespace dsl_syntax;
    TypeToNumDomain dom;
    // Whatever the register held before says nothing about the pointer.
    dom.assign_number(r0);
    dom.assign(reg_pack(r0).svalue, 7);

    assign_lookup_result(dom, r0);
    CHECK(dom.iterate_types(r0) == std::vector{T_NUM, T_SHARED});
    CHECK(dom.eval_interval(reg_pack(r0).svalue) == Interval{0});
    CHECK(dom.eval_interval(reg_pack(r0).uvalue) == Interval{0});
    CHECK(dom.is_nullable_pointer(r0));

    // The numeric domain says nothing of a pointer that is not null.
    dom.assign_pointer(r0, T_SHARED);
    CHECK(dom.get_type(r0) == T_SHARED);
    CHECK(dom.eval_interval(reg_pack(r0).svalue).is_top());
    CHECK(dom.eval_interval(reg_pack(r0).uvalue) == Interval::unsigned_int(64));
    CHECK_FALSE(dom.is_nullable_pointer(r0));

    // Neither the number 0 nor a register that may be another number is a nullable pointer.
    dom.assign_number(r0);
    dom.assign(reg_pack(r0).svalue, 0);
    CHECK_FALSE(dom.is_nullable_pointer(r0));
    assign_lookup_result(dom, r0);
    dom.set(reg_pack(r0).svalue, Interval{0, 1});
    CHECK_FALSE(dom.is_nullable_pointer(r0));
}

TEST_CASE("Nullable pointers share a null check only if one is a copy of the other", "[type_to_num][null]") {
    TypeToNumDomain dom;
    assign_lookup_result(dom, r0);
    dom.assign(r1, r0);
    dom.restrict_to(r0, ~TS_NUM);
    CHECK(dom.get_type(r1) == T_SHARED);

    // Two lookups have the same possible types, but one may fail where the other succeeds.
    assign_lookup_result(dom, r0);
    assign_lookup_result(dom, r1);
    dom.restrict_to(r0, ~TS_NUM);
    CHECK(dom.get_type(r0) == T_SHARED);
    CHECK(dom.is_nullable_pointer(r1));
}

TEST_CASE("Zero joined or widened with a pointer is a null pointer", "[type_to_num][null]") {
    TypeToNumDomain pointer;
    pointer.assign_pointer(r0, T_SHARED);
    pointer.assign(reg_pack(r0).shared_offset, 0);

    TypeToNumDomain zero;
    zero.assign_number(r0);
    zero.assign(reg_pack(r0).svalue, 0);

    TypeToNumDomain joined = pointer;
    joined |= zero;
    TypeToNumDomain joined_other_way = zero;
    joined_other_way |= pointer;
    // Widening by a type that is new to the register starts from its value, as from Bottom.
    for (const TypeToNumDomain& res : {joined, joined_other_way, pointer.widen(joined), zero.widen(joined)}) {
        CHECK(res.is_nullable_pointer(r0));
        CHECK(res.eval_interval(reg_pack(r0).shared_offset) == Interval{0});
        CHECK(pointer <= res);
        CHECK(zero <= res);
        CHECK_FALSE(res <= pointer);
        CHECK_FALSE(res <= zero);
    }

    // A type that the next iterate lacks is not treated so, which could keep the sequence from converging (#960).
    // The result is an upper bound all the same.
    for (const TypeToNumDomain& res : {pointer.widen(zero), zero.widen(pointer)}) {
        CHECK(pointer <= res);
        CHECK(zero <= res);
    }

    // A type that the register had already is widened as usual.
    TypeToNumDomain one = zero;
    one.assign(reg_pack(r0).svalue, 1);
    const TypeToNumDomain widened = pointer.widen(joined).widen(one);
    CHECK_FALSE(widened.is_nullable_pointer(r0));
    CHECK(one <= widened);
    CHECK(widened.widen(one) <= widened);
}
