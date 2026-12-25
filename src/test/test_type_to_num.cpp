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

TEST_CASE("forget_kind_variables preserves the type", "[type_to_num]") {
    TypeToNumDomain dom;
    const RegPack pack = reg_pack(r0);

    dom.types.restrict_to(reg_type(r0), TypeSet{T_NUM, T_STACK});
    dom.values.assign(pack.uvalue, 512);
    dom.values.assign(pack.svalue, 512);
    dom.values.assign(pack.stack_offset, 512);

    dom.forget_kind_variables(reg_type(r0));

    REQUIRE(dom.enumerate_types(r0) == std::vector{T_NUM, T_STACK});
    REQUIRE(dom.values.eval_interval(pack.uvalue).is_top());
    REQUIRE(dom.values.eval_interval(pack.svalue).is_top());
    REQUIRE(dom.values.eval_interval(pack.stack_offset).is_top());
}

TEST_CASE("forget_kind_variables handles stack frame type variables", "[type_to_num]") {
    TypeToNumDomain dom;
    const std::string prefix = "saved";
    const Variable frame_type = variable_registry.stack_frame_var(DataKind::types, r0.v, prefix);
    const Variable frame_uvalue = variable_registry.stack_frame_var(DataKind::uvalues, r0.v, prefix);
    const Variable frame_svalue = variable_registry.stack_frame_var(DataKind::svalues, r0.v, prefix);
    const Variable frame_stack_offset = variable_registry.stack_frame_var(DataKind::stack_offsets, r0.v, prefix);

    dom.assign_type(frame_type, LinearExpression{T_STACK});
    dom.values.assign(frame_uvalue, 512);
    dom.values.assign(frame_svalue, 512);
    dom.values.assign(frame_stack_offset, 512);

    dom.forget_kind_variables(frame_type);

    REQUIRE(dom.types.entail_type(frame_type, T_STACK));
    REQUIRE(dom.values.eval_interval(frame_uvalue).is_top());
    REQUIRE(dom.values.eval_interval(frame_svalue).is_top());
    REQUIRE(dom.values.eval_interval(frame_stack_offset).is_top());
}

TEST_CASE("TypeToNumDomain register assignment clears stale destination kind values", "[type_to_num]") {
    using namespace dsl_syntax;

    TypeToNumDomain dom;
    const RegPack dst = reg_pack(r0);
    const RegPack src = reg_pack(r1);

    dom.assign_type(r0, T_NUM);
    dom.values.assign(dst.svalue, 7);
    dom.values.assign(dst.uvalue, 7);

    dom.assign_type(r1, T_SHARED);
    dom.values.assign(src.shared_offset, 4);
    dom.values.assign(src.shared_region_size, 16);

    dom.assign(r0, r1);

    REQUIRE(dom.get_type(r0) == T_SHARED);
    REQUIRE(dom.values.eval_interval(dst.uvalue).is_top());
    REQUIRE(dom.values.eval_interval(dst.shared_offset) == Interval{4});
    REQUIRE(dom.values.entail(eq(dst.shared_region_size, src.shared_region_size)));
    REQUIRE(dom.values.entail(dst.shared_region_size >= 16));
    REQUIRE(dom.values.eval_interval(dst.svalue).is_top());
}

TEST_CASE("TypeToNumDomain meet keeps only the interval of a kind value of a type alternative", "[type_to_num]") {
    using namespace dsl_syntax;

    const RegPack alt = reg_pack(r0);
    const RegPack num = reg_pack(r1);

    // r0.svalue describes r0 only where it is a number, so both operands contain "r0 is a ctx pointer, r1 is -4096":
    // the first with r0.svalue=0, the second with r0.svalue=4104.
    TypeToNumDomain related;
    related.types.restrict_to(reg_type(r0), TypeSet{T_NUM, T_CTX});
    related.assign_type(r1, T_NUM);
    related.values.set(num.svalue, Interval{-4096, 8});
    related.values.assign(alt.svalue, num.svalue + 4096);

    TypeToNumDomain constant;
    constant.types.restrict_to(reg_type(r0), TypeSet{T_NUM, T_CTX});
    constant.assign_type(r1, T_NUM);
    constant.values.set(num.svalue, Interval{-4096, 8});
    constant.values.assign(alt.svalue, 4104);

    for (const TypeToNumDomain& res : {related & constant, constant & related}) {
        REQUIRE(res.values.eval_interval(alt.svalue) == Interval{4104});
        REQUIRE(res.values.eval_interval(num.svalue) == Interval{-4096, 8});
    }

    // Disjoint intervals rule out the number alternative, not the ctx pointer.
    constant.values.assign(alt.svalue, 4105);
    for (const TypeToNumDomain& res : {related & constant, constant & related}) {
        REQUIRE_FALSE(res.is_bottom());
        REQUIRE(res.values.eval_interval(num.svalue) == Interval{-4096, 8});
    }

    // Once the type is certain, the variable means the same in both operands.
    constant.values.assign(alt.svalue, 4104);
    related.assign_type(r0, T_NUM);
    for (const TypeToNumDomain& res : {related & constant, constant & related}) {
        REQUIRE(res.get_type(r0) == T_NUM);
        REQUIRE(res.values.eval_interval(num.svalue) == Interval{8});
    }
}

TEST_CASE("TypeToNumDomain meet drops kind values of a type the type meet rules out", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    // The number alternative of the first operand is dead in the second: its stale svalue must not refute the meet.
    TypeToNumDomain left;
    left.types.restrict_to(reg_type(r0), TypeSet{T_NUM, T_CTX});
    left.values.assign(pack.ctx_offset, 0);
    left.values.assign(pack.svalue, 0);

    TypeToNumDomain right;
    right.assign_type(r0, T_CTX);
    right.values.assign(pack.ctx_offset, 0);
    right.values.assign(pack.svalue, 1);

    for (const TypeToNumDomain& res : {left & right, right & left}) {
        REQUIRE_FALSE(res.is_bottom());
        REQUIRE(res.get_type(r0) == T_CTX);
        REQUIRE(res.values.eval_interval(pack.ctx_offset) == Interval{0});
        REQUIRE(res.values.eval_interval(pack.svalue).is_top());
    }
}

TEST_CASE("TypeToNumDomain self assignment keeps kind values", "[type_to_num]") {
    TypeToNumDomain dom;
    const RegPack pack = reg_pack(r0);

    dom.assign_type(r0, T_NUM);
    dom.values.assign(pack.svalue, -3);
    dom.values.assign(pack.uvalue, 7);

    dom.assign(r0, r0);

    REQUIRE(dom.get_type(r0) == T_NUM);
    REQUIRE(dom.values.eval_interval(pack.svalue) == Interval{-3});
    REQUIRE(dom.values.eval_interval(pack.uvalue) == Interval{7});
}

// r0 is either the number 0 or a pointer to the start of the context.
static TypeToNumDomain zero_or_ctx() {
    TypeToNumDomain dom;
    dom.types.restrict_to(reg_type(r0), TypeSet{T_NUM, T_CTX});
    dom.values.assign(reg_pack(r0).svalue, 0);
    dom.values.assign(reg_pack(r0).ctx_offset, 0);
    return dom;
}

TEST_CASE("TypeToNumDomain narrow forgets kind values of removed types", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    TypeToNumDomain ctx;
    ctx.assign_type(r0, T_CTX);
    ctx.values.assign(pack.ctx_offset, 0);

    const TypeToNumDomain res = zero_or_ctx().narrow(ctx);

    REQUIRE(res.get_type(r0) == T_CTX);
    REQUIRE(res.values.eval_interval(pack.ctx_offset) == Interval{0});
    REQUIRE(res.values.eval_interval(pack.svalue).is_top());
}

TEST_CASE("TypeToNumDomain meet forgets kind values of removed types", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    TypeToNumDomain ctx;
    ctx.assign_type(r0, T_CTX);
    ctx.values.assign(pack.ctx_offset, 0);

    for (const TypeToNumDomain& res : {zero_or_ctx() & ctx, ctx & zero_or_ctx()}) {
        REQUIRE(res.get_type(r0) == T_CTX);
        REQUIRE(res.values.eval_interval(pack.ctx_offset) == Interval{0});
        REQUIRE(res.values.eval_interval(pack.svalue).is_top());
    }
}

TEST_CASE("TypeToNumDomain meet ignores conflicts on kind values of removed types", "[type_to_num]") {
    const RegPack pack = reg_pack(r0);

    // svalue=0 describes the number alternative only, so it does not contradict what is known about the pointer.
    TypeToNumDomain ctx;
    ctx.assign_type(r0, T_CTX);
    ctx.values.assign(pack.ctx_offset, 0);
    ctx.values.assign(pack.svalue, 4096);

    for (const TypeToNumDomain& res : {zero_or_ctx() & ctx, ctx & zero_or_ctx()}) {
        REQUIRE_FALSE(res.is_bottom());
        REQUIRE(res.get_type(r0) == T_CTX);
        REQUIRE(res.values.eval_interval(pack.ctx_offset) == Interval{0});
    }
}

TEST_CASE("TypeToNumDomain join_over_types forgets kind values of all registers sharing the type", "[type_to_num]") {
    const RegPack pack = reg_pack(r1);

    TypeToNumDomain dom = zero_or_ctx();
    dom.assign(r1, r0);
    REQUIRE(dom.same_type(r0, r1));

    const TypeToNumDomain res = dom.join_over_types(r0, [&](TypeToNumDomain& state, const TypeEncoding type) {
        REQUIRE(state.get_type(r1) == type);
        REQUIRE(state.values.eval_interval(pack.svalue).is_top() == (type != T_NUM));
        REQUIRE(state.values.eval_interval(pack.ctx_offset).is_top() == (type != T_CTX));
        if (type == T_NUM) {
            state.set_to_bottom();
        }
    });

    REQUIRE(res.get_type(r1) == T_CTX);
    REQUIRE(res.values.eval_interval(pack.ctx_offset) == Interval{0});
    REQUIRE(res.values.eval_interval(pack.svalue).is_top());
}

// The result of a map lookup in `reg`: null, or a pointer to the start of an 8-byte value.
static void assign_lookup_result(TypeToNumDomain& dom, const Reg& reg) {
    dom.assign_pointer(reg, T_SHARED, true);
    dom.values.assign(reg_pack(reg).shared_offset, 0);
    dom.values.assign(reg_pack(reg).shared_region_size, 8);
}

TEST_CASE("A pointer that may be null is the number 0 or a pointer", "[type_to_num][null]") {
    using namespace dsl_syntax;
    TypeToNumDomain dom;
    // Whatever the register held before says nothing about the pointer.
    dom.assign_type(r0, T_NUM);
    dom.values.assign(reg_pack(r0).svalue, 7);
    dom.values.assign(reg_pack(r0).uvalue, 7);

    assign_lookup_result(dom, r0);
    CHECK(dom.enumerate_types(r0) == std::vector{T_NUM, T_SHARED});
    CHECK(dom.values.eval_interval(reg_pack(r0).svalue) == Interval{0});
    CHECK(dom.values.eval_interval(reg_pack(r0).uvalue) == Interval{0});
    CHECK(dom.is_nullable_pointer(r0));

    // The numeric domain says nothing of a pointer that is not null.
    dom.assign_pointer(r0, T_SHARED);
    CHECK(dom.get_type(r0) == T_SHARED);
    CHECK(dom.values.eval_interval(reg_pack(r0).svalue).is_top());
    CHECK(dom.values.eval_interval(reg_pack(r0).uvalue).is_top());
    CHECK_FALSE(dom.is_nullable_pointer(r0));

    // Neither the number 0 nor a register that may be another number is a nullable pointer.
    dom.assign_type(r0, T_NUM);
    dom.values.assign(reg_pack(r0).svalue, 0);
    CHECK_FALSE(dom.is_nullable_pointer(r0));
    assign_lookup_result(dom, r0);
    dom.values.set(reg_pack(r0).svalue, Interval{0, 1});
    CHECK_FALSE(dom.is_nullable_pointer(r0));
}

TEST_CASE("Nullable pointers share a null check only if one is a copy of the other", "[type_to_num][null]") {
    TypeToNumDomain dom;
    assign_lookup_result(dom, r0);
    dom.assign(r1, r0);
    dom.remove_type(reg_type(r0), T_NUM);
    CHECK(dom.get_type(r1) == T_SHARED);

    // Two lookups have the same possible types, but one may fail where the other succeeds.
    assign_lookup_result(dom, r0);
    assign_lookup_result(dom, r1);
    dom.remove_type(reg_type(r0), T_NUM);
    CHECK(dom.get_type(r0) == T_SHARED);
    CHECK(dom.is_nullable_pointer(r1));
}

TEST_CASE("Zero joined or widened with a pointer is a null pointer", "[type_to_num][null]") {
    TypeToNumDomain pointer;
    pointer.assign_pointer(r0, T_SHARED);
    pointer.values.assign(reg_pack(r0).shared_offset, 0);

    TypeToNumDomain zero;
    zero.assign_type(r0, T_NUM);
    zero.values.assign(reg_pack(r0).svalue, 0);
    zero.values.assign(reg_pack(r0).uvalue, 0);

    TypeToNumDomain joined = pointer;
    joined |= zero;
    TypeToNumDomain joined_other_way = zero;
    joined_other_way |= pointer;
    // Widening by a type that is new to the register starts from its value, as from Bottom.
    for (const TypeToNumDomain& res : {joined, joined_other_way, pointer.widen(joined), zero.widen(joined)}) {
        CHECK(res.is_nullable_pointer(r0));
        CHECK(res.values.eval_interval(reg_pack(r0).shared_offset) == Interval{0});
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
    one.values.assign(reg_pack(r0).svalue, 1);
    one.values.assign(reg_pack(r0).uvalue, 1);
    const TypeToNumDomain widened = pointer.widen(joined).widen(one);
    CHECK_FALSE(widened.is_nullable_pointer(r0));
    CHECK(one <= widened);
    CHECK(widened.widen(one) <= widened);
}
