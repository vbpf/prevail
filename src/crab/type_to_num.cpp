// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <cassert>
#include <ranges>

#include "arith/dsl_syntax.hpp"
#include "arith/variable.hpp"
#include "crab/interval.hpp"
#include "crab/type_domain.hpp"
#include "crab/type_to_num.hpp"
#include "crab/var_registry.hpp"

namespace prevail {

bool TypeToNumDomain::operator<=(const TypeToNumDomain& other) const {
    if (is_bottom()) {
        return true;
    }
    if (other.is_bottom()) {
        return false;
    }
    // First, check the type domain.
    // For example, if r1 in `this` has type {stack} and r1 in `other` has type {stack, packet},
    // then `this` is less than or equal to `other`.
    if (!(types <= other.types)) {
        return false;
    }
    // Then, check the numeric domain with consideration of type-specific variables.
    TypeToNumDomain tmp{other.types, other.values};
    for (const Variable& v : this->get_nonexistent_kind_variables()) {
        tmp.values.havoc(v);
    }
    return values <= tmp.values;
}

void TypeToNumDomain::join_selective(const TypeToNumDomain& right) {
    if (is_bottom()) {
        *this = right;
        return;
    }
    if (right.is_bottom()) {
        return;
    }
    const auto only_right = intervals_of_types_absent_here(right);
    const auto only_left = right.intervals_of_types_absent_here(*this);
    this->values |= right.values;
    for (const auto* only_one_side : {&only_left, &only_right}) {
        for (const auto& [variable, interval] : *only_one_side) {
            values.set(variable, interval);
        }
    }
}

void TypeToNumDomain::operator|=(const TypeToNumDomain& other) {
    if (is_bottom()) {
        *this = other;
        // No return: the zone in `other` may not be fully closed. Falling through
        // to join_selective triggers zone self-join, whose closure step tightens
        // difference constraints (e.g. r2.uvalue-r1.uvalue<=-2 vs <=-1).
    }
    if (other.is_bottom()) {
        return;
    }
    this->join_selective(other);
    this->types |= other.types;
}

void TypeToNumDomain::operator|=(TypeToNumDomain&& other) {
    if (is_bottom()) {
        *this = other;
    }
    if (other.is_bottom()) {
        return;
    }
    this->join_selective(other);
    this->types |= std::move(other.types);
}

TypeToNumDomain TypeToNumDomain::operator&(const TypeToNumDomain& other) const {
    return *this & TypeToNumDomain{other};
}

TypeToNumDomain TypeToNumDomain::operator&(TypeToNumDomain&& other) const {
    if (auto type_inv = types.meet(other.types)) {
        TypeToNumDomain res{std::move(*type_inv), values};
        // A kind variable whose type did not survive the meet is meaningless in the result: whatever either
        // operand says about it describes an alternative that no longer exists. Forget it on both sides before
        // the numeric meet, so that it can neither drive the meet to bottom nor be read as a fact about a type
        // that remains.
        for (const Variable& v : res.get_nonexistent_kind_variables()) {
            res.values.havoc(v);
            other.values.havoc(v);
        }
        // A kind variable of a type that is one of several alternatives is free in the states of the other
        // alternatives, so the operands may hold it at different values there, each related to variables that
        // are always meaningful; conjoining those relations would refute states that both operands contain.
        // Keep only the intersection of its intervals, as join does: an interval alone cannot constrain another
        // variable, and an empty intersection rules out the alternative, not the state.
        std::vector<std::tuple<Variable, Interval>> alternative_intervals;
        for (const Variable type_var : res.types.variables()) {
            for (const auto& [type, kinds] : type_to_kinds) {
                if (res.types.entail_type(type_var, type) || !res.types.may_have_type(type_var, type)) {
                    continue;
                }
                for (const DataKind kind : kinds) {
                    const Variable var = variable_registry.kind_var(kind, type_var);
                    const Interval interval = res.values.eval_interval(var) & other.values.eval_interval(var);
                    if (!interval.is_bottom() && !interval.is_top()) {
                        alternative_intervals.emplace_back(var, interval);
                    }
                    res.values.havoc(var);
                    other.values.havoc(var);
                }
            }
        }
        res.values = res.values & std::move(other.values);
        for (const auto& [var, interval] : alternative_intervals) {
            res.values.set(var, interval);
        }
        return res;
    }
    return {TypeDomain::top(), NumAbsDomain::bottom()};
}

std::vector<Variable> TypeToNumDomain::get_nonexistent_kind_variables() const {
    std::vector<Variable> res;
    for (const Variable v : types.variables()) {
        for (const auto& [type, kinds] : type_to_kinds) {
            if (types.may_have_type(v, type)) {
                continue;
            }
            for (const auto kind : kinds) {
                Variable type_offset = variable_registry.kind_var(kind, v);
                res.push_back(type_offset);
            }
        }
    }
    return res;
}

std::vector<std::pair<Variable, Interval>>
TypeToNumDomain::intervals_of_types_absent_here(const TypeToNumDomain& other) const {
    std::vector<std::pair<Variable, Interval>> result;
    // A location that is not tracked here may have any type here, so none is absent.
    for (const Variable type_var : types.variables()) {
        for (const auto& [type, kinds] : type_to_kinds) {
            if (types.may_have_type(type_var, type) || !other.types.may_have_type(type_var, type)) {
                continue;
            }
            for (const DataKind kind : kinds) {
                const Variable var = variable_registry.kind_var(kind, type_var);
                const Interval value = other.values.eval_interval(var);
                if (!value.is_top()) {
                    result.emplace_back(var, value);
                }
            }
        }
    }
    return result;
}

std::vector<TypeEncoding> TypeToNumDomain::enumerate_types(const Reg& reg) const {
    if (!types.is_initialized(reg)) {
        return {T_UNINIT};
    }
    return types.iterate_types(reg);
}

TypeToNumDomain
TypeToNumDomain::join_over_types(const Reg& reg,
                                 const std::function<void(TypeToNumDomain&, TypeEncoding)>& transition) const {
    if (!types.is_initialized(reg)) {
        TypeToNumDomain res = *this;
        transition(res, T_UNINIT);
        return res;
    }
    TypeToNumDomain res = bottom();
    const std::vector<TypeEncoding> valid_types = types.iterate_types(reg);
    std::map<TypeEncoding, std::vector<DataKind>> valid_type_to_kinds;
    for (const TypeEncoding type : valid_types) {
        valid_type_to_kinds.emplace(type, type_to_kinds.at(type));
    }
    for (const TypeEncoding type : valid_types) {
        TypeToNumDomain tmp(*this);
        tmp.types.restrict_to(reg_type(reg), TypeSet{type});
        // This changed the type variable of reg, and of every variable known to have the same type as reg.
        // Forget the kind variables of the types they lost.
        for (const auto& [other_type, kinds] : valid_type_to_kinds) {
            if (other_type != type) {
                for (const Variable v : types.variables_with_type(other_type)) {
                    if (tmp.types.may_have_type(v, other_type)) {
                        continue;
                    }
                    for (const auto kind : kinds) {
                        tmp.values.havoc(variable_registry.kind_var(kind, v));
                    }
                }
            }
        }
        transition(tmp, type);
        res |= tmp;
    }
    return res;
}

void TypeToNumDomain::havoc_all_locations_having_type(const TypeEncoding type) {
    // Precondition: caller must have checked !is_bottom(). Currently survives a
    // bottom domain only because TypeDomain::variables_with_type returns empty
    // when bottom; encode the assumption so a future change there fails loudly.
    assert(!is_bottom());
    for (const Variable type_variable : types.variables_with_type(type)) {
        types.havoc_type(type_variable);
        forget_kind_variables(type_variable);
    }
}

void TypeToNumDomain::forget_kind_variables(const Variable type_variable) {
    assert(variable_registry.is_type(type_variable));
    for (const auto& kinds : type_to_kinds | std::views::values) {
        for (const DataKind kind : kinds) {
            values.havoc(variable_registry.kind_var(kind, type_variable));
        }
    }
}

void TypeToNumDomain::assign(const Reg& lhs, const Reg& rhs) {
    if (lhs == rhs) {
        return;
    }
    forget_kind_variables(reg_type(lhs));
    types.assign_type(lhs, rhs);

    for (const auto& type : types.iterate_types(rhs)) {
        for (const auto kind : type_to_kinds.at(type)) {
            const auto lhs_var = variable_registry.kind_var(kind, reg_type(lhs));
            values.assign(lhs_var, variable_registry.kind_var(kind, reg_type(rhs)));
        }
    }
}

void TypeToNumDomain::assign_pointer(const Reg& reg, const TypeEncoding type, const bool maybe_null) {
    assert(type != T_NUM && type != T_UNINIT);
    forget_kind_variables(reg_type(reg));
    if (maybe_null) {
        types.assign_type(reg, TypeSet{T_NUM, type});
        values.assign(reg_pack(reg).svalue, 0);
        values.assign(reg_pack(reg).uvalue, 0);
    } else {
        types.assign_type(reg, type);
    }
}

bool TypeToNumDomain::is_nullable_pointer(const Reg& reg) const {
    using namespace dsl_syntax;
    return types.is_initialized(reg) && types.may_have_type(reg, T_NUM) && !types.is_in_group(reg, TS_NUM) &&
           values.entail(reg_pack(reg).svalue == 0);
}

void TypeToNumDomain::havoc_offsets(const Reg& reg) {
    const RegPack r = reg_pack(reg);
    values.havoc(r.ctx_offset);
    values.havoc(r.map_fd);
    values.havoc(r.map_fd_programs);
    values.havoc(r.packet_offset);
    values.havoc(r.shared_offset);
    values.havoc(r.shared_region_size);
    values.havoc(r.shared_access);
    values.havoc(r.stack_offset);
    values.havoc(r.stack_numeric_size);
    values.havoc(r.socket_offset);
    values.havoc(r.btf_id_offset);
    values.havoc(r.alloc_mem_offset);
    values.havoc(r.alloc_mem_size);
    values.havoc(r.func_offset);
}

void TypeToNumDomain::havoc_register_except_type(const Reg& reg) {
    for (const DataKind kind : iterate_kinds()) {
        values.havoc(variable_registry.reg(kind, reg.v));
    }
}

void TypeToNumDomain::havoc_register(const Reg& reg) {
    types.havoc_type(reg);
    havoc_register_except_type(reg);
}

TypeToNumDomain TypeToNumDomain::widen(const TypeToNumDomain& other) const {
    // A type that a location may have in `other` but not here is new, and nothing is known here that its kind
    // variables could be widened from: the widening of Bottom by a value is that value. In particular, a pointer
    // that becomes null on a later iteration is null, not an arbitrary number.
    //
    // This does not defeat termination. Along an ascending sequence the type sets only grow, so each type of
    // each location is new at most once, and after finitely many steps this is the plain widening. The reverse
    // direction, a type that is absent from `other`, has no such bound: re-adding its constraints here made
    // the sequence diverge (#960).
    const auto of_new_types = intervals_of_types_absent_here(other);
    TypeToNumDomain res{types.widen(other.types), values.widen(other.values)};
    for (const auto& [variable, interval] : of_new_types) {
        res.values.set(variable, interval);
    }
    return res;
}

TypeToNumDomain TypeToNumDomain::narrow(const TypeToNumDomain& other) const {
    TypeToNumDomain res{types.narrow(other.types), values.narrow(other.values)};
    // As in meet: narrowing the type sets must take the kind variables of the removed types with it.
    for (const Variable& v : res.get_nonexistent_kind_variables()) {
        res.values.havoc(v);
    }
    return res;
}

StringInvariant TypeToNumDomain::to_set() const {
    if (is_bottom()) {
        return StringInvariant::bottom();
    }
    return types.to_set() + values.to_set();
}
} // namespace prevail
