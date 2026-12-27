// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <cassert>
#include <ranges>

#include "arith/dsl_syntax.hpp"
#include "arith/variable.hpp"
#include "crab/interval.hpp"
#include "crab/type_domain.hpp"
#include "crab/type_to_num.hpp"

namespace prevail {

TypeEncoding type_of(const DataKind kind) {
    switch (kind) {
    case DataKind::svalues:
    case DataKind::uvalues: return T_NUM;
    case DataKind::ctx_offsets: return T_CTX;
    case DataKind::packet_offsets: return T_PACKET;
    case DataKind::shared_offsets:
    case DataKind::shared_region_sizes:
    case DataKind::shared_accesses: return T_SHARED;
    case DataKind::stack_offsets:
    case DataKind::stack_numeric_sizes:
    case DataKind::stack_frame_tops: return T_STACK;
    case DataKind::socket_offsets: return T_SOCKET;
    case DataKind::btf_id_offsets: return T_BTF_ID;
    case DataKind::alloc_mem_offsets:
    case DataKind::alloc_mem_sizes: return T_ALLOC_MEM;
    }
    CRAB_ERROR("Unsupported field");
}

// ============================================================================
// The two rules
// ============================================================================

bool TypeToNumDomain::is_defined_where(const Variable x, const Variable y) const {
    const auto x_location = Location::of(x);
    if (!x_location) {
        return true; // A quantity of the program always has a meaning.
    }
    const TypeEncoding x_type = type_of(*Location::kind_of(x));
    if (types_.get_type(*x_location) == x_type) {
        return true;
    }
    const auto y_location = Location::of(y);
    return y_location && type_of(*Location::kind_of(y)) == x_type &&
           (*x_location == *y_location || types_.same_type(*x_location, *y_location));
}

void TypeToNumDomain::forget_fields(const Location& location, const TypeSet types) {
    for (const auto& [type, kinds] : type_to_kinds) {
        if (types.contains(type)) {
            for (const DataKind kind : kinds) {
                values_.havoc(location[kind]);
            }
        }
    }
    targets_.forget(location, types);
}

std::vector<Variable> TypeToNumDomain::undefined_fields() const {
    std::vector<Variable> res;
    for (const Location& location : types_.locations()) {
        for (const auto& [type, kinds] : type_to_kinds) {
            if (!types_.may_have_type(location, type)) {
                for (const DataKind kind : kinds) {
                    res.push_back(location[kind]);
                }
            }
        }
    }
    return res;
}

// ============================================================================
// Lattice
// ============================================================================

bool TypeToNumDomain::operator<=(const TypeToNumDomain& other) const {
    if (is_bottom()) {
        return true;
    }
    if (other.is_bottom()) {
        return false;
    }
    if (!(types_ <= other.types_) || !targets_.is_included_in(types_, other.targets_)) {
        return false;
    }
    // For example, {r1.type=number} <= {r1.type in {number, packet}, r1.packet_offset=5}. The numeric domain takes
    // r1.packet_offset to be unconstrained on the left, where it does not exist, so ignore it on the right.
    //
    // Ignoring it must not weaken the right side in any other way: this comparison decides when the iteration over a
    // loop stops, and a state wrongly found to be covered leaves the code that it reaches unchecked. A zone need not be
    // closed (see derived_weight() and widening), so a constraint between two other variables may be implied only by a
    // path through the ignored one, and havoc would lose it. Hence the exact projection. The left side is projected
    // too: that only weakens it, which is sound here, and it keeps an unclosed state below itself.
    NumAbsDomain left = values_;
    NumAbsDomain right = other.values_;
    for (const Variable& v : undefined_fields()) {
        left.project_out(v);
        right.project_out(v);
    }
    return left <= right;
}

std::vector<std::pair<Variable, Interval>>
TypeToNumDomain::intervals_of_types_absent_here(const TypeToNumDomain& other) const {
    std::vector<std::pair<Variable, Interval>> result;
    // A location that is not tracked here may have any type here, so none is absent.
    for (const Location& location : types_.locations()) {
        for (const auto& [type, kinds] : type_to_kinds) {
            if (types_.may_have_type(location, type) || !other.types_.may_have_type(location, type)) {
                continue;
            }
            for (const DataKind kind : kinds) {
                const Interval value = other.values_.eval_interval(location[kind]);
                if (!value.is_top()) {
                    result.emplace_back(location[kind], value);
                }
            }
        }
    }
    return result;
}

void TypeToNumDomain::join_values(const TypeToNumDomain& right) {
    const auto only_right = intervals_of_types_absent_here(right);
    const auto only_left = right.intervals_of_types_absent_here(*this);
    values_ |= right.values_;
    for (const auto* only_one_side : {&only_left, &only_right}) {
        for (const auto& [variable, interval] : *only_one_side) {
            values_.set(variable, interval);
        }
    }
}

void TypeToNumDomain::operator|=(const TypeToNumDomain& other) {
    if (is_bottom()) {
        *this = other;
        // No return: the zone in `other` may not be fully closed. Falling through
        // to join_values triggers zone self-join, whose closure step tightens
        // difference constraints (e.g. r2.uvalue-r1.uvalue<=-2 vs <=-1).
    }
    if (other.is_bottom()) {
        return;
    }
    join_values(other);
    targets_ = targets_.join(types_, other.targets_, other.types_);
    types_ |= other.types_;
}

TypeToNumDomain TypeToNumDomain::operator&(TypeToNumDomain other) const {
    auto types = types_.meet(other.types_);
    if (is_bottom() || other.is_bottom() || !types) {
        return bottom();
    }
    TypeToNumDomain res{std::move(*types), values_};
    // A field whose type did not survive the meet has no meaning in the result: whatever either operand says about it
    // describes an alternative that no longer exists. Forget it on both sides before the numeric meet, so that it can
    // neither drive the meet to bottom nor be read as a fact about a type that remains.
    for (const Variable& v : res.undefined_fields()) {
        res.values_.havoc(v);
        other.values_.havoc(v);
    }
    // A field of a type that is one of several alternatives is free in the states of the other alternatives, so the
    // operands may hold it at different values there, each related to variables that always have a meaning; conjoining
    // those relations would refute states that both operands contain. Keep only the intersection of its intervals, as
    // join does: an interval alone cannot constrain another variable, and an empty intersection rules out the
    // alternative, not the state.
    std::vector<std::pair<Variable, Interval>> alternative_intervals;
    for (const Location& location : res.types_.locations()) {
        for (const auto& [type, kinds] : type_to_kinds) {
            if (res.types_.get_type(location) == type || !res.types_.may_have_type(location, type)) {
                continue;
            }
            for (const DataKind kind : kinds) {
                const Variable field = location[kind];
                const Interval interval = res.values_.eval_interval(field) & other.values_.eval_interval(field);
                if (!interval.is_bottom() && !interval.is_top()) {
                    alternative_intervals.emplace_back(field, interval);
                }
                res.values_.havoc(field);
                other.values_.havoc(field);
            }
        }
    }
    res.values_ = res.values_ & std::move(other.values_);
    for (const auto& [field, interval] : alternative_intervals) {
        res.values_.set(field, interval);
    }
    res.meet_targets(targets_, other.targets_);
    return res;
}

void TypeToNumDomain::meet_targets(const TargetDomain& left, const TargetDomain& right) {
    std::vector<TargetDomain::Reference> refuted;
    targets_ = left.meet(right, refuted);
    for (const Location& location : types_.locations()) {
        targets_.forget(location, ~types_.types_of(location));
    }
    for (const auto& [location, type] : refuted) {
        restrict_to(location, ~TypeSet{type});
    }
}

TypeToNumDomain TypeToNumDomain::widen(const TypeToNumDomain& other) const {
    // A type that a location may have in `other` but not here is new, and nothing is known here that its fields could
    // be widened from: the widening of Bottom by a value is that value. In particular, a pointer that becomes null on
    // a later iteration is null, not an arbitrary number.
    //
    // This does not defeat termination. Along an ascending sequence the type sets only grow, so each type of
    // each location is new at most once, and after finitely many steps this is the plain widening. The reverse
    // direction, a type that is absent from `other`, has no such bound: re-adding its constraints here made
    // the sequence diverge (#960).
    const auto of_new_types = intervals_of_types_absent_here(other);
    TypeToNumDomain res{types_.widen(other.types_), values_.widen(other.values_),
                        targets_.join(types_, other.targets_, other.types_)};
    for (const auto& [variable, interval] : of_new_types) {
        res.values_.set(variable, interval);
    }
    return res;
}

TypeToNumDomain TypeToNumDomain::narrow(const TypeToNumDomain& other) const {
    TypeToNumDomain res{types_.narrow(other.types_), values_.narrow(other.values_)};
    if (res.types_.is_bottom()) {
        return bottom();
    }
    for (const Variable& v : res.undefined_fields()) {
        res.values_.havoc(v);
    }
    res.meet_targets(targets_, other.targets_);
    return res;
}

// ============================================================================
// What is known
// ============================================================================

bool TypeToNumDomain::is_nullable_pointer(const Location& location) const {
    using namespace dsl_syntax;
    return is_initialized(location) && may_have_type(location, T_NUM) && !is_in_group(location, TS_NUM) &&
           entail(location[DataKind::svalues] == 0);
}

// ============================================================================
// Assumptions
// ============================================================================

void TypeToNumDomain::restrict_to(const Location& location, const TypeSet types) {
    const TypeSet before = types_.types_of(location);
    if (is_bottom() || before.is_subset_of(types)) {
        return;
    }
    const std::vector<Location> same_type = types_.locations_of_same_type(location);
    types_.restrict_to(location, types);
    if (types_.is_bottom()) {
        set_to_bottom();
        return;
    }
    for (const Location& copy : same_type) {
        forget_fields(copy, before & ~types);
    }
}

void TypeToNumDomain::assume_eq_types(const Location& a, const Location& b) {
    const TypeSet common = types_of(a) & types_of(b);
    restrict_to(a, common);
    restrict_to(b, common);
    if (!is_bottom()) {
        types_.assume_eq(a, b);
    }
}

void TypeToNumDomain::assume(const LinearConstraint& cst) {
    for (const Variable& v : cst.expression().variable_terms() | std::views::keys) {
        const auto location = Location::of(v);
        if (!location) {
            continue;
        }
        const TypeEncoding guard = type_of(*Location::kind_of(v));
        if (get_type(*location) != guard) {
            if (may_have_type(*location, guard) && is_initialized(*location)) {
                // Each split makes the guard of one more variable certain or false, so this ends.
                split_by_type(*this, *location, [&](TypeToNumDomain& part, const TypeEncoding type) {
                    if (type == guard) {
                        part.assume(cst);
                    }
                });
            }
            return;
        }
    }
    values_.add_constraint(cst);
}

// ============================================================================
// Values
// ============================================================================

void TypeToNumDomain::havoc(const Location& location) {
    forget_fields(location, TypeSet::all());
    types_.havoc_type(location);
}

void TypeToNumDomain::havoc_all_locations_having_type(const TypeEncoding type) {
    // Bottom has no locations to iterate over, and is not to become something else.
    assert(!is_bottom());
    for (const Location& location : types_.locations_with_type(type)) {
        havoc(location);
    }
}

void TypeToNumDomain::assign(const Location& lhs, const Location& rhs) {
    if (lhs == rhs) {
        return;
    }
    if (!is_initialized(rhs)) {
        havoc(lhs);
        return;
    }
    forget_fields(lhs, TypeSet::all());
    types_.assign_type(lhs, rhs);
    for (const TypeEncoding type : iterate_types(rhs)) {
        for (const DataKind kind : type_to_kinds.at(type)) {
            values_.assign(lhs[kind], rhs[kind]);
        }
    }
    targets_.copy(lhs, rhs);
}

void TypeToNumDomain::assign_number(const Location& location) {
    forget_fields(location, TypeSet::all());
    types_.assign_type(location, T_NUM);
}

void TypeToNumDomain::assign_pointer(const Location& location, const TypeEncoding type, const bool maybe_null) {
    assign_pointer(location, TypeSet{type}, maybe_null);
}

void TypeToNumDomain::assign_pointer(const Location& location, const TypeSet types, const bool maybe_null) {
    assert(!types.is_empty() && !types.contains(T_NUM) && !types.contains(T_UNINIT));
    forget_fields(location, TypeSet::all());
    if (maybe_null) {
        types_.assign_type(location, types | TypeSet{T_NUM});
        values_.assign(location[DataKind::svalues], 0);
        values_.assign(location[DataKind::uvalues], 0);
    } else {
        types_.assign_type(location, types);
    }
}

void TypeToNumDomain::assign_reference(const Location& location, const TypeEncoding type, TargetDomain::Targets targets,
                                       const bool maybe_null) {
    assign_pointer(location, type, maybe_null);
    targets_.set(location, type, std::move(targets));
}

void TypeToNumDomain::assign_reference(const Location& location, std::map<TypeEncoding, TargetDomain::Targets> targets,
                                       const bool maybe_null) {
    TypeSet types;
    for (const TypeEncoding type : targets | std::views::keys) {
        types |= TypeSet{type};
    }
    assign_pointer(location, types, maybe_null);
    for (auto& [type, targets_of_type] : targets) {
        targets_.set(location, type, std::move(targets_of_type));
    }
}

void TypeToNumDomain::rename(const std::vector<std::pair<Location, Location>>& renaming) {
    std::vector<std::pair<Variable, Variable>> fields;
    for (const auto& [from, to] : renaming) {
        for (const DataKind kind : iterate_kinds()) {
            fields.emplace_back(from[kind], to[kind]);
        }
    }
    types_.rename(renaming);
    values_.rename(fields);
    targets_.rename(renaming);
}

// ============================================================================
// Fields
// ============================================================================

void TypeToNumDomain::assign(const Variable field, const LinearExpression& e) {
    const auto location = Location::of(field);
    const bool has_meaning = !location || may_have_type(*location, type_of(*Location::kind_of(field)));
    if (has_meaning && std::ranges::all_of(e.variable_terms() | std::views::keys,
                                           [&](const Variable v) { return is_defined_where(v, field); })) {
        values_.assign(field, e);
    } else {
        values_.havoc(field);
    }
}

void TypeToNumDomain::set(const Variable field, const Interval& interval) {
    const auto location = Location::of(field);
    if (!location || may_have_type(*location, type_of(*Location::kind_of(field)))) {
        values_.set(field, interval);
    }
}

void TypeToNumDomain::assume_targets(const Location& location, const TypeEncoding type, TargetDomain::Targets targets) {
    if (is_bottom() || !may_have_type(location, type)) {
        return;
    }
    TargetDomain given;
    given.set(location, type, std::move(targets));
    meet_targets(targets_, given);
}

void TypeToNumDomain::move_pointer(const Location& location, const TypeEncoding type, const LinearExpression& n) {
    using namespace dsl_syntax;
    assert(has_position(type));
    const Variable position = location[type_to_kinds.at(type).front()];
    assign(position, position + n);
}

FiniteDomain& TypeToNumDomain::numbers([[maybe_unused]] const Location& result,
                                       [[maybe_unused]] const std::initializer_list<Location> operands) {
    assert(std::ranges::all_of(operands, [&](const Location& operand) {
        return is_defined_where(operand[DataKind::svalues], result[DataKind::svalues]);
    }));
    return *values_.operator->();
}

// ============================================================================
// Serialization
// ============================================================================

StringInvariant TypeToNumDomain::to_set() const {
    if (is_bottom()) {
        return StringInvariant::bottom();
    }
    return types_.to_set() + targets_.to_set() + values_.to_set();
}

std::ostream& operator<<(std::ostream& o, const TypeToNumDomain& dom) {
    if (dom.is_bottom()) {
        return o << "_|_";
    }
    return o << dom.types_ << (dom.targets_.to_set() + dom.values_.to_set());
}
} // namespace prevail
