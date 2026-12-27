// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <map>
#include <utility>
#include <vector>

#include "arith/linear_constraint.hpp"
#include "arith/variable.hpp"
#include "crab/add_bottom.hpp"
#include "crab/interval.hpp"
#include "crab/location.hpp"
#include "crab/target_domain.hpp"
#include "crab/type_domain.hpp"
#include "crab/var_registry.hpp"

namespace prevail {

/// The numeric fields that describe a value of each type. The first field of a pointer into a region is its position:
/// the offset in the region. A value of a type in TS_REFERENCE has no numeric field, but a target (see TargetDomain).
inline const std::map<TypeEncoding, std::vector<DataKind>> type_to_kinds{
    {T_CTX, {DataKind::ctx_offsets}},
    {T_MAP, {}},
    {T_MAP_PROGRAMS, {}},
    {T_PACKET, {DataKind::packet_offsets}},
    {T_SHARED, {DataKind::shared_offsets, DataKind::shared_region_sizes, DataKind::shared_accesses}},
    {T_STACK, {DataKind::stack_offsets, DataKind::stack_numeric_sizes, DataKind::stack_frame_tops}},
    {T_NUM, {DataKind::svalues, DataKind::uvalues}},
    {T_SOCKET, {DataKind::socket_offsets}},
    {T_BTF_ID, {DataKind::btf_id_offsets}},
    {T_ALLOC_MEM, {DataKind::alloc_mem_offsets, DataKind::alloc_mem_sizes}},
    {T_FUNC, {}},
    {T_UNINIT, {}},
};

/// The type whose values a field describes: the inverse of type_to_kinds.
TypeEncoding type_of(DataKind kind);

/// Whether the values of `type` point into a region, at an offset that arithmetic can change.
inline bool has_position(const TypeEncoding type) {
    return type != T_NUM && type != T_UNINIT && !TS_REFERENCE.contains(type);
}

/** What is known of the values at the locations of a program: the type of each, and what its type gives a meaning to.
 *
 * ## What a state says
 *
 * A value is a tagged union: its type is the tag, and the fields that type_to_kinds lists for the type are the payload.
 * The state holds, for each location, the set of types its value may have (its alternatives, in a TypeDomain), and one
 * numeric variable for each field of each type, all of them in one numeric domain. A field has a meaning only in the
 * alternative that it belongs to. So a numeric constraint is a conditional statement, whose condition need not be
 * written, since its variables imply it (and so is a set of targets, whose types are not numbers but names, and which
 * follows the same rules; see TargetDomain):
 *
 *      r1.packet_offset + 4 <= packet_size    reads    r1 is a packet pointer  ->  r1.packet_offset + 4 <= packet_size
 *      r1.svalue <= r2.svalue                 reads    r1 and r2 are numbers   ->  r1.svalue <= r2.svalue
 *
 * We call the condition the guard of the constraint. Precisely, the state contains a program state if there are values
 * for the fields of the alternatives that the program state is not in, with which all constraints hold.
 *
 * ## Two rules follow, and the operations below keep them
 *
 * 1. Replacement: whatever gives a location another value (assign and its kin) forgets every field of the old one. The
 *    new value may have a type that the old one had, and then a leftover would be a false statement about it.
 *    Whatever only rules out a type (restrict_to, meet and narrowing) forgets the fields of that type too. This is not
 *    a matter of soundness, since a constraint whose guard is false says nothing. But it would still take part in the
 *    numeric operations. So a field of a type that its location cannot have is always unconstrained (normal form).
 *
 * 2. Guards: a constraint may be added only to the states in which its guard holds. In the others its variables stand
 *    for nothing, and through them it could relate variables that do have a meaning. For a guard that is not certain,
 *    assume() splits the state and joins the parts. No such care is needed to prove a constraint: if the state entails
 *    it, it holds wherever its guard does. So a check never splits.
 *
 * ## Lattice operations
 *
 * This is a reduced product of TypeDomain with NumAbsDomain and TargetDomain, reduced from types to the others.
 * - Join and widening keep the interval of a field whose type only one side has, where the numeric join would take the
 *   unconstrained field of the other side for "any value". Relations of such a field to other variables are lost.
 * - Inclusion ignores, for the same reason, what the wider state says of a type that the narrower one lacks.
 * - Meet and narrowing forget the fields of the types that they rule out, before they can contradict each other. Of a
 *   field in one of several remaining alternatives, meet keeps the intersection of the intervals only: the operands may
 *   hold it at different values in the states of the other alternatives, so conjoining its relations to variables that
 *   are always meaningful could refute a state that both operands contain.
 *
 * The numeric domain does not narrow the type set. The targets do, in a meet: a value whose target is in both of two
 * disjoint sets does not exist.
 *
 * There is one numeric state, not one per type of each location (a reduced cardinal power). Those would be k^n states
 * for k types and n locations, nearly all of them equal. split_by_type() makes the ones that one operation needs, for
 * as long as it needs them.
 */
class TypeToNumDomain final {
    TypeDomain types_{TypeDomain::top()};
    NumAbsDomain values_{NumAbsDomain::top()};
    TargetDomain targets_;

    TypeToNumDomain(TypeDomain types, NumAbsDomain values, TargetDomain targets = {})
        : types_(std::move(types)), values_(std::move(values)), targets_(std::move(targets)) {}

    /// Whether `x` has a meaning in every state in which `y` has one.
    [[nodiscard]]
    bool is_defined_where(Variable x, Variable y) const;

    /// Forget every field of `location` that belongs to one of `types`, and its targets in them.
    void forget_fields(const Location& location, TypeSet types);

    /// The fields of the types that their location cannot have.
    [[nodiscard]]
    std::vector<Variable> undefined_fields() const;

    /// The intervals that `other` has for the fields of types that a location may have there, but not here.
    ///
    /// In a join, what `other` says of such a field is all there is to say. The numeric domain holds the field as
    /// unconstrained here, not as Bottom, and would lose it.
    [[nodiscard]]
    std::vector<std::pair<Variable, Interval>> intervals_of_types_absent_here(const TypeToNumDomain& other) const;

    void join_values(const TypeToNumDomain& right);

    /// Keep the targets that `left` and `right` agree on, in the types that remain here. Where they agree on none, the
    /// value does not have the type.
    void meet_targets(const TargetDomain& left, const TargetDomain& right);

  public:
    TypeToNumDomain() = default;

    static TypeToNumDomain bottom() { return TypeToNumDomain{TypeDomain::top(), NumAbsDomain::bottom()}; }
    static TypeToNumDomain top() { return TypeToNumDomain{}; }

    [[nodiscard]]
    bool is_bottom() const {
        return values_.is_bottom();
    }
    [[nodiscard]]
    bool is_top() const {
        return types_ <= TypeDomain::top() && TypeDomain::top() <= types_ && values_.is_top() && targets_.is_top();
    }
    void set_to_bottom() { values_.set_to_bottom(); }

    // ------------------------------------------------------------------------
    // Lattice
    // ------------------------------------------------------------------------

    bool operator<=(const TypeToNumDomain& other) const;
    void operator|=(const TypeToNumDomain& other);
    TypeToNumDomain operator&(TypeToNumDomain other) const;
    [[nodiscard]]
    TypeToNumDomain widen(const TypeToNumDomain& other) const;
    [[nodiscard]]
    TypeToNumDomain narrow(const TypeToNumDomain& other) const;

    // ------------------------------------------------------------------------
    // What is known
    // ------------------------------------------------------------------------

    /// The types alone, for questions that relate those of several locations.
    [[nodiscard]]
    const TypeDomain& types() const {
        return types_;
    }

    /// The types that the value at `location` may have.
    [[nodiscard]]
    TypeSet types_of(const Location& location) const {
        return types_.types_of(location);
    }
    /// The type of the value at `location`, if it is known.
    [[nodiscard]]
    std::optional<TypeEncoding> get_type(const Location& location) const {
        return types_.get_type(location);
    }
    /// Whether the value at `location` certainly has one of `types`.
    [[nodiscard]]
    bool is_in_group(const Location& location, const TypeSet types) const {
        return types_.is_in_group(location, types);
    }
    [[nodiscard]]
    bool may_have_type(const Location& location, const TypeEncoding type) const {
        return types_.may_have_type(location, type);
    }
    [[nodiscard]]
    bool is_initialized(const Location& location) const {
        return types_.is_initialized(location);
    }
    [[nodiscard]]
    bool same_type(const Location& a, const Location& b) const {
        return types_.same_type(a, b);
    }
    /// The alternatives of the value at `location`. If it may be uninitialized then nothing is known of it, and
    /// T_UNINIT stands for that.
    [[nodiscard]]
    std::vector<TypeEncoding> iterate_types(const Location& location) const {
        return types_.iterate_types(location);
    }

    /// Whether `location` may hold null, and holds a pointer if it does not.
    [[nodiscard]]
    bool is_nullable_pointer(const Location& location) const;

    /// The targets of the value at `location` where it is a `type`, one of TS_REFERENCE, or nullptr if unknown.
    [[nodiscard]]
    const TargetDomain::Targets* targets_of(const Location& location, const TypeEncoding type) const {
        return targets_.find(location, type);
    }

    /// The values of `e` in the states in which its variables have a meaning.
    [[nodiscard]]
    Interval eval_interval(const LinearExpression& e) const {
        return values_.eval_interval(e);
    }
    /// Whether `cst` holds wherever its variables have a meaning.
    [[nodiscard]]
    bool entail(const LinearConstraint& cst) const {
        return values_.entail(cst);
    }
    /// Whether `cst` may hold somewhere where its variables have a meaning.
    [[nodiscard]]
    bool intersect(const LinearConstraint& cst) const {
        return values_.intersect(cst);
    }

    // ------------------------------------------------------------------------
    // Assumptions: keep the states in which something holds
    // ------------------------------------------------------------------------

    /// Keep the states in which the value at `location` has one of `types`. This decides the type of every copy too.
    void restrict_to(const Location& location, TypeSet types);

    /// Keep the states in which the two values have the same type.
    void assume_eq_types(const Location& a, const Location& b);

    /// Keep the states in which `cst` holds, and those in which not all of its variables have a meaning.
    void assume(const LinearConstraint& cst);

    /// Assert `cst` of its variables whether or not they have a meaning. This is for describing a state from outside,
    /// where the caller answers for the guards, and for a guess that is checked later.
    void add_unguarded(const LinearConstraint& cst) { values_.add_constraint(cst); }

    // ------------------------------------------------------------------------
    // Values: replace what a location holds
    // ------------------------------------------------------------------------

    /// `location` holds anything.
    void havoc(const Location& location);

    /// Every location that may hold a value of type `type` holds anything.
    void havoc_all_locations_having_type(TypeEncoding type);

    /// `lhs` holds a copy of the value at `rhs`: in each alternative it has the same fields, and learning the type of
    /// one tells that of the other. Nothing is known of a copy of an uninitialized value.
    void assign(const Location& lhs, const Location& rhs);

    /// `location` holds a number, of which nothing else is known.
    void assign_number(const Location& location);

    /// `location` holds a pointer of type `type`, of which nothing else is known, or, if `maybe_null`, that or null.
    ///
    /// Null is the number 0, so a pointer that may be null has two types: {number, type}, where the number is 0.
    /// The numeric domain holds no address of a pointer: what a program may do with one depends on its type and
    /// offset alone. A null check is then a comparison of the number, which rules out one type or the other, in
    /// every copy of the pointer; and arithmetic on null gives a number, which no access accepts.
    void assign_pointer(const Location& location, TypeEncoding type, bool maybe_null = false);

    /// The same for a pointer that may be of any of `types`, all of them pointer types.
    void assign_pointer(const Location& location, TypeSet types, bool maybe_null = false);

    /// `location` holds a `type`, one of TS_REFERENCE, whose target is one of `targets`, or, if `maybe_null`, that or
    /// null.
    void assign_reference(const Location& location, TypeEncoding type, TargetDomain::Targets targets,
                          bool maybe_null = false);

    /// The same for a value that may be of any of several types, each with the targets that it has then.
    void assign_reference(const Location& location, std::map<TypeEncoding, TargetDomain::Targets> targets,
                          bool maybe_null = false);

    /// Replace `from` by `to` in each pair. Nothing may be known of `to`.
    void rename(const std::vector<std::pair<Location, Location>>& renaming);

    // ------------------------------------------------------------------------
    // Fields: change one variable of a value, whose type stays
    // ------------------------------------------------------------------------

    /// Let `field` be the value of `e`. This is of use only if the variables of `e` have a meaning wherever `field`
    /// does, and forgets `field` otherwise.
    void assign(Variable field, const LinearExpression& e);

    /// Let `field` be anything in `interval`.
    void set(Variable field, const Interval& interval);

    /// Let `field` be anything.
    void havoc(const Variable field) { values_.havoc(field); }

    /// Assert that the target of the value at `location`, where it is a `type`, is one of `targets`. As
    /// add_unguarded(), this is for describing a state from outside.
    void assume_targets(const Location& location, TypeEncoding type, TargetDomain::Targets targets);

    /// Add `n` to the position of the pointer at `location`, in the states in which it is a `type`, one that points
    /// into a region.
    void move_pointer(const Location& location, TypeEncoding type, const LinearExpression& n);

    /// The arithmetic of the numeric domain, for an operation that writes the number at `result`, from its old value
    /// and those at `operands`. Each of them must be a number wherever `result` is one, as for a constraint.
    FiniteDomain& numbers(const Location& result, std::initializer_list<Location> operands = {});

    [[nodiscard]]
    StringInvariant to_set() const;
    friend std::ostream& operator<<(std::ostream& o, const TypeToNumDomain& dom);
};

/// Transform the states of `state` separately for each type that the value at `location` may have, and join the
/// results. `transition(part, type)` gets the states in which the value is a `type`; it is not a type at all, T_UNINIT,
/// if the value may be uninitialized.
///
/// `State` is TypeToNumDomain, or a domain that contains one and more that `transition` changes. The parts are joined
/// into one numeric state, which loses the relations of fields that only some parts have. A value with one alternative
/// costs nothing: `transition` then works on `state` itself.
template <typename State, typename Transition>
void split_by_type(State& state, const Location& location, const Transition& transition) {
    const std::vector<TypeEncoding> alternatives = state.iterate_types(location);
    if (alternatives.size() == 1) {
        transition(state, alternatives.front());
        return;
    }
    State joined = State::bottom();
    for (const TypeEncoding type : alternatives) {
        State part = state;
        part.restrict_to(location, TypeSet{type});
        transition(part, type);
        joined |= part;
    }
    state = std::move(joined);
}

} // namespace prevail
