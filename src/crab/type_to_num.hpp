// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include "arith/variable.hpp"
#include "crab/add_bottom.hpp"
#include "crab/interval.hpp"
#include "crab/type_domain.hpp"
#include "crab/var_registry.hpp"

namespace prevail {

// Free-function shorthand for the global registry's reg_pack.
inline RegPack reg_pack(const int i) { return variable_registry.reg_pack(i); }
inline RegPack reg_pack(const Reg r) { return variable_registry.reg_pack(r.v); }

inline const std::map<TypeEncoding, std::vector<DataKind>> type_to_kinds{
    {T_CTX, {DataKind::ctx_offsets}},
    {T_MAP, {DataKind::map_fds}},
    {T_MAP_PROGRAMS, {DataKind::map_fd_programs}},
    {T_PACKET, {DataKind::packet_offsets}},
    {T_SHARED, {DataKind::shared_offsets, DataKind::shared_region_sizes, DataKind::shared_accesses}},
    {T_STACK, {DataKind::stack_offsets, DataKind::stack_numeric_sizes}},
    {T_NUM, {DataKind::svalues, DataKind::uvalues}},
    {T_SOCKET, {DataKind::socket_offsets}},
    {T_BTF_ID, {DataKind::btf_id_offsets}},
    {T_ALLOC_MEM, {DataKind::alloc_mem_offsets, DataKind::alloc_mem_sizes}},
    {T_FUNC, {DataKind::func_offsets}},
};

/** TypeToNumDomain is a Reduced Product of TypeDomain x NumAbsDomain.
 *
 * Type information guides the precision of the numeric domain. For example, if a register is known to be of type
 * stack, the numeric domain tracks its stack offset; if a register is a number, the numeric domain tracks its signed
 * integer value, etc. Each type has associated "kind" variables (see type_to_kinds); a kind variable is meaningful
 * only when its type is in the register's TypeSet, and is conceptually bottom otherwise.
 *
 * The reduction is one-directional (Type -> Num) and interval-level only. It is RCP-like in that
 * kind variables in the numeric domain are reinterpreted based on which types are present:
 * - At join time, intervals_of_types_absent_here() preserves per-type interval constraints from
 *   whichever side has a type the other doesn't, preventing the zone join from losing them.
 *   This is what an RCP join does: each "slot" (type) has its own numeric sub-state, and
 *   constraints from a slot that exists on only one side are carried across unchanged.
 *   Widening does the same for a slot that the new iterate is the first to have.
 * - At subsumption time, type-irrelevant kind variables are havocked to top in the wider domain
 *   so that the numeric check correctly treats "absent type = bottom" on the narrower side.
 * - At meet time, kind variables of types absent from the resulting TypeSet are havocked in both
 *   operands first, so that a value held for a ruled-out alternative cannot refute the remaining ones.
 *   Kind variables of a type that remains one of several alternatives keep only the intersection of
 *   their intervals: in a state of another alternative each operand may hold them at a different
 *   value, so conjoining the relations they take part in could refute a state that both operands
 *   contain.
 *
 * There is no Num-to-Type reduction: the numeric domain does not narrow the type set. The old
 * zone-based TypeDomain had an implicit Num-to-Type reduction via zone closure over integer-encoded
 * types, but that was encoding-dependent and gave spurious precision that depended on the contiguous
 * ordering of type values.
 *
 * Note: join_over_types() performs a cardinal-power-style operation (partition by type, transform,
 * rejoin), but the domain itself is a flat product -- it does not maintain separate numeric states
 * per type.
 *
 * Toward a full Reduced Cardinal Power (RCP):
 * A true RCP would maintain a separate numeric sub-state for each type combination. Since type
 * combinations are per-register and the numeric domain is binary-relational (DBM tracks pairwise
 * differences), the partitioning key would be pairs of register types. For k type encodings and
 * n registers, this gives up to k^2 numeric sub-states per register pair which is largely wasteful:
 * most type combinations never co-occur, and most sub-states would be identical. The current design
 * approximates this by keeping a single shared numeric domain and reinterpreting kind variables at
 * domain boundaries (join, subsumption). join_over_types() goes further by transiently splitting
 * the numeric state for type-dependent transitions (e.g., loads/stores that behave differently per
 * pointer kind), but these per-type states are rejoined immediately and not persisted. A full RCP
 * would persist the partition and only merge sub-states lazily or on demand. */
struct TypeToNumDomain {
    TypeDomain types{TypeDomain::top()};
    NumAbsDomain values{NumAbsDomain::top()};

    TypeToNumDomain() = default;
    TypeToNumDomain(TypeDomain t, NumAbsDomain n) : types(std::move(t)), values(std::move(n)) {}

    TypeToNumDomain(const TypeToNumDomain& other) = default;
    TypeToNumDomain(TypeToNumDomain&& other) noexcept = default;
    TypeToNumDomain& operator=(const TypeToNumDomain& other) = default;

    static TypeToNumDomain bottom() { return TypeToNumDomain{TypeDomain::top(), NumAbsDomain::bottom()}; }
    static TypeToNumDomain top() { return TypeToNumDomain{TypeDomain::top(), NumAbsDomain::top()}; }

    [[nodiscard]]
    bool is_bottom() const {
        return values.is_bottom();
    }
    [[nodiscard]]
    bool is_top() const {
        return values.is_top();
    }

    void set_to_top() {
        types.set_to_top();
        values.set_to_top();
    }
    void set_to_bottom() { values.set_to_bottom(); }

    /**
     * @brief Determines if this abstract state is subsumed by another (*this <= other).
     *
     * @details This is a type-aware subsumption check that correctly handles type-specific
     * "kind" variables (e.g., `packet_offset`). A standard numerical comparison is
     * insufficient due to the special role these variables play: a kind variable associated
     * with a type that is not active in `this` domain is conceptually Bottom.
     * To ensure a correct comparison, this function first identifies these "Bottom" variables.
     * It then `havoc`s them in a temporary copy of the `other` domain, which sets them to
     * Top. The final numerical check `values <= tmp.values` is then sound, as it
     * evaluates `x <= Top` for all irrelevant variables on the left-hand side.
     */
    bool operator<=(const TypeToNumDomain& other) const;

    void join_selective(const TypeToNumDomain& right);

    void operator|=(const TypeToNumDomain& other);
    void operator|=(TypeToNumDomain&& other);

    TypeToNumDomain operator&(const TypeToNumDomain& other) const;
    TypeToNumDomain operator&(TypeToNumDomain&& other) const;

    /**
     * @brief Identifies type-specific ("kind") variables that are meaningless for the given domain.
     *
     * @details This function is a helper for the type-aware subsumption check (`operator<=`).
     * The Core Principle: In EbpfDomain, a "kind" variable (e.g., `r1.packet_offset`) is
     * only meaningful if the register might have the corresponding type (`T_PACKET`). If the
     * type is absent, the kind variable is conceptually Bottom.
     *
     * Role in Subsumption: A standard numerical check would incorrectly treat these Bottom
     * variables as Top, failing correct checks like
     *      `{r1.type=T_NUM} <= {r1.type in {T_PACKET,T_NUM}, r1.packet_offset=5}`
     * Effectively meaning:
     *      `{r1.type=T_NUM, r1.packet_offset=BOT} <= {r1.type in {T_PACKET,T_NUM}, r1.packet_offset=5}`
     * Which is obviously true, since Bottom <= 5.
     * This function finds these variables so the `operator<=` can handle them correctly,
     * ensuring the subsumption check is sound.
     *
     * @return A vector of all kind variables that are meaningless (effectively Bottom) in `dom`.
     */
    [[nodiscard]]
    std::vector<Variable> get_nonexistent_kind_variables() const;

    /**
     * @brief The intervals that `other` has for the kind variables of types that a location may have there, but
     * not here.
     *
     * @details This function is a helper for the type-aware join and widening.
     *
     * The Core Principle: In EbpfDomain, a "kind" variable (e.g., `r1.packet_offset`) is
     * only meaningful if the register might have the corresponding type (`T_PACKET`). If the
     * type is absent, the kind variable is conceptually Bottom.
     *
     * So where a type is absent here, the join of its kind variables with those of `other` is what `other`
     * says of them. The numeric domain holds such a variable as unconstrained, not as Bottom, and would lose it.
     */
    [[nodiscard]]
    std::vector<std::pair<Variable, Interval>> intervals_of_types_absent_here(const TypeToNumDomain& other) const;

    /**
     * @brief Applies a transition function for each possible type of a given register.
     *
     * @details This function is useful for operations that depend on the type of a register.
     * It evaluates the possible types of the register and applies the provided `transition`
     * function for each type, accumulating the results into a single abstract state.
     *
     * The `transition` function should modify a `TypeToNumDomain` instance based on the
     * specific type being processed. This allows for type-specific handling of operations,
     * such as loads or stores, where the behavior may vary significantly depending on
     * whether the register is a pointer to stack, packet, map, etc.
     *
     * @param[in] reg The register whose types are to be evaluated.
     * @param[in] transition A function that takes a `TypeToNumDomain` reference and a `TypeEncoding`.
     *                       It modifies the domain based on the provided type.
     * @return A new `TypeToNumDomain` representing the join of all transitions applied
     *         for each possible type of the register.
     */
    TypeToNumDomain join_over_types(const Reg& reg,
                                    const std::function<void(TypeToNumDomain&, TypeEncoding)>& transition) const;

    [[nodiscard]]
    std::vector<TypeEncoding> enumerate_types(const Reg& reg) const;

    void havoc_all_locations_having_type(TypeEncoding type);

    /// Forget every kind variable of a location. `type_variable` must identify a DataKind::types location.
    void forget_kind_variables(Variable type_variable);

    void assign(const Reg& lhs, const Reg& rhs);

    /// Make `reg` a pointer of type `type`, of which nothing else is known, or, if `maybe_null`, that or null.
    ///
    /// Null is the number 0, so a pointer that may be null has two types: {number, type}, where the number is 0.
    /// The numeric domain holds no address of a pointer: what a program may do with one depends on its type and
    /// offset alone. A null check is then a comparison of the number, which rules out one type or the other, in
    /// every copy of the pointer; and arithmetic on null gives a number, which no access accepts.
    void assign_pointer(const Reg& reg, TypeEncoding type, bool maybe_null = false);

    /// Whether `reg` may be null, and is a pointer if it is not.
    [[nodiscard]]
    bool is_nullable_pointer(const Reg& reg) const;

    void assign_type(auto&&... args) { types.assign_type(std::forward<decltype(args)>(args)...); }

    // Convenience forwarding to TypeDomain.
    [[nodiscard]]
    bool is_in_group(const Reg& r, const TypeSet ts) const {
        return types.is_in_group(r, ts);
    }
    [[nodiscard]]
    bool may_have_type(const Reg& r, const TypeEncoding te) const {
        return types.may_have_type(r, te);
    }
    [[nodiscard]]
    bool may_have_type(const Variable v, const TypeEncoding te) const {
        return types.may_have_type(v, te);
    }
    [[nodiscard]]
    bool is_initialized(const Reg& r) const {
        return types.is_initialized(r);
    }
    [[nodiscard]]
    bool is_initialized(const Variable v) const {
        return types.is_initialized(v);
    }
    [[nodiscard]]
    bool same_type(const Reg& a, const Reg& b) const {
        return types.same_type(a, b);
    }
    [[nodiscard]]
    bool entail_type(const Variable v, const TypeEncoding te) const {
        return types.entail_type(v, te);
    }
    [[nodiscard]]
    bool implies_superset(const Reg& premise_reg, const TypeSet premise_set, const Reg& conclusion_reg,
                          const TypeSet conclusion_set) const {
        return types.implies_superset(premise_reg, premise_set, conclusion_reg, conclusion_set);
    }
    [[nodiscard]]
    bool implies_not_type(const Reg& premise_reg, const TypeEncoding excluded_type, const Reg& conclusion_reg,
                          const TypeSet conclusion_set) const {
        return types.implies_not_type(premise_reg, excluded_type, conclusion_reg, conclusion_set);
    }
    [[nodiscard]]
    std::optional<TypeEncoding> get_type(const Reg& r) const {
        return types.get_type(r);
    }
    [[nodiscard]]
    std::vector<TypeEncoding> iterate_types(const Reg& reg) const {
        return types.iterate_types(reg);
    }
    void havoc_type(const Reg& r) { types.havoc_type(r); }
    void havoc_type(const Variable& v) { types.havoc_type(v); }
    void assume_eq_types(const Variable v1, const Variable v2) { types.assume_eq(v1, v2); }
    void remove_type(const Variable v, const TypeEncoding te) { types.remove_type(v, te); }

    void havoc_offsets(const Reg& reg);

    void havoc_register_except_type(const Reg& reg);

    void havoc_register(const Reg& reg);

    void rename(const std::vector<std::pair<Variable, Variable>>& renaming) {
        types.rename(renaming);
        values.rename(renaming);
    }

    [[nodiscard]]
    TypeToNumDomain widen(const TypeToNumDomain& other) const;

    [[nodiscard]]
    TypeToNumDomain narrow(const TypeToNumDomain& other) const;

    [[nodiscard]]
    StringInvariant to_set() const;
    friend std::ostream& operator<<(std::ostream& o, const TypeToNumDomain& dom);
};
} // namespace prevail
