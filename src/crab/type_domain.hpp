// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <memory>
#include <optional>
#include <vector>

#include "crab/location.hpp"
#include "crab/type_encoding.hpp"
#include "string_constraints.hpp"

namespace prevail {

/// Type abstract domain based on disjoint-set with TypeSet annotations.
///
/// Tracks, for each location, the exact set of types that its value may have, and
/// which locations certainly have the same type (a partition into equivalence
/// classes, with one TypeSet per class). Two locations of one class share the
/// outcome of a type test: a null check on a pointer decides its copies too.
///
/// ## Representation
///
/// - Bottom = nullptr (state_ is empty). Unique representation.
/// - Top = default State (sentinels only, no locations). Unique representation.
/// - Non-trivial = State with locations registered in the DSU.
///   The representation is NOT unique: DSU element IDs depend on insertion
///   order, orphaned elements accumulate from detach(), and DSU tree shape
///   depends on union/find history. Two TypeDomains can represent the same
///   abstract value with different internal states. This means equality
///   comparison must be semantic (compare partitions + TypeSets), not
///   structural (compare raw state).
///
/// Note on TypeSet vs TypeDomain defaults: TypeSet{} is bottom (empty bitset,
/// "no types possible"), while TypeDomain{} is top ("all types possible for
/// every location"). This asymmetry is intentional and follows from how each
/// lattice works: for TypeSet, the empty set is the strongest constraint;
/// for TypeDomain, having no registered locations means no constraints.
///
/// ## Invariants (when state_ is non-null, i.e., not bottom)
///
/// 1. Sentinels: IDs 0..7 exist. class_types[type_to_bit(te)] = {te}.
/// 2. Singleton-merging: any class with singleton TypeSet {te} has the same
///    DSU representative as sentinel type_to_bit(te). This ensures same_type()
///    is a single DSU rep comparison and join uses raw reps as partition keys.
/// 3. class_types[dsu.find(id)] is the TypeSet for id's equivalence class.
///    class_types at non-representative indices may be stale.
/// 4. ids maintains a partial bijection between live Locations and DSU IDs.
///    Same pattern as ZoneDomain's VertMap/RevMap (Variable <-> VertId).
/// 5. class_types.size() == ids.id_capacity() == dsu.size().
/// 6. No representative has an empty TypeSet (empty -> bottom).
class TypeDomain {
  public:
    TypeDomain();
    ~TypeDomain();

    TypeDomain(const TypeDomain& other);
    TypeDomain(TypeDomain&& other) noexcept;
    TypeDomain& operator=(const TypeDomain& other);
    TypeDomain& operator=(TypeDomain&& other) noexcept;

    // Lattice operations
    void operator|=(const TypeDomain& other);

    TypeDomain operator|(const TypeDomain& other) const;

    [[nodiscard]]
    std::optional<TypeDomain> meet(const TypeDomain& other) const;
    bool operator<=(const TypeDomain& other) const;
    void set_to_top();
    static TypeDomain top() { return TypeDomain{}; }
    [[nodiscard]]
    bool is_bottom() const {
        return !state_;
    }
    [[nodiscard]]
    TypeDomain widen(const TypeDomain& other) const {
        return *this | other;
    }
    [[nodiscard]]
    TypeDomain narrow(const TypeDomain& other) const;

    // Assignment

    /// `lhs` holds a copy of the value at `rhs`: it has the same type, whichever that is.
    void assign_type(const Location& lhs, const Location& rhs);
    void assign_type(const Location& lhs, TypeEncoding type);
    void assign_type(const Location& lhs, TypeSet types);

    // Constraint handling
    void restrict_to(const Location& location, TypeSet mask);
    void assume_eq(const Location& a, const Location& b);

    // Havoc
    void havoc_type(const Location& location);

    void rename(const std::vector<std::pair<Location, Location>>& renaming);

    // Query methods

    /// The types that the value at `location` may have: all of them if nothing is known, none in Bottom.
    [[nodiscard]]
    TypeSet types_of(const Location& location) const;

    [[nodiscard]]
    std::vector<TypeEncoding> iterate_types(const Location& location) const;

    [[nodiscard]]
    std::optional<TypeEncoding> get_type(const Location& location) const {
        return types_of(location).as_singleton();
    }

    /// The types of all locations in the states in which that of `location` is one of `types`.
    /// If there are none, this is Bottom, where any claim about a type is true.
    [[nodiscard]]
    TypeDomain given(const Location& location, const TypeSet types) const {
        TypeDomain res = *this;
        res.restrict_to(location, types);
        return res;
    }

    [[nodiscard]]
    bool may_have_type(const Location& location, const TypeEncoding type) const {
        return types_of(location).contains(type);
    }

    [[nodiscard]]
    bool is_initialized(const Location& location) const {
        return !may_have_type(location, T_UNINIT);
    }

    [[nodiscard]]
    bool same_type(const Location& a, const Location& b) const;

    /// Whether the value at `location` certainly has one of `types`.
    [[nodiscard]]
    bool is_in_group(const Location& location, const TypeSet types) const {
        return types_of(location).is_subset_of(types);
    }

    /// The locations this domain currently has information for. Narrowly
    /// intended for TypeToNumDomain::operator<= / operator|= helpers that
    /// need to iterate the per-location structure. For everything else,
    /// prefer `locations_with_type`. Bottom and top both return empty.
    [[nodiscard]]
    std::vector<Location> locations() const;

    /// Locations whose TypeSet contains `type`. Use this when the question
    /// is "which locations might have type T?" (e.g., havoc all packet-typed
    /// locations).
    [[nodiscard]]
    std::vector<Location> locations_with_type(TypeEncoding type) const;

    /// The locations that certainly have the same type as `location`, itself included.
    [[nodiscard]]
    std::vector<Location> locations_of_same_type(const Location& location) const;

    [[nodiscard]]
    StringInvariant to_set() const;
    friend std::ostream& operator<<(std::ostream& o, const TypeDomain& dom);

  private:
    struct State;
    std::unique_ptr<State> state_;

    void set_to_bottom();

    [[nodiscard]]
    TypeDomain join(const TypeDomain& other) const;
};

} // namespace prevail
