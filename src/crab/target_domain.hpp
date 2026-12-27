// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <iosfwd>
#include <map>
#include <utility>
#include <vector>

#include "crab/location.hpp"
#include "crab/type_domain.hpp"
#include "crab/type_encoding.hpp"
#include "string_constraints.hpp"

namespace prevail {

/// The types whose values refer to something that the program names, its target: a map, by the number of its
/// descriptor, or a function, by the label of its first instruction.
///
/// These numbers are names. Two of them can be told apart, and nothing else: map 2 does not lie between map 1 and
/// map 3 in any way that matters. So what is known of a target is a set, and not a range of the numeric domain.
inline const TypeSet TS_REFERENCE{T_MAP, T_MAP_PROGRAMS, T_FUNC};

/** Which targets the value at each location may refer to, where it has a type of TS_REFERENCE.
 *
 * Like a numeric field (see TypeToNumDomain), a set belongs to one of the types that a location may have, and says
 * nothing of the states in which the value has another: "if r1 is a map, it is map 1 or map 3". The types are not
 * kept here. The operations that need them get them as arguments.
 *
 * A set that is missing means that the target is unknown. No set is empty.
 *
 * A map descriptor is a shape, not the identity of a map: a lookup in a map of maps gives the descriptor of the
 * inner-map template, whichever map the slot holds. So equal targets do not make two pointers equal, and different ones
 * do not make them different.
 *
 * Widening is the join. A chain of joins is finite, since a set can only grow, to at most MAX_TARGETS, and then become
 * unknown, which it stays; and a type that a location did not have before is new only once.
 */
class TargetDomain final {
  public:
    /// Sorted, without duplicates, and not empty.
    using Targets = std::vector<int32_t>;

    /// A larger set is forgotten: the target is then unknown, and an instruction that needs to know it is rejected.
    /// This is the number of maps that Linux lets a whole program use (MAX_USED_MAPS), so it is no obstacle to a
    /// program that Linux would load. It bounds the size of a state, and the work of an instruction that checks every
    /// target.
    static constexpr size_t MAX_TARGETS = 64;

    /// What a location refers to in one of its types.
    using Reference = std::pair<Location, TypeEncoding>;

    /// The targets of the value at `location` where it is a `type`, or nullptr if they are unknown.
    [[nodiscard]]
    const Targets* find(const Location& location, TypeEncoding type) const;

    /// Let the value at `location` refer to one of `targets` where it is a `type`.
    void set(const Location& location, TypeEncoding type, Targets targets);

    void forget(const Location& location, TypeSet types);

    /// `lhs`, of which nothing is known, gets the targets of `rhs`.
    void copy(const Location& lhs, const Location& rhs);

    void rename(const std::vector<std::pair<Location, Location>>& renaming);

    /// The targets where one state or the other holds. Where the value cannot have the type in one of them, the other
    /// one alone tells.
    [[nodiscard]]
    TargetDomain join(const TypeDomain& types, const TargetDomain& other, const TypeDomain& other_types) const;

    /// The targets where both states hold. If they agree on none, the value does not have the type in any such state:
    /// this is added to `refuted`.
    [[nodiscard]]
    TargetDomain meet(const TargetDomain& other, std::vector<Reference>& refuted) const;

    /// Whether `other` allows every target that is allowed here, where the types of the locations are `types`.
    [[nodiscard]]
    bool is_included_in(const TypeDomain& types, const TargetDomain& other) const;

    [[nodiscard]]
    bool is_top() const {
        return targets_.empty();
    }

    /// For example, r1.map_fd=1 or r1.map_fd in {1, 3}: a set is named by its type.
    [[nodiscard]]
    StringInvariant to_set() const;

  private:
    std::map<Reference, Targets> targets_;
};

} // namespace prevail
