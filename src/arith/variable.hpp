// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <iosfwd>

namespace prevail {

// Wrapper for typed variables used by the abstract domains and linear_constraints.
// Being a class (instead of a type alias) enables overloading in dsl_syntax
//
// A Variable is an id that says what the variable describes: a field of a location (see Location, which has the
// layout), or a quantity of the program as a whole, such as the packet size. Most ids are descriptions in full. They
// are the same on every thread, and are ordered as what they describe.
//
// The others have the highest bit set. They describe something that the analyzed program names, a register saved at a
// call site or the counter of a loop, and hold the index of that name in the thread's VariableRegistry. The index says
// when the thread first met the name, which depends on every program the thread has analysed. So it identifies the
// name and nothing else may be read from it: such variables are ordered by name.
//
// An analysis must not depend on what its thread analysed before, so variables are not hashed by id either: the
// iteration order of a hashed container would follow the indices.
class Variable final {
    friend class Location;
    friend class VariableRegistry;
    uint64_t _id;

    explicit constexpr Variable(const uint64_t id) : _id(id) {}

    static constexpr uint64_t named = uint64_t{1} << 63;

    [[nodiscard]]
    bool is_named() const {
        return (_id & named) != 0;
    }

    // The order of two variables that are both known by name: VariableRegistry::precedes of the thread's registry.
    static bool named_precedes(Variable a, Variable b);

  public:
    bool operator==(const Variable o) const { return _id == o._id; }

    bool operator!=(const Variable o) const { return (!(operator==(o))); }

    // The order of the ordered containers of variables (flat_map, std::map, std::set), which is the order in which
    // the domains visit variables and number them. It is VariableRegistry::precedes: an order on what the
    // variables describe, the same whatever the thread has analysed before.
    bool operator<(const Variable o) const {
        if (is_named() && o.is_named()) {
            return named_precedes(*this, o);
        }
        return _id < o._id;
    }

    friend std::ostream& operator<<(std::ostream& o, const Variable& v);
}; // class Variable

} // namespace prevail
