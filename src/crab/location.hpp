// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <compare>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string>
#include <utility>

#include "arith/variable.hpp"
#include "crab/type_encoding.hpp"
#include "ir/syntax.hpp"

namespace prevail {

/// A place that holds one value of the analyzed program: a register, a cell of the stack, or a register that a call
/// has saved for its caller.
///
/// A value has a type, and what else there is to say about it depends on the type: a number has a value, a pointer
/// into the packet has an offset. So the domains describe a location by the set of types it may have (TypeDomain),
/// and by one numeric variable for each field of each type (see type_to_kinds). `location[kind]` is that variable.
///
/// A location is a name, not a value: it identifies the same place in every abstract state. Its code is a function of
/// what it names, so that naming a location or one of its fields costs nothing. Only the call sites of saved registers
/// are numbered, by the VariableRegistry, and that number depends on what the thread analyzed before. So it is used to
/// tell call sites apart, and never to order them.
class Location final {
    friend class VariableRegistry;

    // A variable is a location and a field of it, packed as [ space : 3 | place : 56 | field : 5 ].
    static constexpr int FIELD_BITS = 5;
    static constexpr int PLACE_BITS = 56;
    static constexpr int CELL_SIZE_BITS = 28;
    static constexpr int REG_BITS = 8;
    static_assert(static_cast<int>(KIND_MAX) < 1 << FIELD_BITS);

    // In the order of the variables. A place in the last two spaces holds the index of a name, and is not to be
    // compared as a number. They are those with the highest bit set (see Variable::named).
    enum class Space : uint64_t { reg = 0, quantity = 1, cell = 2, saved_reg = 4, loop_counter = 5 };

    uint64_t code_;

    constexpr Location(const Space space, const uint64_t place)
        : code_{static_cast<uint64_t>(space) << PLACE_BITS | place} {}

    [[nodiscard]]
    constexpr Space space() const {
        return static_cast<Space>(code_ >> PLACE_BITS);
    }
    [[nodiscard]]
    constexpr uint64_t place() const {
        return code_ & ((uint64_t{1} << PLACE_BITS) - 1);
    }

    // The order of two saved registers: VariableRegistry::compare of the thread's registry.
    static std::strong_ordering compare_named(const Location& a, const Location& b);

  public:
    // Implicit: a register is a location.
    constexpr Location(const Reg& reg) : Location{Space::reg, reg.v} {}

    /// The `size` bytes of the stack that start at `offset`.
    static Location cell(uint64_t offset, uint64_t size);

    /// The variable for one field of the value at this location.
    [[nodiscard]]
    Variable operator[](const DataKind kind) const {
        return Variable{code_ << FIELD_BITS | static_cast<uint64_t>(kind)};
    }

    /// The offset and the size of a cell of the stack, or nothing for any other location.
    [[nodiscard]]
    std::optional<std::pair<uint64_t, uint64_t>> cell_range() const {
        if (space() != Space::cell) {
            return {};
        }
        return std::pair{place() >> CELL_SIZE_BITS, place() & ((uint64_t{1} << CELL_SIZE_BITS) - 1)};
    }

    bool operator==(const Location&) const = default;

    /// The order of ordered containers of locations, and so the order in which the domains visit them. It is
    /// VariableRegistry::compare: an order on what the locations name, the same whatever the thread analyzed before.
    std::strong_ordering operator<=>(const Location& other) const {
        if (space() == Space::saved_reg && other.space() == Space::saved_reg) {
            return compare_named(*this, other);
        }
        return code_ <=> other.code_;
    }

    /// The location that `v` describes, unless `v` is a quantity of the program as a whole, such as the packet size.
    static std::optional<Location> of(Variable v);

    /// The field that `v` is of its location, if it has one.
    static std::optional<DataKind> kind_of(Variable v);
};

/// The name of a location in invariants, such as r1, s[4088...4095] or 12/r6.
std::string to_string(const Location& location);
std::ostream& operator<<(std::ostream& os, const Location& location);

/// The name in invariants of the type of a location, such as r1.type.
std::string type_name(const Location& location);

} // namespace prevail
