// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: Apache-2.0
/*******************************************************************************
 * Array expansion domain
 *
 * For a given array, map sequences of consecutive bytes to cells
 * consisting of a triple <offset, size, var> where:
 *
 * - offset is an unsigned number
 * - size is an unsigned number
 * - var is a scalar variable that represents the content of
 *   a[offset, ..., offset + size - 1]
 *
 * The domain is general enough to represent any possible sequence of
 * consecutive bytes including sequences of bytes starting at the same
 * offsets but different sizes, overlapping sequences starting at
 * different offsets, etc. However, there are some cases that have
 * been implemented in an imprecise manner:
 *
 * (1) array store/load with a non-constant index are conservatively ignored.
 * (2) array load from a cell that overlaps with other cells return top.
 ******************************************************************************/

#pragma once

#include <memory>
#include <optional>

#include "crab/bitset_domain.hpp"
#include "crab/cow.hpp"
#include "crab/location.hpp"
#include "crab/type_to_num.hpp"

namespace prevail {

/// The cells of the stack that the rest of the state may know something of, kept opaque so that callers don't depend
/// on its internals. Shared (COW) across `ArrayDomain` copies.
class StackCellRegistry;
struct Cell;
std::shared_ptr<StackCellRegistry> make_stack_cell_registry();

/// The layout of the stack: which of its bytes certainly hold numbers, and which cells are tracked.
///
/// The value of a cell is not here. A cell is a Location like a register, whose type and fields are in the
/// TypeToNumDomain. The operations below find the location for an address, and keep the two in step: a write forgets
/// every cell that it may touch.
class ArrayDomain final {
    BitsetDomain num_bytes;
    Cow<StackCellRegistry> cells_;

    /// The cell of the `width` bytes at `addr`, if both are known and it lies in the stack.
    [[nodiscard]]
    std::optional<Cell> exact_cell(const Interval& addr, const Interval& width) const;

    /// If the numeric bytes of `cell` are known, assign their value to `target`.
    static bool assign_constant(TypeToNumDomain& state, const Location& target, const Cell& cell, bool big_endian);

    void split_constants(TypeToNumDomain& state, const Cell& written, bool big_endian);

    /// Forget the values that a write of `width` bytes to `addr` may replace.
    /// Returns the cell that it certainly replaces, if there is one.
    std::optional<Cell> forget_written(TypeToNumDomain& state, const Interval& addr, const Interval& width,
                                       bool big_endian);
    void forget_numeric(const Interval& addr, const Interval& width);

  public:
    // Top at the requested size.
    explicit ArrayDomain(size_t stack_size) : num_bytes(BitsetDomain{stack_size}), cells_(make_stack_cell_registry()) {}

    [[nodiscard]]
    int total_stack_size() const {
        return gsl::narrow<int>(num_bytes.size());
    }

    explicit ArrayDomain(const BitsetDomain& num_bytes) : num_bytes(num_bytes), cells_(make_stack_cell_registry()) {}
    ArrayDomain(const ArrayDomain& other) = default;
    ArrayDomain(ArrayDomain&& other) noexcept = default;
    ArrayDomain& operator=(const ArrayDomain& other) = default;
    ArrayDomain& operator=(ArrayDomain&& other) noexcept = default;
    ~ArrayDomain() = default;

    // ArrayDomain has no bottom of its own; bottom is represented externally
    // (EbpfDomain wraps the stack in std::optional).
    void set_to_top();
    [[nodiscard]]
    bool is_top() const;

    bool operator<=(const ArrayDomain& other) const;
    bool operator==(const ArrayDomain& other) const;

    void operator|=(const ArrayDomain& other);
    void operator|=(ArrayDomain&& other);

    ArrayDomain operator|(const ArrayDomain& other) const;
    ArrayDomain operator&(const ArrayDomain& other) const;
    ArrayDomain widen(const ArrayDomain& other) const;
    ArrayDomain narrow(const ArrayDomain& other) const;

    friend std::ostream& operator<<(std::ostream& o, const ArrayDomain& dom);
    [[nodiscard]]
    StringInvariant to_set() const;

    [[nodiscard]]
    bool all_num_width(const Interval& index, const Interval& width) const;
    [[nodiscard]]
    bool all_num_lb_ub(const Interval& lb, const Interval& ub) const;
    /// The number of bytes that certainly hold numbers, from any address in `offset` upwards.
    [[nodiscard]]
    int min_all_num_size(const Interval& offset) const;

    /// The `width` bytes at `addr`, if they are one cell. What it holds is in the state, and may be unknown.
    [[nodiscard]]
    std::optional<Location> find_cell(const Interval& addr, const Interval& width) const;

    /// Let `target` hold the value of the `width` bytes at `addr`. `is_num` says that they are known to hold numbers.
    void load(TypeToNumDomain& state, const Location& target, const Interval& addr, int width, bool is_num,
              bool big_endian);

    /// The `width` bytes at `addr` are replaced by a value, which is certainly a number if `is_num`.
    /// Returns the location of that value, for the caller to assign to, unless the address is not known.
    std::optional<Location> store(TypeToNumDomain& state, const Interval& addr, int width, bool is_num,
                                  bool big_endian);

    /// The `width` bytes at `addr` are replaced by numbers of which nothing is known: all of them if `surely`, and
    /// otherwise any of them.
    void store_numbers(TypeToNumDomain& state, const Interval& addr, const Interval& width, bool surely,
                       bool big_endian);

    /// The `width` bytes at `addr` may hold anything.
    void havoc(TypeToNumDomain& state, const Interval& addr, const Interval& width, bool big_endian);

    /// The bytes [lb, lb + width) hold numbers.
    void initialize_numbers(int lb, int width);

    /// Something is known of the value at `cell`, so a write to any of its bytes must forget it. This is for
    /// a state that is described from outside; load() and store() see to the cells that they use.
    void track(const Location& cell);
};

} // namespace prevail
