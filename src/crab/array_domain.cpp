// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "boost/endian/conversion.hpp"
#include <gsl/narrow>
#include <map>

#include "arith/dsl_syntax.hpp"
#include "config.hpp"
#include "crab/array_domain.hpp"
#include "crab_utils/num_safety.hpp"

#include <ranges>

namespace prevail {

using Index = uint64_t;

using offset_t = Index;

// The bytes [offset, offset + size) of the stack.
struct Cell final {
    offset_t offset{};
    unsigned size{};

    bool operator==(const Cell&) const = default;
    auto operator<=>(const Cell&) const = default;

    // Return true if [o, o + sz) definitely overlaps with the cell.
    // Offsets are bounded by total_stack_size, so wraparound cannot occur.
    [[nodiscard]]
    bool overlap(const offset_t o, const unsigned sz) const {
        assert(sz > 0 && "overlap query with zero width");
        return offset < o + sz && o < offset + size;
    }

    [[nodiscard]]
    Location location() const {
        return Location::cell(offset, size);
    }
};

static Interval cell_to_interval(const offset_t o, const unsigned size) {
    const Number lb{gsl::narrow<int>(o)};
    return {lb, lb + size - 1};
}

// Return true if [symb_lb, symb_ub] may overlap with the cell,
// where symb_lb and symb_ub are not constant expressions.
static bool symbolic_overlap(const Cell& c, const Interval& range) {
    return !(cell_to_interval(c.offset, c.size) & range).is_bottom();
}

// The cells of the stack that have a location in the rest of the state. Every one that a write may change must be in
// here when it is written, so that what is known of its old value is forgotten. Which cells there are says nothing of
// their values, so a cell more than necessary does no harm.
//
// std::map/std::set are used deliberately: empirically, the median collection holds ~3 cells,
// overlap queries hit <5% of the time, and the entire offset map is <1% of verifier runtime.
// At these sizes, specialized data structures (patricia tries, flat sorted vectors) show no
// macro-level improvement while adding complexity or external dependencies.
class StackCellRegistry final {
    using cell_set_t = std::set<Cell>;

    std::map<offset_t, cell_set_t> _map;

  public:
    void insert(const Cell& c) { _map[c.offset].insert(c); }

    void remove(const Cell& c) {
        if (const auto it = _map.find(c.offset); it != _map.end()) {
            it->second.erase(c);
            if (it->second.empty()) {
                _map.erase(it);
            }
        }
    }

    [[nodiscard]]
    bool contains(const Cell& c) const {
        const auto it = _map.find(c.offset);
        return it != _map.end() && it->second.contains(c);
    }

    // All cells that overlap with `c`, other than `c` itself.
    [[nodiscard]]
    std::vector<Cell> get_overlap_cells(const Cell& c) const;

    // All cells that may overlap with bytes in `range`, whose bounds are inclusive.
    [[nodiscard]]
    std::vector<Cell> get_overlap_cells_symbolic_offset(const Interval& range) const;

    void merge_from(const StackCellRegistry& other) {
        if (this == &other) {
            return;
        }
        for (const auto& [offset, cells] : other._map) {
            _map[offset].insert(cells.begin(), cells.end());
        }
    }
};

[[nodiscard]]
std::vector<Cell> StackCellRegistry::get_overlap_cells_symbolic_offset(const Interval& range) const {
    std::vector<Cell> out;
    for (const auto& o_cells : _map | std::views::values) {
        // All cells in o_cells have the same offset. They only differ in the size.
        // If the largest cell overlaps with [offset, offset + size)
        // then the rest of cells are considered to overlap.
        // This is an over-approximation because [offset, offset+size) can overlap
        // with the largest cell, but it doesn't necessarily overlap with smaller cells.
        // For efficiency, we assume it overlaps with all.
        // Cells are sorted by (offset, size); last element has the largest size.
        if (!o_cells.empty() && symbolic_overlap(*o_cells.rbegin(), range)) {
            out.insert(out.end(), o_cells.begin(), o_cells.end());
        }
    }
    return out;
}

std::vector<Cell> StackCellRegistry::get_overlap_cells(const Cell& c) const {
    std::vector<Cell> out;

    // Search backwards: cells at offsets <= c.offset that might extend into c.
    // We cannot break early: a bucket with small cells may not overlap while an
    // earlier bucket with larger cells does (e.g., Cell(48,8) overlaps [54,56)
    // but Cell(50,2) does not). The map is tiny (~3 entries) so this is fine.
    for (auto it = _map.upper_bound(c.offset); it != _map.begin();) {
        --it;
        for (const Cell& x : it->second) {
            if (x.overlap(c.offset, c.size) && x != c) {
                out.push_back(x);
            }
        }
    }

    // Search forwards: cells at offsets > c.offset that start within c.
    // Early break is safe here: if no cell at offset k overlaps, then k >= c.offset + c.size,
    // and all subsequent offsets are even larger, so they cannot overlap either.
    // No duplicates: backward and forward scans visit disjoint key ranges.
    for (auto it = _map.upper_bound(c.offset); it != _map.end(); ++it) {
        bool any_overlap = false;
        for (const Cell& x : it->second) {
            if (x.overlap(c.offset, c.size)) {
                out.push_back(x);
                any_overlap = true;
            }
        }
        if (!any_overlap) {
            break;
        }
    }

    return out;
}

std::shared_ptr<StackCellRegistry> make_stack_cell_registry() { return std::make_shared<StackCellRegistry>(); }

void ArrayDomain::initialize_numbers(const int lb, const int width) { num_bytes.reset(lb, width); }

void ArrayDomain::track(const Location& cell) {
    if (const auto range = cell.cell_range()) {
        cells_.get_mutable().insert({range->first, gsl::narrow<unsigned>(range->second)});
    }
}

// The bytes of the stack that a write of `width` bytes to `index` may touch, as [lb, ub).
static std::optional<std::tuple<int, int>> as_numbytes_range(const Interval& index, const Interval& width,
                                                             const int stack_size) {
    const Interval bounded_range = Interval{0, stack_size} & (index | (index + width));
    if (bounded_range.is_bottom()) {
        return {};
    }
    const auto bounds = bounded_range.pair<int>();
    const auto [lb, ub] = bounds;
    if (lb >= ub) {
        return {};
    }
    return bounds;
}

bool ArrayDomain::all_num_lb_ub(const Interval& lb, const Interval& ub) const {
    const Interval range = lb | ub;
    // No byte outside the stack window is known to be a number.
    if (range.is_bottom() || !(range <= Interval{0, total_stack_size()})) {
        return false;
    }
    const auto [min_lb, max_ub] = range.pair<int>();
    return min_lb < max_ub && this->num_bytes.all_num(min_lb, max_ub);
}

bool ArrayDomain::all_num_width(const Interval& index, const Interval& width) const {
    return all_num_lb_ub(index, index + width);
}

// Get the number of bytes, starting at offset, that are known to be numbers.
int ArrayDomain::min_all_num_size(const Interval& offset) const {
    // No byte outside the stack window is known to be a number, so an offset that may
    // fall outside it has no numeric size. Bounding the offsets by the window (rather
    // than by int32_t) also keeps ub - lb from overflowing when the bounds are more
    // than 2^31 apart, which used to yield a huge bogus size.
    if (offset.is_bottom() || !(offset <= Interval{0, total_stack_size()})) {
        return 0;
    }
    const auto [lb, ub] = offset.pair<int>();
    return std::max(0, this->num_bytes.all_num_width(lb) - (ub - lb));
}

// Get one byte of a value.
static std::optional<uint8_t> get_value_byte(const TypeToNumDomain& state, const offset_t o, const int width,
                                             const bool big_endian) {
    const Variable v = Location::cell((o / width) * width, width)[DataKind::svalues];
    const std::optional<Number> t = state.eval_interval(v).singleton();
    // Zone closure can pin a cell's svalue to a number outside the 64-bit range. Such a number
    // has no byte representation: treat the byte as unknown.
    if (!t || !t->fits_cast_to<Index>()) {
        return {};
    }
    Index n = t->cast_to<Index>();

    // Convert value to bytes of the appropriate endian-ness.
    switch (width) {
    case sizeof(uint8_t): break;
    case sizeof(uint16_t):
        if (big_endian) {
            n = boost::endian::native_to_big<uint16_t>(n);
        } else {
            n = boost::endian::native_to_little<uint16_t>(n);
        }
        break;
    case sizeof(uint32_t):
        if (big_endian) {
            n = boost::endian::native_to_big<uint32_t>(n);
        } else {
            n = boost::endian::native_to_little<uint32_t>(n);
        }
        break;
    case sizeof(Index):
        if (big_endian) {
            n = boost::endian::native_to_big<Index>(n);
        } else {
            n = boost::endian::native_to_little<Index>(n);
        }
        break;
    default: CRAB_ERROR("Unexpected width ", width);
    }
    std::array<uint8_t, sizeof(Index)> bytes{};
    std::memcpy(bytes.data(), &n, sizeof(n));
    return bytes[o % width];
}

// The numeric bytes of a cell, if each of them is known: from cells of any size that hold a constant.
static std::optional<std::vector<uint8_t>> get_value_bytes(const TypeToNumDomain& state, const Cell& cell,
                                                           const bool big_endian) {
    std::vector<uint8_t> bytes;
    for (offset_t o = cell.offset; o < cell.offset + cell.size; o++) {
        std::optional<uint8_t> byte;
        for (const int width : {8, 4, 2, 1}) {
            if (!byte) {
                byte = get_value_byte(state, o, width, big_endian);
            }
        }
        if (!byte) {
            return {};
        }
        bytes.push_back(*byte);
    }
    return bytes;
}

// The number that `bytes` hold, zero-extended.
static uint64_t number_of_bytes(const std::vector<uint8_t>& bytes, const bool big_endian) {
    uint64_t n = 0;
    for (size_t i = 0; i < bytes.size(); i++) {
        n = n << 8 | bytes[big_endian ? i : bytes.size() - 1 - i];
    }
    return n;
}

static bool is_load_width(const unsigned width) { return width == 1 || width == 2 || width == 4 || width == 8; }

std::optional<Cell> ArrayDomain::exact_cell(const Interval& addr, const Interval& width) const {
    const auto offset = addr.singleton();
    const auto size = width.singleton();
    if (!offset || !size || *offset < 0 || *size <= 0 || *offset + *size > total_stack_size()) {
        return {};
    }
    return Cell{offset->narrow<offset_t>(), size->narrow<unsigned>()};
}

std::optional<Location> ArrayDomain::find_cell(const Interval& addr, const Interval& width) const {
    const auto cell = exact_cell(addr, width);
    if (!cell || !cells_->contains(*cell)) {
        return {};
    }
    return cell->location();
}

bool ArrayDomain::assign_constant(TypeToNumDomain& state, const Location& target, const Cell& cell,
                                  const bool big_endian) {
    if (!is_load_width(cell.size)) {
        return false;
    }
    const auto bytes = get_value_bytes(state, cell, big_endian);
    if (!bytes) {
        return false;
    }
    const uint64_t n = number_of_bytes(*bytes, big_endian);
    state.assign_number(target);
    // Only a number that fills the register can be negative.
    state.assign(target[DataKind::svalues], cell.size == 8 ? Number{to_signed(n)} : Number{n});
    state.assign(target[DataKind::uvalues], Number{n});
    return true;
}

void ArrayDomain::load(TypeToNumDomain& state, const Location& target, const Interval& addr, const int width,
                       const bool is_num, const bool big_endian) {
    const auto cell = exact_cell(addr, Interval{width});
    // Only a whole register holds a pointer.
    if (cell && (is_num ? is_load_width(cell->size) : cell->size == 8)) {
        if (!cells_->contains(*cell)) {
            if (is_num && assign_constant(state, target, *cell, big_endian)) {
                return;
            }
            // Nothing is known of this value, but it is what the next load of these bytes yields, so name it. If the
            // cell overlaps others, how their values are related is not known either.
            // TODO: we can apply here "Value Recomposition" a la Mine'06 (https://arxiv.org/pdf/cs/0703074.pdf)
            //    to construct values of some type from a sequence of bytes.
            cells_.get_mutable().insert(*cell);
        }
        if (is_num) {
            // What num_bytes knows of the bytes, let the state know of the cell.
            state.restrict_to(cell->location(), TS_NUM);
        }
        state.assign(target, cell->location());
        return;
    }
    if (is_num) {
        state.assign_number(target);
    } else {
        state.havoc(target);
    }
}

// Before bytes in the middle of a cell are written, make cells of those before and after them, if it holds a constant.
void ArrayDomain::split_constants(TypeToNumDomain& state, const Cell& written, const bool big_endian) {
    for (const Cell& c : cells_->get_overlap_cells(written)) {
        const offset_t end = c.offset + c.size;
        if (!num_bytes.all_num(gsl::narrow<int>(c.offset), gsl::narrow<int>(end))) {
            continue;
        }
        const offset_t written_end = written.offset + written.size;
        for (const auto& [from, to] : {std::pair{c.offset, written.offset}, std::pair{written_end, end}}) {
            if (from < to) {
                const Cell part{from, gsl::narrow<unsigned>(to - from)};
                if (!cells_->contains(part) && assign_constant(state, part.location(), part, big_endian)) {
                    cells_.get_mutable().insert(part);
                }
            }
        }
    }
}

std::optional<Cell> ArrayDomain::forget_written(TypeToNumDomain& state, const Interval& addr, const Interval& width,
                                                const bool big_endian) {
    const auto exact = exact_cell(addr, width);
    std::vector<Cell> cells;
    if (exact) {
        split_constants(state, *exact, big_endian);
        cells = cells_->get_overlap_cells(*exact);
        cells.push_back(*exact);
    } else if (width.singleton() != Number{0}) {
        // The write covers `width` bytes, a count that is not negative (ValidSize enforces this for dynamic helper
        // widths), from one of the addresses. The last of them is at addr + width - 1: symbolic_overlap expects an
        // inclusive interval. This is also right for an address below the stack, where there are no cells: [-8, -8]
        // with width 8 touches [-8, -1], while offset -4 with width 8 may touch [0, 3].
        cells = cells_->get_overlap_cells_symbolic_offset(addr | (addr + width - Interval{1}));
    }
    for (const Cell& c : cells) {
        state.havoc(c.location());
        cells_.get_mutable().remove(c);
    }
    return exact;
}

void ArrayDomain::forget_numeric(const Interval& addr, const Interval& width) {
    if (const auto range = as_numbytes_range(addr, width, total_stack_size())) {
        const auto [lb, ub] = *range;
        num_bytes.havoc(lb, ub - lb);
    }
}

std::optional<Location> ArrayDomain::store(TypeToNumDomain& state, const Interval& addr, const int width,
                                           const bool is_num, const bool big_endian) {
    const auto cell = forget_written(state, addr, Interval{width}, big_endian);
    if (!is_num) {
        forget_numeric(addr, Interval{width});
    }
    if (!cell) {
        // Any of the bytes may have been written. Those that were numeric and may have been replaced by a number are
        // numeric still.
        return {};
    }
    if (is_num) {
        num_bytes.reset(cell->offset, gsl::narrow<int>(cell->size));
    }
    cells_.get_mutable().insert(*cell);
    return cell->location();
}

void ArrayDomain::store_numbers(TypeToNumDomain& state, const Interval& addr, const Interval& width, const bool surely,
                                const bool big_endian) {
    // A byte that may or may not be written holds a number afterwards if it did before.
    if (const auto cell = forget_written(state, addr, width, big_endian); cell && surely) {
        num_bytes.reset(cell->offset, gsl::narrow<int>(cell->size));
    }
}

void ArrayDomain::havoc(TypeToNumDomain& state, const Interval& addr, const Interval& width, const bool big_endian) {
    forget_written(state, addr, width, big_endian);
    forget_numeric(addr, width);
}

void ArrayDomain::set_to_top() { num_bytes.set_to_top(); }

bool ArrayDomain::is_top() const { return num_bytes.is_top(); }

StringInvariant ArrayDomain::to_set() const { return num_bytes.to_set(); }

bool ArrayDomain::operator<=(const ArrayDomain& other) const { return num_bytes <= other.num_bytes; }

bool ArrayDomain::operator==(const ArrayDomain& other) const { return num_bytes == other.num_bytes; }

void ArrayDomain::operator|=(const ArrayDomain& other) {
    num_bytes |= other.num_bytes;
    cells_.get_mutable().merge_from(*other.cells_);
}

void ArrayDomain::operator|=(ArrayDomain&& other) {
    num_bytes |= std::move(other.num_bytes);
    cells_.get_mutable().merge_from(*other.cells_);
}

// Lattice combinators build a fresh ArrayDomain whose cells map is the union of
// both sides' cells. What is known of their values is up to the join of the rest
// of the state. A cell is named by its bytes, so the two sides agree on its location.
ArrayDomain ArrayDomain::operator|(const ArrayDomain& other) const {
    ArrayDomain res{num_bytes | other.num_bytes};
    res.cells_.get_mutable().merge_from(*cells_);
    res.cells_.get_mutable().merge_from(*other.cells_);
    return res;
}

ArrayDomain ArrayDomain::operator&(const ArrayDomain& other) const {
    ArrayDomain res{num_bytes & other.num_bytes};
    res.cells_.get_mutable().merge_from(*cells_);
    res.cells_.get_mutable().merge_from(*other.cells_);
    return res;
}

ArrayDomain ArrayDomain::widen(const ArrayDomain& other) const {
    ArrayDomain res{num_bytes | other.num_bytes};
    res.cells_.get_mutable().merge_from(*cells_);
    res.cells_.get_mutable().merge_from(*other.cells_);
    return res;
}

ArrayDomain ArrayDomain::narrow(const ArrayDomain& other) const {
    ArrayDomain res{num_bytes & other.num_bytes};
    res.cells_.get_mutable().merge_from(*cells_);
    res.cells_.get_mutable().merge_from(*other.cells_);
    return res;
}

std::ostream& operator<<(std::ostream& o, const ArrayDomain& dom) { return o << dom.num_bytes; }
} // namespace prevail
