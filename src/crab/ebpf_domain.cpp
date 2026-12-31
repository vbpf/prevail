// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// This file is eBPF-specific, not derived from CRAB.

#include <limits>
#include <optional>
#include <ranges>
#include <utility>
#include <vector>

#include "boost/endian/conversion.hpp"

#include "arith/dsl_syntax.hpp"
#include "config.hpp"
#include "crab/array_domain.hpp"
#include "crab/ebpf_domain.hpp"
#include "crab/var_registry.hpp"
#include "crab_utils/num_safety.hpp"
#include "ir/unmarshal.hpp"

namespace prevail {

StringInvariant EbpfDomain::to_set() const {
    if (!stack) {
        return StringInvariant::bottom();
    }
    return state.to_set() + stack->to_set();
}

std::optional<int64_t> EbpfDomain::get_stack_offset(const Reg& reg) const {
    // Only return an offset when the register is *definitely* a stack pointer,
    // not just possibly one. This ensures we don't misclassify memory deps.
    if (state.get_type(reg) != T_STACK) {
        return std::nullopt;
    }
    const auto offset = state.eval_interval(reg_pack(reg).stack_offset);
    // Pointer arithmetic does not wrap stack_offset and deps are collected before the
    // access is bounds-checked, so the singleton may exceed any machine integer. Any
    // offset that can pass valid_access fits in 32 bits; report nothing otherwise so
    // callers can rebase it with int64_t arithmetic.
    if (const auto singleton = offset.singleton(); singleton && singleton->fits<int32_t>()) {
        return singleton->narrow<int32_t>();
    }
    return std::nullopt;
}

EbpfDomain EbpfDomain::top(const AnalysisContext& context) {
    return top(to_unsigned(context.runtime().total_stack_size()));
}

EbpfDomain EbpfDomain::top(const size_t total_stack_size) {
    return EbpfDomain{TypeToNumDomain::top(), ArrayDomain{total_stack_size}};
}

EbpfDomain EbpfDomain::bottom() { return EbpfDomain{}; }

// Default EbpfDomain is bottom: state is explicitly bottom, stack is nullopt.
// This keeps the "bottom reduces all fields to bottom" invariant and avoids
// the thread-local read that a default-constructed ArrayDomain would do.
EbpfDomain::EbpfDomain() : state(TypeToNumDomain::bottom()), stack(std::nullopt) {}

EbpfDomain::EbpfDomain(TypeToNumDomain state, ArrayDomain stack) : state(std::move(state)), stack(std::move(stack)) {}

void EbpfDomain::set_to_bottom() {
    state.set_to_bottom();
    stack.reset();
}

bool EbpfDomain::is_bottom() const { return state.is_bottom(); }

bool EbpfDomain::is_top() const { return stack && state.is_top() && stack->is_top(); }

bool EbpfDomain::operator<=(const EbpfDomain& other) const {
    // Bottom is below everything. Short-circuit so we don't dereference a nullopt stack.
    if (is_bottom()) {
        return true;
    }
    if (other.is_bottom()) {
        return false;
    }
    if (!(*stack <= *other.stack)) {
        return false;
    }
    return state <= other.state;
}

bool EbpfDomain::operator<=(EbpfDomain&& other) const {
    if (is_bottom()) {
        return true;
    }
    if (other.is_bottom()) {
        return false;
    }
    if (!(*stack <= *other.stack)) {
        return false;
    }
    return state <= std::move(other.state);
}

void EbpfDomain::operator|=(EbpfDomain&& other) {
    if (other.is_bottom()) {
        return;
    }
    if (is_bottom()) {
        *this = std::move(other);
        return;
    }
    *stack |= std::move(*other.stack);
    state |= std::move(other.state);
}

void EbpfDomain::operator|=(const EbpfDomain& other) {
    if (other.is_bottom()) {
        return;
    }
    if (is_bottom()) {
        *this = other;
        return;
    }
    *stack |= *other.stack;
    state |= other.state;
}

EbpfDomain EbpfDomain::operator|(EbpfDomain&& other) const {
    if (other.is_bottom()) {
        return *this;
    }
    if (is_bottom()) {
        return std::move(other);
    }
    other |= *this;
    return other;
}

EbpfDomain EbpfDomain::operator|(const EbpfDomain& other) const& {
    if (other.is_bottom()) {
        return *this;
    }
    if (is_bottom()) {
        return other;
    }
    EbpfDomain res{other};
    res |= *this;
    return res;
}

EbpfDomain EbpfDomain::operator|(const EbpfDomain& other) && {
    if (other.is_bottom()) {
        return std::move(*this);
    }
    if (is_bottom()) {
        return other;
    }
    *this |= other;
    return std::move(*this);
}

EbpfDomain EbpfDomain::operator&(const EbpfDomain& other) const {
    if (is_bottom() || other.is_bottom()) {
        return bottom();
    }
    auto res_state = state & other.state;
    if (res_state.is_bottom()) {
        return bottom();
    }
    return EbpfDomain{std::move(res_state), *stack & *other.stack};
}

EbpfDomain EbpfDomain::calculate_constant_limits(const AnalysisContext& context,
                                                 const std::span<const Variable> loop_counters) {
    EbpfDomain inv = top(context);
    using namespace dsl_syntax;
    for (const int i : {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}) {
        const auto r = reg_pack(i);
        inv.add_unguarded(r.svalue <= std::numeric_limits<int32_t>::max());
        inv.add_unguarded(r.svalue >= std::numeric_limits<int32_t>::min());
        inv.add_unguarded(r.uvalue <= std::numeric_limits<uint32_t>::max());
        inv.add_unguarded(r.uvalue >= 0);
        inv.add_unguarded(r.stack_offset <= context.runtime().total_stack_size());
        inv.add_unguarded(r.stack_offset >= 0);
        inv.add_unguarded(r.shared_offset <= r.shared_region_size);
        inv.add_unguarded(r.shared_offset >= 0);
        inv.add_unguarded(r.packet_offset <= variable_registry.packet_size());
        inv.add_unguarded(r.packet_offset >= 0);
        for (const Variable counter : loop_counters) {
            inv.add_unguarded(counter <= std::numeric_limits<int32_t>::max());
            inv.add_unguarded(counter >= 0);
            inv.add_unguarded(counter <= r.svalue);
        }
    }
    return inv;
}

EbpfDomain EbpfDomain::widen(const EbpfDomain& other) const {
    if (is_bottom()) {
        return other;
    }
    if (other.is_bottom()) {
        return *this;
    }
    return EbpfDomain{this->state.widen(other.state), stack->widen(*other.stack)};
}

EbpfDomain EbpfDomain::narrow(const EbpfDomain& other) const {
    if (is_bottom() || other.is_bottom()) {
        return bottom();
    }
    return EbpfDomain{state.narrow(other.state), *stack & *other.stack};
}

void EbpfDomain::normalize() {
    if (state.is_bottom()) {
        stack.reset();
    }
}

void EbpfDomain::track(const Location& location) {
    if (stack) {
        stack->track(location);
    }
}

void EbpfDomain::add_unguarded(const LinearConstraint& cst) {
    state.add_unguarded(cst);
    for (const Variable& v : cst.expression().variable_terms() | std::views::keys) {
        if (const auto location = Location::of(v)) {
            track(*location);
        }
    }
    normalize();
}

void EbpfDomain::assume_eq_types(const Location& a, const Location& b) {
    state.assume_eq_types(a, b);
    normalize();
}

void EbpfDomain::restrict_to(const Location& location, const TypeSet types) {
    state.restrict_to(location, types);
    normalize();
}

bool EbpfDomain::holds_numbers(const Reg& reg, const int offset, const LinearExpression& width) const {
    using namespace dsl_syntax;
    const auto pointer = reg_pack(reg);
    const LinearExpression addr = pointer.stack_offset + offset;
    if (stack->all_num_lb_ub(state.eval_interval(addr), state.eval_interval(addr + width))) {
        return true;
    }
    // stack_numeric_size counts numeric bytes from stack_offset upwards, while the access starts `offset`
    // bytes away from it: it says nothing about the bytes below, and only size - offset bytes remain above.
    return offset >= 0 && state.entail(width <= pointer.stack_numeric_size - offset);
}

bool EbpfDomain::holds_value(const Reg& reg, const int offset, const LinearExpression& width) const {
    using namespace dsl_syntax;
    const auto cell =
        stack->find_cell(state.eval_interval(reg_pack(reg).stack_offset + offset), state.eval_interval(width));
    return cell && state.is_initialized(*cell);
}

// If more bytes are known to be numeric from the stack pointer at `location` upwards than its stack_numeric_size says,
// record that.
//
// Invariant: every constraint on a stack_numeric_size held by the numeric domain is true of N, the length of the run of
// numeric bytes that starts at the stack_offset of the same location. The domain keeps no constant upper bound on these
// variables (is_min_only), since a constant is only ever proved as a lower bound on N, but it does keep relations
// between them, such as the equality a copy creates. Join, meet and widening are sound for such true facts, so the
// transfer functions must not record a relation that can be false.
//
// The relations follow from N2 = N1 - n for two pointers n bytes apart, 0 <= n <= N1. Writing numbers only makes runs
// longer, and then the n bytes between the pointers are still numeric, so such a relation stays true. That is why
// a bound that is already as good may stay as it is. It can be better than what the bytes show: in a state in which
// only some alternatives have a stack pointer here, the bytes are those that are numeric in all of them.
void EbpfDomain::raise_stack_numeric_size(const Location& location) {
    const Variable size = location[DataKind::stack_numeric_sizes];
    const int proved = stack->min_all_num_size(state.eval_interval(location[DataKind::stack_offsets]));
    if (proved > 0 && !(state.eval_interval(size).lb() >= Number{proved})) {
        state.assign(size, proved);
    }
}

// The `width` bytes at `addr` have been written, by numbers or not. Bring the stack_numeric_size of every stack pointer
// up to date: those in registers, on the stack itself, and saved for a caller.
void EbpfDomain::update_stack_numeric_sizes(const Interval& addr, const Interval& width, const bool is_num) {
    for (const Location& location : state.types().locations_with_type(T_STACK)) {
        const Variable size = location[DataKind::stack_numeric_sizes];
        // Whether the numeric run may touch the written bytes. Compare interval bounds instead of calling intersect(),
        // which copies the whole numeric domain: this loop runs on every stack store for every stack pointer. The
        // bounds over-approximate the relational answer, so no required update is skipped.
        const Interval start = state.eval_interval(location[DataKind::stack_offsets]);
        const Interval end = start + state.eval_interval(size);
        if (addr.lb() <= end.ub() && (addr + width).ub() >= start.lb()) {
            if (!is_num) {
                state.havoc(size);
            }
            raise_stack_numeric_size(location);
        }
    }
}

// Add `n` to the position of `reg` in the states in which it is a pointer of type `type`.
//
// The stack_numeric_size of a stack pointer moves along. Let N be the run of numeric bytes at the old offset and N' the
// run at the new one. If the pointer moves up, past bytes that are all numeric (0 <= n <= N), then N' = N - n exactly,
// and recording that equality is sound. Otherwise N' is unrelated to N: a skipped byte may be a pointer and any number
// of numeric bytes may follow. Recording N' = N - n then would bound N from below by N' + n, so a later proof of
// numeric bytes at the new pointer (in a meet) would raise the size of the old one, e.g., of a copy that still points
// at a spilled pointer (ANT-2026-5BZGMKXJ). In that case forget the size and recompute what the stack contents prove.
void EbpfDomain::move_pointer(const Reg& reg, const TypeEncoding type, const LinearExpression& n) {
    using namespace dsl_syntax;
    if (type == T_STACK) {
        const Variable size = reg_pack(reg).stack_numeric_size;
        if (state.entail(n >= 0) && state.entail(n <= size)) {
            state.assign(size, size - n);
        } else {
            state.havoc(size);
        }
    }
    state.move_pointer(reg, type, n);
    if (type == T_STACK) {
        raise_stack_numeric_size(reg);
    }
}

void EbpfDomain::load(const Location& target, const Deref& access, const bool big_endian) {
    using namespace dsl_syntax;
    const Interval addr = state.eval_interval(reg_pack(access.basereg).stack_offset + access.offset);
    const bool is_num = holds_numbers(access.basereg, access.offset, access.width);
    stack->load(state, target, addr, access.width, is_num, big_endian);
}

void EbpfDomain::store(const Deref& access, const Value& value, const bool big_endian) {
    using namespace dsl_syntax;
    const auto* reg = std::get_if<Reg>(&value);
    // A register of unknown type may hold a pointer.
    const bool is_num = !reg || state.is_in_group(*reg, TS_NUM);
    const Interval addr = state.eval_interval(reg_pack(access.basereg).stack_offset + access.offset);
    if (const auto cell = stack->store(state, addr, access.width, is_num, big_endian)) {
        const Variable svalue = (*cell)[DataKind::svalues];
        const Variable uvalue = (*cell)[DataKind::uvalues];
        if (!reg) {
            const uint64_t imm = std::get<Imm>(value).v;
            state.assign_number(*cell);
            state.assign(svalue, to_signed(imm));
            state.assign(uvalue, imm);
        } else if (is_num || access.width == 8) {
            state.assign(*cell, *reg);
        }
        if (is_num && access.width < 8) {
            // Keep track of numbers on the stack that might be used as array indices.
            state.numbers(*cell).overflow_bounds(svalue, access.width * 8, true);
            state.numbers(*cell).overflow_bounds(uvalue, access.width * 8, false);
        }
    }
    update_stack_numeric_sizes(addr, Interval{access.width}, is_num);
}

void EbpfDomain::store_numbers(const Reg& pointer, const Interval& width, const bool surely, const bool big_endian) {
    const Interval addr = state.eval_interval(reg_pack(pointer).stack_offset);
    stack->store_numbers(state, addr, width, surely, big_endian);
    update_stack_numeric_sizes(addr, width, true);
}

void EbpfDomain::havoc_stack(const Interval& addr, const Interval& width, const bool big_endian) {
    stack->havoc(state, addr, width, big_endian);
    update_stack_numeric_sizes(addr, width, false);
}

// In the future, it would be cleaner to use a set rather than an interval for map fds.
std::optional<std::vector<const EbpfMapDescriptor*>> EbpfDomain::maps_of(const Reg& reg,
                                                                         const AnalysisContext& context) const {
    const Interval fds = state.eval_interval(reg_pack(reg).map_fd);
    const auto lb = fds.lb().number();
    const auto ub = fds.ub().number();
    // The range holds finite_size() + 1 descriptors.
    if (!lb || !lb->fits<int32_t>() || !ub || !ub->fits<int32_t>() ||
        *fds.finite_size() >= context.runtime().max_map_fd_range) {
        return {};
    }
    std::vector<const EbpfMapDescriptor*> maps;
    for (int64_t fd = lb->narrow<int32_t>(); fd <= ub->narrow<int32_t>(); fd++) {
        maps.push_back(&context.map_descriptor(gsl::narrow<int>(fd)));
    }
    return maps;
}

ExtendedNumber EbpfDomain::get_loop_count_upper_bound(const std::span<const Variable> loop_counters) const {
    ExtendedNumber ub{0};
    if (is_bottom()) {
        return ub;
    }
    // Each loop head has its own counter, and a counter is never reset: the iterations add up.
    for (const Variable counter : loop_counters) {
        ub += state.eval_interval(counter).ub();
    }
    return ub;
}

Interval EbpfDomain::get_r0() const { return state.eval_interval(reg_pack(R0_RETURN_VALUE).svalue); }

std::ostream& operator<<(std::ostream& o, const EbpfDomain& dom) {
    if (dom.is_bottom()) {
        o << "_|_";
    } else {
        o << dom.state << "\nStack: " << *dom.stack;
    }
    return o;
}

void EbpfDomain::initialize_packet(const AnalysisContext& context) {
    using namespace dsl_syntax;
    EbpfDomain& inv = *this;
    inv.state.havoc(variable_registry.packet_size());
    inv.state.havoc(variable_registry.meta_offset());
    inv.state.havoc(variable_registry.data_meta_offset());

    // No upper bound: max_packet_size does not bound the packet (see do_load_ctx).
    inv.add_unguarded(0 <= variable_registry.packet_size());
    if (context.program_info().type.ctx_descriptor->meta >= 0) {
        inv.add_unguarded(variable_registry.meta_offset() <= 0);
        inv.add_unguarded(variable_registry.meta_offset() >= -4098);
        // Linux sets xdp_md.data_meta to data + 1 on a driver without XDP metadata support, so the field
        // holds either the start of the metadata or one byte past data.
        inv.add_unguarded(variable_registry.meta_offset() <= variable_registry.data_meta_offset());
        inv.add_unguarded(variable_registry.data_meta_offset() <= variable_registry.meta_offset() + 1);
    } else {
        inv.state.assign(variable_registry.meta_offset(), 0);
    }
}

EbpfDomain EbpfDomain::from_constraints(const std::vector<std::pair<Location, TypeSet>>& type_restrictions,
                                        const std::vector<LinearConstraint>& value_constraints,
                                        const size_t total_stack_size) {
    EbpfDomain inv{TypeToNumDomain::top(), ArrayDomain{total_stack_size}};

    for (const auto& [location, ts] : type_restrictions) {
        inv.track(location);
        inv.restrict_to(location, ts);
    }
    for (const auto& cst : value_constraints) {
        inv.add_unguarded(cst);
    }
    return inv;
}

EbpfDomain EbpfDomain::from_constraints(const ParsedConstraints& constraints, const AnalysisContext& context) {
    EbpfDomain inv{TypeToNumDomain::top(), ArrayDomain{to_unsigned(context.runtime().total_stack_size())}};
    for (const auto& [a, b] : constraints.type_equalities) {
        inv.track(a);
        inv.track(b);
        inv.assume_eq_types(a, b);
    }
    for (const auto& [location, ts] : constraints.type_restrictions) {
        inv.track(location);
        inv.restrict_to(location, ts);
    }
    for (const auto& cst : constraints.value_csts) {
        inv.add_unguarded(cst);
    }
    if (inv.is_bottom()) {
        return inv;
    }
    for (const Interval& range : constraints.numeric_ranges) {
        const auto [start, ub] = range.pair<int64_t>();
        const int width = gsl::narrow<int>(1 + (ub - start));
        inv.stack->initialize_numbers(gsl::narrow<int>(start), width);
    }
    // TODO: handle other stack type constraints
    return inv;
}

EbpfDomain EbpfDomain::setup_entry(const bool init_r1, const AnalysisContext& context) {
    EbpfDomain inv = top(context);

    const auto r10 = reg_pack(R10_STACK_POINTER);
    constexpr Reg r10_reg{R10_STACK_POINTER};
    const auto total_stack = context.runtime().total_stack_size();
    inv.state.assign_pointer(r10_reg, T_STACK);
    // stack_numeric_size would be 0, but TOP has the same result
    // so no need to assign it.
    inv.state.assign(r10.stack_offset, total_stack);
    inv.state.assign(r10.stack_frame_top, total_stack);

    if (init_r1) {
        const auto r1 = reg_pack(R1_ARG);
        constexpr Reg r1_reg{R1_ARG};
        // The context pointer may be null, as every T_CTX may: see may_be_address_zero().
        inv.state.assign_pointer(r1_reg, T_CTX);
        inv.state.assign(r1.ctx_offset, 0);
    }

    inv.initialize_packet(context);
    return inv;
}

} // namespace prevail
