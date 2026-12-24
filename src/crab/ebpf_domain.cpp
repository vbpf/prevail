// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// This file is eBPF-specific, not derived from CRAB.

#include <optional>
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
    const auto offset = state.values.eval_interval(reg_pack(reg).stack_offset);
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

std::optional<bool> EbpfDomain::inclusion_prelude(const EbpfDomain& other) const {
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
    return std::nullopt;
}

bool EbpfDomain::operator<=(const EbpfDomain& other) const {
    if (const auto decided = inclusion_prelude(other)) {
        return *decided;
    }
    return state <= other.state;
}

bool EbpfDomain::is_included_in_raw_basis(const EbpfDomain& basis) const {
    if (const auto decided = inclusion_prelude(basis)) {
        return *decided;
    }
    return state.is_included_in_raw_basis(basis.state);
}

bool EbpfDomain::operator<=(EbpfDomain&& other) const {
    if (const auto decided = inclusion_prelude(other)) {
        return *decided;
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

std::vector<LinearConstraint> EbpfDomain::calculate_widening_thresholds(const AnalysisContext& context,
                                                                        const std::span<const Variable> loop_counters) {
    using namespace dsl_syntax;
    std::vector<LinearConstraint> thresholds;
    for (const int i : {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}) {
        const auto r = variable_registry.reg_pack(i);
        thresholds.push_back(r.svalue <= std::numeric_limits<int32_t>::max());
        thresholds.push_back(r.svalue >= std::numeric_limits<int32_t>::min());
        thresholds.push_back(r.uvalue <= std::numeric_limits<uint32_t>::max());
        thresholds.push_back(r.uvalue >= 0);
        thresholds.push_back(r.stack_offset <= context.runtime().total_stack_size());
        thresholds.push_back(r.stack_offset >= 0);
        thresholds.push_back(r.shared_offset <= r.shared_region_size);
        thresholds.push_back(r.shared_offset >= 0);
        thresholds.push_back(r.packet_offset <= variable_registry.packet_size());
        thresholds.push_back(r.packet_offset >= 0);
    }
    for (const Variable counter : loop_counters) {
        thresholds.push_back(counter <= std::numeric_limits<int32_t>::max());
        thresholds.push_back(counter >= 0);
    }
    return thresholds;
}

// Whether the intervals alone show that `cst` holds in `dom`. For a
// single-variable constraint on a closed state this is exact.
static bool holds_by_intervals(const NumAbsDomain& dom, const LinearConstraint& cst) {
    if (cst.is_tautology()) {
        return true;
    }
    if (cst.is_contradiction()) {
        return false;
    }
    const Interval interval = dom.eval_interval(cst.expression());
    switch (cst.kind()) {
    case ConstraintKind::EQUALS_ZERO: return interval.singleton() == std::optional(Number(0));
    case ConstraintKind::LESS_THAN_OR_EQUALS_ZERO: return interval.ub() <= Number(0);
    case ConstraintKind::LESS_THAN_ZERO: return interval.ub() < Number(0);
    case ConstraintKind::NOT_ZERO: return interval.ub() < Number(0) || interval.lb() > Number(0);
    }
    return false;
}

void EbpfDomain::add_widening_thresholds(const EbpfDomain& before, const std::vector<LinearConstraint>& thresholds,
                                         const std::span<const Variable> loop_counters) {
    using namespace dsl_syntax;
    const auto& b = before.state.values;
    // `before` is a join of normalized states, so its intervals are exact for
    // single-variable thresholds; only relational ones need a full entailment
    // query. A single-variable threshold the widened state already satisfies
    // by its bounds is skipped: it would add nothing. A relational one is
    // always added, even when the current bounds imply it: the explicit edge
    // survives later widens that drop those bounds. The selected thresholds
    // are applied together, with one closure.
    NumAbsDomain selected = NumAbsDomain::top();
    bool any = false;
    for (const LinearConstraint& cst : thresholds) {
        const bool unary = cst.expression().variable_terms().size() == 1;
        if (unary ? holds_by_intervals(b, cst) && !holds_by_intervals(state.values, cst) : b.entail(cst)) {
            selected.add_constraint(cst);
            any = true;
        }
    }
    // `counter <= rN.svalue` is a useful threshold when the state relates the
    // counter to a bound register (e.g. `for (i = 0; i < n; i++)`). It is not
    // one when it only holds because the counter has not yet reached an
    // unrelated register's range: imposing it would cut off later states.
    // (A bound register whose range starts above the counter is skipped too;
    // the bound is not lost, because the guard relates the loop variable to
    // that register and the counter stays related to the loop variable.)
    for (const int i : {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}) {
        const auto r = variable_registry.reg_pack(i);
        const Interval rv = b.eval_interval(r.svalue);
        for (const Variable counter : loop_counters) {
            if (b.eval_interval(counter).ub() <= rv.lb()) {
                continue; // implied by the intervals alone: not a loop relation
            }
            const LinearConstraint link = counter <= r.svalue;
            if (b.entail(link)) {
                selected.add_constraint(link);
                any = true;
            }
        }
    }
    if (!any) {
        return;
    }
    // Normalize first: the meet below starts a fresh closure and does not
    // carry the raw state's deferred recovery.
    state.normalize_closure();
    state.values = state.values & selected;
    normalize_after_state_mutation();
}

EbpfDomain EbpfDomain::widen(const EbpfDomain& other) const {
    EbpfDomain res = widen_raw(other);
    res.normalize_closure();
    return res;
}

EbpfDomain EbpfDomain::widen_raw(const EbpfDomain& other) const {
    if (is_bottom()) {
        return other;
    }
    if (other.is_bottom()) {
        return *this;
    }
    return EbpfDomain{this->state.widen_raw(other.state), stack->widen(*other.stack)};
}

EbpfDomain EbpfDomain::narrow(const EbpfDomain& other) const {
    if (is_bottom() || other.is_bottom()) {
        return bottom();
    }
    return EbpfDomain{state.narrow(other.state), *stack & *other.stack};
}

// State mutators on EbpfDomain are responsible for maintaining the
// "state.is_bottom() <=> !stack" invariant: if a constraint drives the
// numeric (or type) sub-domain to bottom, drop the stack so that observers
// don't read a materialized stack on a bottom domain.
void EbpfDomain::normalize_after_state_mutation() {
    if (state.is_bottom()) {
        stack.reset();
    }
}

void EbpfDomain::add_value_constraint(const LinearConstraint& cst) {
    state.values.add_constraint(cst);
    normalize_after_state_mutation();
}

void EbpfDomain::assume_eq_types(const Variable v1, const Variable v2) {
    state.assume_eq_types(v1, v2);
    normalize_after_state_mutation();
}

void EbpfDomain::restrict_type(const Variable v, const TypeSet& ts) {
    state.types.restrict_to(v, ts);
    normalize_after_state_mutation();
}

void EbpfDomain::havoc(const Variable var) {
    // TODO: type inv?
    state.values.havoc(var);
}

// Get the start and end of the range of possible map fd values.
// In the future, it would be cleaner to use a set rather than an interval
// for map fds.
bool EbpfDomain::get_map_fd_range(const Reg& map_fd_reg, const AnalysisContext& context, int32_t* start_fd,
                                  int32_t* end_fd) const {
    const Interval& map_fd_interval = state.values.eval_interval(reg_pack(map_fd_reg).map_fd);
    const auto lb = map_fd_interval.lb().number();
    const auto ub = map_fd_interval.ub().number();
    if (!lb || !lb->fits<int32_t>() || !ub || !ub->fits<int32_t>()) {
        return false;
    }
    *start_fd = lb->narrow<int32_t>();
    *end_fd = ub->narrow<int32_t>();

    // The range holds finite_size() + 1 descriptors; resolve at most max_map_fd_range of them.
    return *map_fd_interval.finite_size() < context.runtime().max_map_fd_range;
}

// All maps in the range must have the same type for us to use it.
std::optional<uint32_t> EbpfDomain::get_map_type(const Reg& map_fd_reg, const AnalysisContext& context) const {
    int32_t start_fd, end_fd;
    if (!get_map_fd_range(map_fd_reg, context, &start_fd, &end_fd)) {
        return {};
    }

    std::optional<uint32_t> type;
    for (int32_t map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const auto& map = context.map_descriptor(map_fd);
        if (!type.has_value()) {
            type = map.type;
        } else if (map.type != *type) {
            return {};
        }
    }
    return type;
}

std::optional<int> EbpfDomain::get_map_inner_map_fd(const Reg& map_fd_reg, const AnalysisContext& context) const {
    int start_fd, end_fd;
    if (!get_map_fd_range(map_fd_reg, context, &start_fd, &end_fd)) {
        return {};
    }

    std::optional<int> inner_map_fd;
    for (int map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const auto& map = context.map_descriptor(map_fd);
        if (map.inner_map_fd == NO_INNER_MAP_FD) {
            // Nothing says which maps this one holds, so nothing is known about the map a lookup yields.
            return {};
        }
        if (!inner_map_fd.has_value()) {
            inner_map_fd = map.inner_map_fd;
        } else if (map.inner_map_fd != *inner_map_fd) {
            return {};
        }
    }
    return inner_map_fd;
}

Interval EbpfDomain::get_map_key_size(const Reg& map_fd_reg, const AnalysisContext& context) const {
    int start_fd, end_fd;
    if (!get_map_fd_range(map_fd_reg, context, &start_fd, &end_fd)) {
        return Interval::top();
    }

    Interval result = Interval::bottom();
    for (int map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const auto& map = context.map_descriptor(map_fd);
        result = result | Interval{map.key_size};
    }
    return result;
}

Interval EbpfDomain::get_map_value_size(const Reg& map_fd_reg, const AnalysisContext& context) const {
    int start_fd, end_fd;
    if (!get_map_fd_range(map_fd_reg, context, &start_fd, &end_fd)) {
        return Interval::top();
    }

    Interval result = Interval::bottom();
    for (int map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const auto& map = context.map_descriptor(map_fd);
        result = result | Interval(map.value_size);
    }
    return result;
}

Interval EbpfDomain::get_map_max_entries(const Reg& map_fd_reg, const AnalysisContext& context) const {
    int start_fd, end_fd;
    if (!get_map_fd_range(map_fd_reg, context, &start_fd, &end_fd)) {
        return Interval::top();
    }

    Interval result = Interval::bottom();
    for (int map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const auto& map = context.map_descriptor(map_fd);
        result = result | Interval(map.max_entries);
    }
    return result;
}

Interval EbpfDomain::get_map_program_access(const Reg& map_fd_reg, const AnalysisContext& context) const {
    int start_fd, end_fd;
    if (!get_map_fd_range(map_fd_reg, context, &start_fd, &end_fd)) {
        return Interval::top();
    }

    Interval result = Interval::bottom();
    for (int map_fd = start_fd; map_fd <= end_fd; map_fd++) {
        const auto& map = context.map_descriptor(map_fd);
        result = result | Interval(static_cast<int>(map.program_access));
    }
    return result;
}

ExtendedNumber EbpfDomain::get_loop_count_upper_bound(const std::span<const Variable> loop_counters) const {
    ExtendedNumber ub{0};
    if (is_bottom()) {
        return ub;
    }
    // Each loop head has its own counter, and a counter is never reset: the iterations add up.
    for (const Variable counter : loop_counters) {
        ub += state.values.eval_interval(counter).ub();
    }
    return ub;
}

Interval EbpfDomain::get_r0() const { return state.values.eval_interval(reg_pack(R0_RETURN_VALUE).svalue); }

std::ostream& operator<<(std::ostream& o, const TypeToNumDomain& dom) {
    if (dom.is_bottom()) {
        o << "_|_";
    } else {
        o << dom.types << dom.values;
    }
    return o;
}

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
    inv.havoc(variable_registry.packet_size());
    inv.havoc(variable_registry.meta_offset());
    inv.havoc(variable_registry.data_meta_offset());

    // No upper bound: max_packet_size does not bound the packet (see do_load_ctx).
    inv.add_value_constraint(0 <= variable_registry.packet_size());
    if (context.program_info().type.ctx_descriptor->meta >= 0) {
        inv.add_value_constraint(variable_registry.meta_offset() <= 0);
        inv.add_value_constraint(variable_registry.meta_offset() >= -4098);
        // Linux sets xdp_md.data_meta to data + 1 on a driver without XDP metadata support, so the field
        // holds either the start of the metadata or one byte past data.
        inv.add_value_constraint(variable_registry.meta_offset() <= variable_registry.data_meta_offset());
        inv.add_value_constraint(variable_registry.data_meta_offset() <= variable_registry.meta_offset() + 1);
    } else {
        inv.state.values.assign(variable_registry.meta_offset(), 0);
    }
}

EbpfDomain EbpfDomain::from_constraints(const std::vector<std::pair<Variable, TypeSet>>& type_restrictions,
                                        const std::vector<LinearConstraint>& value_constraints,
                                        const size_t total_stack_size) {
    EbpfDomain inv{TypeToNumDomain::top(), ArrayDomain{total_stack_size}};

    for (const auto& [var, ts] : type_restrictions) {
        inv.restrict_type(var, ts);
    }
    for (const auto& cst : value_constraints) {
        inv.add_value_constraint(cst);
    }
    return inv;
}

EbpfDomain EbpfDomain::from_constraints(const ParsedConstraints& constraints, const AnalysisContext& context) {
    EbpfDomain inv{TypeToNumDomain::top(), ArrayDomain{to_unsigned(context.runtime().total_stack_size())}};
    for (const auto& [v1, v2] : constraints.type_equalities) {
        inv.assume_eq_types(v1, v2);
    }
    for (const auto& [var, ts] : constraints.type_restrictions) {
        inv.restrict_type(var, ts);
    }
    for (const auto& cst : constraints.value_csts) {
        inv.add_value_constraint(cst);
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
    using namespace dsl_syntax;

    EbpfDomain inv = top(context);

    const auto r10 = variable_registry.reg_pack(R10_STACK_POINTER);
    constexpr Reg r10_reg{R10_STACK_POINTER};
    const auto total_stack = context.runtime().total_stack_size();
    inv.state.values.add_constraint(total_stack <= r10.uvalue);
    inv.state.values.add_constraint(r10.uvalue <= ptr_max(context.runtime().max_packet_size));
    inv.state.values.assign(r10.stack_offset, total_stack);
    // stack_numeric_size would be 0, but TOP has the same result
    // so no need to assign it.
    inv.state.assign_type(r10_reg, T_STACK);

    if (init_r1) {
        const auto r1 = variable_registry.reg_pack(R1_ARG);
        constexpr Reg r1_reg{R1_ARG};
        // The context pointer may be null. Linux starts syscall and raw tracepoint programs
        // with r1 == 0 when BPF_PROG_RUN is given no context, so the entry state must admit 0:
        // with a positive lower bound, the r1 == 0 edge of a null test of the context would be
        // bottom and nothing behind it would be checked.
        // Context accesses are checked through ctx_offset, not uvalue, so they stay accepted on
        // that edge. That relies on a runtime contract, not on this state: a runtime starts a
        // program without a context only if the program accesses none of it (Linux refuses the
        // run unless ctx_size_in >= max_ctx_offset). See the T_CTX case of ValidAccess.
        inv.state.values.add_constraint(0 <= r1.uvalue);
        inv.state.values.add_constraint(r1.uvalue <= ptr_max(context.runtime().max_packet_size));
        inv.state.values.assign(r1.ctx_offset, 0);
        inv.state.assign_type(r1_reg, T_CTX);
    }

    inv.initialize_packet(context);
    return inv;
}

} // namespace prevail
