// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

// This file is eBPF-specific, not derived from CRAB.

#include <limits>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "analysis_context.hpp"
#include "arith/variable.hpp"
#include "config.hpp"
#include "crab/array_domain.hpp"
#include "crab/type_to_num.hpp"
#include "string_constraints.hpp"

namespace prevail {

// Pointers in the BPF VM are defined to be 64 bits.  Some contexts, like
// data, data_end, and meta in Linux's struct xdp_md are only 32 bit offsets
// from a base address not exposed to the program, but when a program is loaded,
// the offsets get replaced with 64-bit address pointers.  However, we currently
// need to do pointer arithmetic on 64-bit numbers so for now we cap the interval
// to 32 bits.
inline int64_t ptr_max(const int max_packet_size) noexcept {
    return std::numeric_limits<int32_t>::max() - max_packet_size;
}

class EbpfDomain;

struct VerificationError final {
    std::string message;
    std::optional<Label> where;
    explicit VerificationError(std::string what) : message(std::move(what)) {}
};
std::string to_string(const VerificationError& error);

void ebpf_domain_transform(EbpfDomain& inv, const Instruction& ins, const AnalysisContext& context);
[[nodiscard]]
std::optional<VerificationError> ebpf_domain_check(const EbpfDomain& dom, const Assertion& assertion,
                                                   const Label& where, const AnalysisContext& context);

/// Checks what must hold of one instruction over all the states in which it runs, taken together.
///
/// ebpf_domain_check() judges one state. A rule that relates states is out of its reach: one instruction
/// runs in the states of every path that reaches it, and, since a subprogram is analyzed once per call
/// site, in those of every copy that inlining makes of it. `states` are the reachable pre-states of all
/// the copies of `ins`.
[[nodiscard]]
std::optional<VerificationError> ebpf_domain_check_instruction(const std::vector<const EbpfDomain*>& states,
                                                               const Instruction& ins, const AnalysisContext& context);

// TODO: make this an explicit instruction
void ebpf_domain_initialize_loop_counter(EbpfDomain& dom, const Label& label, const AnalysisContext& context);

class EbpfDomain final {
    friend class EbpfChecker;
    friend class EbpfTransformer;

    friend std::ostream& operator<<(std::ostream& o, const EbpfDomain& dom);

  public:
    EbpfDomain();
    EbpfDomain(TypeToNumDomain state, ArrayDomain stack);

    // Generic abstract domain operations
    static EbpfDomain top(const AnalysisContext& context);
    // Size-only overload, convenient when callers have a stack size but no full context
    // (e.g. tests that exercise pure domain semantics).
    static EbpfDomain top(size_t total_stack_size);
    static EbpfDomain bottom();
    void set_to_bottom();
    [[nodiscard]]
    bool is_bottom() const;
    [[nodiscard]]
    bool is_top() const;
    bool operator<=(const EbpfDomain& other) const;
    bool operator<=(EbpfDomain&& other) const;
    void operator|=(EbpfDomain&& other);
    void operator|=(const EbpfDomain& other);
    EbpfDomain operator|(EbpfDomain&& other) const;
    EbpfDomain operator|(const EbpfDomain& other) const&;
    EbpfDomain operator|(const EbpfDomain& other) &&;
    EbpfDomain operator&(const EbpfDomain& other) const;
    EbpfDomain widen(const EbpfDomain& other) const;
    /// `widen` without the zone's post-widen closure recovery: the left
    /// operand for the next widen of an ascending sequence. Same
    /// concretization as `widen`; call `normalize_closure()` on a copy before
    /// using it for transfers or checks.
    EbpfDomain widen_raw(const EbpfDomain& other) const;
    void normalize_closure() { state.normalize_closure(); }
    /// Inclusion in a raw widening basis; see
    /// `TypeToNumDomain::is_included_in_raw_basis`.
    [[nodiscard]]
    bool is_included_in_raw_basis(const EbpfDomain& basis) const;
    EbpfDomain narrow(const EbpfDomain& other) const;

    /// Candidate widening thresholds: per-register bounds on signed/unsigned
    /// values (int32/uint32 range), stack/shared/packet offsets, and loop
    /// counters in [0, int32 max]. Inexpensive (~100 constraints); not cached.
    static std::vector<LinearConstraint> calculate_widening_thresholds(const AnalysisContext& context,
                                                                       std::span<const Variable> loop_counters);
    /// Widening with thresholds: add each of `thresholds` that `before` (the
    /// state being widened, i.e. old | new) entails, plus `counter <= rN.svalue`
    /// for each loop counter and register where `before` entails it
    /// relationally (not merely because the two intervals are ordered).
    /// Every added constraint holds in `before`, so the result still contains
    /// every state observed so far.
    void add_widening_thresholds(const EbpfDomain& before, const std::vector<LinearConstraint>& thresholds,
                                 std::span<const Variable> loop_counters);
    /// Upper bound on the sum of the given loop counter variables in this
    /// domain. The caller supplies the counter set (per-program loop heads),
    /// not the registry: the registry is global and accumulates the counters
    /// of earlier analyses, which are absent from this domain and would
    /// evaluate to top.
    ExtendedNumber get_loop_count_upper_bound(std::span<const Variable> loop_counters) const;
    Interval get_r0() const;

    static EbpfDomain setup_entry(bool init_r1, const AnalysisContext& context);
    /// Direct construction from typed constraints. The stack remains top at the
    /// requested size; pure-semantics callers (tests) can omit it for the
    /// default-options size.
    static EbpfDomain from_constraints(const std::vector<std::pair<Variable, TypeSet>>& type_restrictions,
                                       const std::vector<LinearConstraint>& value_constraints,
                                       size_t total_stack_size = RuntimeConfig{}.total_stack_size());
    /// Construction from fully parsed constraints. Always seeds blank (top, with
    /// a stack of the configured size), then layers the parsed type equalities,
    /// type restrictions, value constraints, and stack numeric ranges on top.
    /// Callers that want the BPF entry preconditions (r10 stack pointer, etc.)
    /// compose `setup_entry()` explicitly — this keeps construction orthogonal
    /// from entry-state seeding. String parsing is intentionally not part of
    /// this API; callers parse upstream and pass the structured form here.
    static EbpfDomain from_constraints(const ParsedConstraints& constraints, const AnalysisContext& context);
    void initialize_packet(const AnalysisContext& context);

    StringInvariant to_set() const;

    /// Check if a register may be a stack pointer and return its stack offset if known.
    /// Used by failure slicing to detect stack accesses through derived pointers.
    /// @return The concrete stack offset if the register is definitely a stack pointer with a known offset,
    ///         std::nullopt otherwise.
    [[nodiscard]]
    std::optional<int64_t> get_stack_offset(const Reg& reg) const;

    [[nodiscard]]
    std::optional<uint32_t> get_map_type(const Reg& map_fd_reg, const AnalysisContext& context) const;
    [[nodiscard]]
    std::optional<int> get_map_inner_map_fd(const Reg& map_fd_reg, const AnalysisContext& context) const;
    [[nodiscard]]
    Interval get_map_key_size(const Reg& map_fd_reg, const AnalysisContext& context) const;
    [[nodiscard]]
    Interval get_map_value_size(const Reg& map_fd_reg, const AnalysisContext& context) const;
    [[nodiscard]]
    Interval get_map_max_entries(const Reg& map_fd_reg, const AnalysisContext& context) const;
    /// The hull of the EbpfMapAccess values of the maps the register may refer to.
    [[nodiscard]]
    Interval get_map_program_access(const Reg& map_fd_reg, const AnalysisContext& context) const;

    bool get_map_fd_range(const Reg& map_fd_reg, const AnalysisContext& context, int32_t* start_fd,
                          int32_t* end_fd) const;

  private:
    // Generic domain mutators. The first three maintain the
    // `state.is_bottom() <=> !stack` invariant via normalize_after_state_mutation.
    // `havoc` cannot drive the numeric domain to bottom, so the invariant holds
    // without a normalization step.
    void add_value_constraint(const LinearConstraint& cst);
    void assume_eq_types(Variable v1, Variable v2);
    void restrict_type(Variable v, const TypeSet& ts);
    void havoc(Variable var);

    // Restore the bottom invariant after a `state` mutation that may have
    // driven it to bottom.
    void normalize_after_state_mutation();

    // Bottom and stack checks shared by the inclusion tests: the answer if
    // they decide it, otherwise nullopt (compare the states).
    [[nodiscard]]
    std::optional<bool> inclusion_prelude(const EbpfDomain& other) const;

    /// Type + numeric tracking
    TypeToNumDomain state;

    /// Represents the stack as a memory region, i.e., an array of bytes,
    /// allowing mapping to variable in the m_inv numeric domains
    /// while dealing with overlapping byte ranges.
    ///
    /// Wrapped in `std::optional` to add an explicit bottom: ArrayDomain /
    /// BitsetDomain have no meaningful bottom of their own (AddBottom from
    /// outside). Invariant: `state.is_bottom() <=> !stack.has_value()`.
    /// The bitset inside a materialized `ArrayDomain` must be sized to the
    /// run's `total_stack_size` — enforced implicitly by every non-bottom
    /// construction path going through a context-aware factory.
    std::optional<ArrayDomain> stack;
};

} // namespace prevail
