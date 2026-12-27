// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

// This file is eBPF-specific, not derived from CRAB.

#include <optional>
#include <span>
#include <string>
#include <utility>

#include "analysis_context.hpp"
#include "arith/variable.hpp"
#include "config.hpp"
#include "crab/array_domain.hpp"
#include "crab/type_to_num.hpp"
#include "string_constraints.hpp"

namespace prevail {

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

/// The same check. If the assertion holds, and it is about an access to the context, `required_context_size` is raised
/// to where the access may end (see AnalysisSummary::required_context_size).
[[nodiscard]]
std::optional<VerificationError> ebpf_domain_check(const EbpfDomain& dom, const Assertion& assertion,
                                                   const Label& where, const AnalysisContext& context,
                                                   int& required_context_size);

/// Assumes, one at a time, the constraints that keep `dom` from satisfying `assertion`. Returns whether the
/// assertion holds afterwards, in a state that is not bottom. This state is within the one before, so whatever
/// was checked of that one holds too. If the result is false, `dom` is of no use.
///
/// Not everything an assertion requires is a constraint: if a type is wrong, for example, nothing is assumed.
[[nodiscard]]
bool ebpf_domain_assume(EbpfDomain& dom, const Assertion& assertion, const AnalysisContext& context);

/// Checks what must hold of one instruction over all the states in which it runs, taken together.
///
/// ebpf_domain_check() judges one state. A rule that relates states is out of its reach: one instruction
/// runs in the states of every path that reaches it, and, since a subprogram is analyzed once per call
/// site, in those of every copy that inlining makes of it. `base_types` is all that the check needs to know of
/// these states: the union of ebpf_domain_memory_base_types() over the pre-states of all the copies.
[[nodiscard]]
std::optional<VerificationError> ebpf_domain_check_instruction(TypeSet base_types, const AnalysisContext& context);

/// The types that the base register of `ins` may have in `state`, if `ins` accesses memory through one. Empty if it
/// does not, or if `state` is bottom.
[[nodiscard]]
TypeSet ebpf_domain_memory_base_types(const EbpfDomain& state, const Instruction& ins);

// TODO: make this an explicit instruction
void ebpf_domain_initialize_loop_counter(EbpfDomain& dom, const Label& label, const AnalysisContext& context);

class EbpfDomain final {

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
    EbpfDomain narrow(const EbpfDomain& other) const;

    /// Per-register clamping domain: bounds signed/unsigned values to int32
    /// range, stack offsets to total_stack_size, and loop counters to register
    /// values. Inexpensive to compute (~100 constraints); not cached.
    static EbpfDomain calculate_constant_limits(const AnalysisContext& context,
                                                std::span<const Variable> loop_counters);
    /// Upper bound on the sum of the given loop counter variables in this
    /// domain. The caller supplies the counter set (per-program loop heads),
    /// not the registry — see calculate_constant_limits for the rationale.
    ExtendedNumber get_loop_count_upper_bound(std::span<const Variable> loop_counters) const;
    Interval get_r0() const;

    static EbpfDomain setup_entry(bool init_r1, const AnalysisContext& context);
    /// Direct construction from typed constraints. The stack remains top at the
    /// requested size; pure-semantics callers (tests) can omit it for the
    /// default-options size.
    static EbpfDomain from_constraints(const std::vector<std::pair<Location, TypeSet>>& type_restrictions,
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

    /// The types that the value at `location` may have (see TypeToNumDomain::iterate_types).
    [[nodiscard]]
    std::vector<TypeEncoding> iterate_types(const Location& location) const {
        return state.iterate_types(location);
    }
    /// Keep the states in which the value at `location` has one of `types`.
    void restrict_to(const Location& location, TypeSet types);

    /// Whether the `width` bytes that start `offset` bytes past the position of `reg` certainly hold numbers, where it
    /// is a stack pointer.
    [[nodiscard]]
    bool holds_numbers(const Reg& reg, int offset, const LinearExpression& width) const;

    /// Whether the `width` bytes that start `offset` bytes past the position of `reg` certainly hold one whole value
    /// that the program has stored there, a number or a pointer, where `reg` is a stack pointer.
    [[nodiscard]]
    bool holds_value(const Reg& reg, int offset, const LinearExpression& width) const;

    /// The maps that `reg` may refer to where it is a map, or nothing if there is no telling which.
    /// No more than max_map_fd_range of them are looked at.
    [[nodiscard]]
    std::optional<std::vector<const EbpfMapDescriptor*>> maps_of(const Reg& reg, const AnalysisContext& context) const;

    /// The least interval that has `attribute` of every map that `reg` may refer to.
    template <typename T>
    [[nodiscard]]
    Interval map_attribute(const Reg& reg, const AnalysisContext& context, T EbpfMapDescriptor::* attribute) const {
        const auto maps = maps_of(reg, context);
        if (!maps) {
            return Interval::top();
        }
        Interval result = Interval::bottom();
        for (const EbpfMapDescriptor* map : *maps) {
            result = result | Interval{static_cast<int64_t>(map->*attribute)};
        }
        return result;
    }

    // ------------------------------------------------------------------------
    // The stack, and the pointers into it
    //
    // A stack pointer has a stack_numeric_size: how many bytes from its position upwards are numbers. So writing to the
    // stack changes what is true of the pointers into it, and moving such a pointer needs the stack. These operations
    // keep the two in step, and nothing else changes the stack.
    //
    // Where an operation takes a pointer to the stack, it must be one in every state (see split_by_type).
    // ------------------------------------------------------------------------

    /// `target` holds what the program reads at `access`.
    void load(const Location& target, const Deref& access, bool big_endian);

    /// The bytes at `access` hold `value`, or its low bytes.
    void store(const Deref& access, const Value& value, bool big_endian);

    /// The `width` bytes at `pointer` hold unknown numbers: surely, or perhaps what they held before.
    void store_numbers(const Reg& pointer, const Interval& width, bool surely, bool big_endian);

    /// The `width` bytes at `addr` hold anything.
    void havoc_stack(const Interval& addr, const Interval& width, bool big_endian);

    /// Add `n` to the position of the pointer in `reg`, in the states in which it is a `type`.
    void move_pointer(const Reg& reg, TypeEncoding type, const LinearExpression& n);

    /// The values of the registers and of the cells of the stack.
    TypeToNumDomain state;

  private:
    void raise_stack_numeric_size(const Location& location);
    void update_stack_numeric_sizes(const Interval& addr, const Interval& width, bool is_num);

    void assume_eq_types(const Location& a, const Location& b);
    void add_unguarded(const LinearConstraint& cst);
    /// Something is known of the value at `location` (see ArrayDomain::track).
    void track(const Location& location);

    /// Restore the invariant `state.is_bottom() <=> !stack` after an assumption, which may contradict what is known.
    void normalize();

    /// The stack as a memory region, i.e., an array of bytes: which of them are numbers,
    /// and which cells of them have a value in `state`.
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
