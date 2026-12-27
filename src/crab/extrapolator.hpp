// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <functional>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "arith/linear_constraint.hpp"
#include "arith/variable.hpp"
#include "crab/ebpf_domain.hpp"
#include "crab/widening_basis.hpp"

namespace prevail {

struct AnalysisContext;

/// Constraints that are worth keeping when the state at a loop head is widened, if they hold: the bounds of 32-bit
/// values and of offsets, and that a loop counter does not exceed a register.
///
/// Widening drops a bound that has moved, although the loop may respect a wider one. Adding a limit that holds in the
/// states seen so far leaves the result an upper bound of them. A limit that does not hold must not be added: it would
/// exclude states that have been seen. The next pass would bring them back, and the widening that follows would drop
/// the limit, and leave the variable with no bound at all.
class WideningLimits final {
    std::vector<LinearConstraint> limits_;
    std::vector<std::pair<Variable, Variable>> counters_and_registers_;

  public:
    WideningLimits(const AnalysisContext& context, std::span<const Variable> loop_counters);

    /// Those that hold in `state`.
    ///
    /// That a counter does not exceed a register is left out if every value of the one is below every value of the
    /// other. Then the counter may just not have reached the value of an unrelated register yet, and will exceed it.
    /// If the register does bound the loop, nothing is lost: the condition of the loop relates it to the variable of
    /// the loop, which stays related to the counter.
    [[nodiscard]]
    std::vector<LinearConstraint> holding_in(const EbpfDomain& state) const;
};

/// A state that is extended step by step to cover further states: the ascending part of solving a loop.
class AscendingSequence final {
    EbpfDomain state_;
    /// What the steps after a widening have to go on from, instead of `state_`. Empty before the first widening.
    std::optional<WideningBasis> basis_;

  public:
    explicit AscendingSequence(EbpfDomain first) : state_(std::move(first)) {}

    /// What the sequence has come to. It covers all the states that it was extended by.
    [[nodiscard]]
    const EbpfDomain& state() const {
        return state_;
    }

    /// Whether there is no need to extend the sequence by `next`.
    [[nodiscard]]
    bool covers(const EbpfDomain& next) const {
        return next.is_covered_by(state_, basis_);
    }

    /// Extend the state by as little as possible. A sequence of joins alone may never end.
    void join(const EbpfDomain& next);

    /// Extend the state by dropping what `next` does not satisfy. The first widening adds the limits that hold.
    ///
    /// If only widenings follow, then after finitely many of them covers() holds of the state that comes next, whatever
    /// it is. The sets of types and of stack bytes can change only finitely often. The basis closes its constraints in
    /// the first widening, when a type becomes possible for a location, and when a variable disappears. All of
    /// these happen finitely often too: types are never withdrawn, and a variable that has disappeared comes back only
    /// with a new type. From then on, each step only drops constraints, until one of them drops none.
    void widen(const EbpfDomain& next, const WideningLimits& limits);
};

/// Fixpoint acceleration strategy for a single abstract domain.
///
/// Constructed once per analysis with the widening limits and loop counter
/// variables. Immutable after construction — all per-cycle state is local
/// to compute_fixpoint.
///
/// Has no knowledge of control flow, programs, or loop structure.
class Extrapolator final {
  public:
    using Step = std::function<EbpfDomain(const EbpfDomain&)>;

    Extrapolator(const AnalysisContext& context, std::span<const Variable> loop_counters);

    /// Run the ascending (widening) sequence until the invariant is stable, then the descending (narrowing)
    /// sequence to refine it. The step function maps an invariant to the new pre-state obtained by executing
    /// the loop body.
    ///
    /// Returns nothing if the invariant is still not stable after max_widening_iterations extensions
    /// (RuntimeConfig). The states reached by then are not invariants of the loop, so there is no result for
    /// the caller to accept. Widening bounds how often one constraint can change, not how many steps pass
    /// before the last constraint changes for the first time: a loop that hands a value from each stack cell
    /// to the next changes one more cell per step, for as many cells as the program cares to write, so
    /// without this bound the number of steps would be the program's choice.
    ///
    /// The descending sequence stops after max_narrowing_iterations refinements. Each of its states is an
    /// invariant, so ending it early costs precision only. The first refinement is a meet; after it the
    /// numeric part no longer improves (ZoneDomain::narrow keeps its left operand), but the types and the set
    /// of numeric stack bytes are still refined by meets, and a loop can make them improve by one register or
    /// one stack byte per step.
    [[nodiscard]]
    std::optional<EbpfDomain> compute_fixpoint(EbpfDomain initial, const Step& step) const;

    [[nodiscard]]
    std::span<const Variable> loop_counters() const {
        return loop_counters_;
    }

  private:
    WideningLimits limits_;
    std::vector<Variable> loop_counters_;

    static constexpr unsigned int widening_delay_ = 2;

    // From RuntimeConfig, whose validate() keeps both at least 1.
    unsigned int max_widening_iterations_;
    unsigned int max_narrowing_iterations_;
};

} // namespace prevail
