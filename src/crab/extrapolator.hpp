// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <functional>
#include <optional>
#include <span>

#include "arith/variable.hpp"
#include "crab/ebpf_domain.hpp"

namespace prevail {

struct AnalysisContext;

/// Fixpoint acceleration strategy for a single abstract domain.
///
/// Constructed once per analysis with the constant limits and loop counter
/// variables. Immutable after construction — all per-cycle state is local
/// to compute_fixpoint.
///
/// Has no knowledge of control flow, programs, or loop structure.
class Extrapolator final {
  public:
    using Step = std::function<EbpfDomain(const EbpfDomain&)>;

    /// How many times the ascending sequence may extend the invariant before compute_fixpoint() gives up.
    ///
    /// Widening bounds how often one constraint can change. It does not bound how many steps pass before
    /// the last constraint changes for the first time. A loop that hands a value from each stack cell to
    /// the next changes one more cell per step, and the state has as many cells as the program cares to
    /// write, so without a bound the number of steps is the program's choice. The loops of the sample
    /// programs and of the tests need at most 5.
    static constexpr unsigned int max_ascending_iterations = 32;

    Extrapolator(const AnalysisContext& context, std::span<const Variable> loop_counters);

    /// Run the ascending (widening) sequence until the invariant is stable, then the descending (narrowing)
    /// sequence to refine it. The step function maps an invariant to the new pre-state obtained by executing
    /// the loop body.
    ///
    /// Returns nothing if the invariant is still not stable after max_ascending_iterations extensions. The
    /// states reached by then are not invariants of the loop, so there is no result for the caller to accept.
    /// The descending sequence is bounded too, but each of its states is an invariant: ending it early costs
    /// precision only.
    [[nodiscard]]
    std::optional<EbpfDomain> compute_fixpoint(EbpfDomain initial, const Step& step) const;

    [[nodiscard]]
    std::span<const Variable> loop_counters() const {
        return loop_counters_;
    }

  private:
    EbpfDomain constant_limits_;
    std::vector<Variable> loop_counters_;

    static constexpr unsigned int widening_delay_ = 2;

    /// How many times the descending sequence may refine the invariant. The first refinement is a meet.
    /// After it the numeric part no longer improves (ZoneDomain::narrow keeps its left operand), but the
    /// types and the set of numeric stack bytes are still refined by meets, and a loop can make them
    /// improve by one register or one stack byte per step. The loops of the sample programs and of the
    /// tests need at most 2.
    static constexpr unsigned int max_descending_iterations_ = 32;
};

} // namespace prevail
