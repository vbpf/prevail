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
    /// If the step leaves out runs, as a pass over the loop does in which an assertion fails, neither sequence proves
    /// anything: the result is then a candidate, and the caller has to confirm it by a step that leaves out none (see
    /// InterleavedFwdFixpointIterator::solve). What follows, and the comments in the implementation, are about steps
    /// that leave out none.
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
    EbpfDomain constant_limits_;
    std::vector<Variable> loop_counters_;

    static constexpr unsigned int widening_delay_ = 2;

    // From RuntimeConfig, whose validate() keeps both at least 1.
    unsigned int max_widening_iterations_;
    unsigned int max_narrowing_iterations_;
};

} // namespace prevail
