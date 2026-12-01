// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include "extrapolator.hpp"

#include "analysis_context.hpp"

namespace prevail {

Extrapolator::Extrapolator(const AnalysisContext& context, const std::span<const Variable> loop_counters)
    : constant_limits_(EbpfDomain::calculate_constant_limits(context, loop_counters)),
      loop_counters_(loop_counters.begin(), loop_counters.end()) {}

EbpfDomain Extrapolator::compute_fixpoint(EbpfDomain invariant, const Step& step) const {
    // Ascending (widening) sequence.
    bool exact_fixpoint = false;
    for (unsigned int iteration = 0;;) {
        EbpfDomain new_pre = step(invariant);
        if (new_pre <= invariant) {
            // If the invariant is also below new_pre, the two are equivalent: the invariant is an exact
            // fixpoint of the step. The descending sequence would evaluate the step once more, on new_pre.
            // A step that maps equivalent states to equivalent states returns new_pre again, up to
            // equivalence, and the sequence stops there without changing anything. That evaluation is
            // skipped. The step solves every loop nested in this one, so a needless evaluation at each
            // level doubles the work on everything inside it.
            // Soundness does not rest on that property of the step. new_pre contains the entry state and
            // whatever the body yields from the invariant, and new_pre is below the invariant, so the body
            // yields no more from new_pre: new_pre is inductive. The states the step left in the body were
            // computed from the invariant, so they cover the states reachable from new_pre.
            exact_fixpoint = invariant <= new_pre;
            invariant = std::move(new_pre);
            break;
        }
        ++iteration;
        if (iteration < widening_delay_) {
            invariant = invariant | new_pre;
        } else {
            invariant = invariant.widen(new_pre);
            if (iteration == widening_delay_) {
                invariant = invariant & constant_limits_;
            }
        }
    }

    // Descending (narrowing) sequence. There is nothing to refine at an exact fixpoint.
    for (unsigned int iteration = 0; !exact_fixpoint;) {
        EbpfDomain new_pre = step(invariant);
        if (invariant <= new_pre) {
            break;
        }
        if (++iteration > max_descending_iterations_) {
            break;
        }
        EbpfDomain refined;
        if (iteration == 1) {
            refined = invariant & new_pre;
        } else {
            refined = invariant.narrow(new_pre);
        }

        // Narrowing is descending, so refined <= invariant by construction. The reverse ordering means narrowing
        // made no semantic progress. Retain the result so any canonicalized representation or auxiliary stack-cell
        // metadata is preserved.
        const bool narrowing_fixpoint = invariant <= refined;
        invariant = std::move(refined);
        if (narrowing_fixpoint) {
            break;
        }
    }

    return invariant;
}

} // namespace prevail
