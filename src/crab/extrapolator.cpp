// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include "extrapolator.hpp"

#include <cassert>
#include <limits>

#include <gsl/narrow>

#include "analysis_context.hpp"
#include "arith/dsl_syntax.hpp"
#include "crab/var_registry.hpp"

namespace prevail {

WideningLimits::WideningLimits(const AnalysisContext& context, const std::span<const Variable> loop_counters) {
    using namespace dsl_syntax;
    for (const int i : {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}) {
        const auto r = reg_pack(i);
        limits_.push_back(r.svalue <= std::numeric_limits<int32_t>::max());
        limits_.push_back(r.svalue >= std::numeric_limits<int32_t>::min());
        limits_.push_back(r.uvalue <= std::numeric_limits<uint32_t>::max());
        limits_.push_back(r.uvalue >= 0);
        limits_.push_back(r.stack_offset <= context.runtime().total_stack_size());
        limits_.push_back(r.stack_offset >= 0);
        limits_.push_back(r.shared_offset <= r.shared_region_size);
        limits_.push_back(r.shared_offset >= 0);
        limits_.push_back(r.packet_offset <= variable_registry.packet_size());
        limits_.push_back(r.packet_offset >= 0);
        for (const Variable counter : loop_counters) {
            counters_and_registers_.emplace_back(counter, r.svalue);
        }
    }
    for (const Variable counter : loop_counters) {
        limits_.push_back(counter <= std::numeric_limits<int32_t>::max());
        limits_.push_back(counter >= 0);
    }
}

std::vector<LinearConstraint> WideningLimits::holding_in(const EbpfDomain& state) const {
    using namespace dsl_syntax;
    const TypeToNumDomain& values = state.state;
    // Each limit bounds a variable or the difference of two. A closed state has the intervals of both, so there is no
    // need for a general proof.
    std::vector<LinearConstraint> res;
    for (const LinearConstraint& limit : limits_) {
        assert(limit.kind() == ConstraintKind::LESS_THAN_OR_EQUALS_ZERO);
        if (values.eval_interval(limit.expression()).ub() <= 0) {
            res.push_back(limit);
        }
    }
    for (const auto& [counter, value] : counters_and_registers_) {
        const bool not_yet_reached = values.eval_interval(counter).ub() <= values.eval_interval(value).lb();
        if (!not_yet_reached && values.eval_interval(counter - value).ub() <= 0) {
            res.push_back(counter <= value);
        }
    }
    return res;
}

void AscendingSequence::join(const EbpfDomain& next) {
    state_ |= next;
    basis_.reset();
}

void AscendingSequence::widen(const EbpfDomain& next, const WideningLimits& limits) {
    if (state_.is_bottom() || next.is_bottom()) {
        join(next);
        return;
    }
    const bool first = !basis_;
    state_ = state_.widen(next, basis_, first ? limits.holding_in(state_ | next) : std::vector<LinearConstraint>{});
}

Extrapolator::Extrapolator(const AnalysisContext& context, const std::span<const Variable> loop_counters)
    : limits_(context, loop_counters), loop_counters_(loop_counters.begin(), loop_counters.end()),
      max_widening_iterations_(gsl::narrow<unsigned int>(context.runtime().max_widening_iterations)),
      max_narrowing_iterations_(gsl::narrow<unsigned int>(context.runtime().max_narrowing_iterations)) {}

std::optional<EbpfDomain> Extrapolator::compute_fixpoint(EbpfDomain initial, const Step& step) const {
    AscendingSequence sequence{std::move(initial)};
    EbpfDomain invariant;
    bool exact_fixpoint = false;
    for (unsigned int iteration = 0;;) {
        EbpfDomain new_pre = step(sequence.state());
        if (sequence.covers(new_pre)) {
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
            exact_fixpoint = sequence.state() <= new_pre;
            invariant = std::move(new_pre);
            break;
        }
        ++iteration;
        if (iteration > max_widening_iterations_) {
            // Still growing. No state reached so far is an invariant, and every further step is another
            // pass over the loop body, for as long as the program can keep one more constraint changing.
            return std::nullopt;
        }
        if (iteration < widening_delay_) {
            sequence.join(new_pre);
        } else {
            sequence.widen(new_pre, limits_);
        }
    }

    // Descending (narrowing) sequence. There is nothing to refine at an exact fixpoint.
    for (unsigned int iteration = 0; !exact_fixpoint;) {
        EbpfDomain new_pre = step(invariant);
        if (invariant <= new_pre) {
            break;
        }
        // Every state of this sequence is an invariant of the loop, and the step has just left the states of
        // the body that follow from this one. Stopping here is sound; it gives up further precision.
        if (++iteration > max_narrowing_iterations_) {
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
