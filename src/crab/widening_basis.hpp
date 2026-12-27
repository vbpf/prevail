// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <utility>
#include <vector>

#include "arith/linear_constraint.hpp"
#include "crab/zone_domain.hpp"

namespace prevail {

/// The constraints between numbers that a sequence of widenings has kept so far.
///
/// Widening keeps those constraints of a state that the next state satisfies as well, and drops the others. That there
/// are finitely many of them to drop is what makes the sequence end. But a ZoneDomain is closed: whatever follows from
/// its constraints is a constraint of its own. So closing the result of a widening can bring a dropped constraint back,
/// derived from others, with a slightly larger bound. The next widening drops it again, closing brings it back with a
/// bound that is larger still, and a sequence that widens closed states may never end (#1207).
///
/// The sequence must therefore go on from the constraints that it kept, and not from what follows from them. The two
/// describe the same states. But the operations of ZoneDomain rely on closure (forgetting a variable, for one, would
/// lose whatever holds only through that variable), so constraints that are not closed are not a ZoneDomain. They are
/// this type, which can do no more than a sequence needs.
class WideningBasis final {
    /// The one ZoneDomain that is not closed. It must not leave this class.
    ZoneDomain kept_;

  public:
    explicit WideningBasis(ZoneDomain first) : kept_(std::move(first)) {}

    /// Whether `next` satisfies every constraint. Once a widening by `next` drops nothing, it does.
    [[nodiscard]]
    bool covers(const ZoneDomain& next) const {
        return next <= kept_;
    }

    /// Keep the constraints that `next` satisfies, and add those of `limits` that no longer follow from them. Each
    /// limit is of the form `e <= 0`, and must hold both here and in `next`.
    ///
    /// A step that adds limits closes the constraints first, and so does one in which a variable is gone from `next`,
    /// to keep what holds only through that variable. This is harmless as long as a sequence has finitely many such
    /// steps, and for the second kind it does: a variable that is gone comes back only with a limit.
    void widen(const ZoneDomain& next, const std::vector<LinearConstraint>& limits);

    /// The states that the constraints describe.
    [[nodiscard]]
    ZoneDomain closed() const;
};

} // namespace prevail
