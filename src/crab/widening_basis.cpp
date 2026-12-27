// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <cassert>
#include <optional>
#include <ranges>

#include "crab/widening_basis.hpp"

namespace prevail {

void WideningBasis::widen(const ZoneDomain& next, const std::vector<LinearConstraint>& limits) {
    if (std::ranges::any_of(kept_.vert_map_ | std::views::keys,
                            [&](const Variable v) { return !next.vert_map_.contains(v); })) {
        kept_.normalize();
    }
    kept_ = kept_.widen_unclosed(next);
    if (limits.empty()) {
        return;
    }
    const ZoneDomain widened = closed();
    ZoneDomain missing;
    for (const LinearConstraint& limit : limits) {
        assert(limit.kind() == ConstraintKind::LESS_THAN_OR_EQUALS_ZERO);
        if (widened.eval_interval(limit.expression()).ub() > 0) {
            [[maybe_unused]]
            const bool feasible = missing.add_constraint(limit);
            assert(feasible);
        }
    }
    if (missing.is_top()) {
        return;
    }
    // Both operands of the widening satisfy the limits, so this cannot be empty. If it were, leaving the limits out
    // would still be sound.
    std::optional<ZoneDomain> limited = widened.meet(missing);
    assert(limited);
    if (limited) {
        kept_ = std::move(*limited);
    }
}

ZoneDomain WideningBasis::closed() const {
    ZoneDomain res = kept_;
    res.normalize();
    return res;
}

} // namespace prevail
