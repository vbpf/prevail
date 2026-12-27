// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <map>
#include <span>
#include <vector>

#include "cfg/cfg.hpp"
#include "cfg/label.hpp"
#include "cfg/wto.hpp"

namespace prevail {

/// When a solver that follows a weak topological order may forget the value that it has for each label.
///
/// The solver visits the components of the order one after the other. Visiting a label reads the values of its parents,
/// and then writes its own. Visiting a cycle first reads the values of those parents of its head that are outside the
/// cycle. Then it makes passes over the cycle, as many as it takes: a pass writes the value of the head, visits the
/// other components of the cycle, and reads the values of all the parents of the head.
///
/// So the value of a label L is read by the children of L. An edge from L to a child C is of one of two kinds, which is
/// what makes the order a weak topological order, and each kind has a last read:
///
///   - C comes after L. Let K be the largest component that has C but not L. K is visited after L is, and may read the
///     value many times if it is a cycle. Once the visit of K is over, C has read the value for the last time.
///   - C is the head of a cycle that has L (or is L). C reads the value at the end of each pass, for the last time at
///     the end of the last pass, when the visit of the cycle is over.
///
/// The value may be forgotten after the last of these visits. If there is a cycle around all this, its next pass visits
/// L again before anything reads the value of L, so that the value of this pass is not missed.
///
/// Of the components above, the last to be over is the one that ends last in the order. If two end at the same label,
/// one contains the other, and the larger one is over last.
class ReleaseSchedule final {
    /// The components are those of the Wto itself, and identified by their addresses.
    std::map<const CycleOrLabel*, std::vector<Label>> _released_after;

  public:
    /// `wto` must be the order of `cfg`, and outlive the schedule.
    ReleaseSchedule(const Cfg& cfg, const Wto& wto);

    /// The labels whose values nothing reads after `component`, one of those of the Wto, has been visited, until they
    /// are visited again. A label without children is never among them.
    [[nodiscard]]
    std::span<const Label> released_after(const CycleOrLabel& component) const;
};

} // namespace prevail
