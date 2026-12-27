// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

// wto.hpp and wto.cpp implement Weak Topological Ordering as defined in
// Bourdoncle, "Efficient chaotic iteration strategies with widenings", 1993
// http://citeseerx.ist.psu.edu/viewdoc/summary?doi=10.1.1.38.3574
//
// Using the example from section 3.1 in the paper, the graph:
//
//         4 --> 5 <-> 6
//         ^ \________ |
//         |          vv
//         3 <-------- 7
//         ^           |
//         |           v
//   1 --> 2 --------> 8
//
// results in the WTO: 1 2 (3 4 (5 6) 7) 8
// where a single vertex is represented via Label, and a
// cycle such as (5 6) is represented via a wto_cycle_t.
// Each arrow points to a CycleOrLabel, which can be either a
// single vertex such as 8, or a cycle such as (5 6).

#include <memory>
#include <optional>
#include <stack>
#include <utility>
#include <variant>
#include <vector>

#include "cfg/cfg.hpp"
#include "cfg/label.hpp"

namespace prevail {

// Bourdoncle, "Efficient chaotic iteration strategies with widenings", 1993
// uses the notation w(c) to refer to the set of heads of the nested components
// containing a vertex c.  This class holds such a set of heads.  The table
// mapping c to w(c) is stored outside the class, in wto_collector_t._nesting.
class WtoNesting final {
    // To optimize insertion performance, the list of heads is stored in reverse
    // order, i.e., from innermost to outermost cycle.
    std::vector<Label> _heads;

    friend class PrintVisitor;

  public:
    explicit WtoNesting(std::vector<Label>&& heads) : _heads(std::move(heads)) {}

    [[nodiscard]]
    std::optional<Label> outermost_head() const {
        if (_heads.empty()) {
            return std::nullopt;
        }
        return _heads.back();
    }

    // Test whether this nesting is a longer subset of another nesting.
    bool operator>(const WtoNesting& nesting) const;
};

// Define types used by both this header file and wto_cycle.hpp
using CycleOrLabel = std::variant<std::shared_ptr<class WtoCycle>, Label>;
using WtoPartition = std::vector<CycleOrLabel>;

namespace detail {
// Shared iterative traversal backing Wto::for_each_loop_head and
// WtoCycle::for_each_loop_head, so the (soundness-relevant) traversal invariant lives in
// one place. Forward-declared here and defined once WtoCycle is complete (below).
template <typename Range, typename F>
void wto_for_each_loop_head(const Range& top_level, F&& f);
} // namespace detail

// Bourdoncle, "Efficient chaotic iteration strategies with widenings", 1993
// section 3 uses the term "nested component" to refer to what WtoCycle implements.
class WtoCycle final {
    // List of subcomponents (i.e., vertices or other cycles) contained in this cycle.
    WtoPartition _components;

    // The cycle containing this cycle, or null if there is no parent cycle.
    std::weak_ptr<WtoCycle> _containing_cycle;

    friend class Wto;
    friend class WtoBuilder;

  public:
    explicit WtoCycle(const std::weak_ptr<WtoCycle>& containing_cycle) : _containing_cycle(containing_cycle) {}

    // Get a vertex of an entry point of the cycle.
    [[nodiscard]]
    const Label& head() const {
        // Any cycle must start with a vertex, not another cycle,
        // per Definition 1 in the paper.  Since the vector is in reverse
        // order, the head is the last element.
        if (_components.empty()) {
            CRAB_ERROR("Empty cycle");
        }
        if (const auto label = std::get_if<Label>(&_components.back())) {
            return *label;
        }
        CRAB_ERROR("Expected Label at the back of _components");
    }

    [[nodiscard]]
    WtoPartition::const_reverse_iterator begin() const {
        return _components.crbegin();
    }

    [[nodiscard]]
    WtoPartition::const_reverse_iterator end() const {
        return _components.crend();
    }

    void for_each_loop_head(auto&& f) const { detail::wto_for_each_loop_head(*this, f); }
};

namespace detail {
template <typename Range, typename F>
void wto_for_each_loop_head(const Range& top_level, F&& f) {
    // Iterative (explicit work-stack) rather than recursive on cycle-nesting depth, which a
    // crafted CFG could drive deep enough to overflow the stack. Seeds from the given
    // top-level components (a Wto or a WtoCycle) and visits every nested cycle head once.
    std::vector<const WtoCycle*> stack;
    for (const auto& component : top_level) {
        if (const auto pc = std::get_if<std::shared_ptr<WtoCycle>>(&component)) {
            stack.push_back(pc->get());
        }
    }
    while (!stack.empty()) {
        const WtoCycle* const cycle = stack.back();
        stack.pop_back();
        f(cycle->head());
        for (const auto& component : *cycle) {
            if (const auto pc = std::get_if<std::shared_ptr<WtoCycle>>(&component)) {
                stack.push_back(pc->get());
            }
        }
    }
}
} // namespace detail

/// Call `f` with each label of `component` once, those of the cycles inside it included.
void for_each_label(const CycleOrLabel& component, auto&& f) {
    // Iterative, as in wto_for_each_loop_head.
    std::vector<const CycleOrLabel*> stack{&component};
    while (!stack.empty()) {
        const CycleOrLabel* const current = stack.back();
        stack.pop_back();
        if (const auto label = std::get_if<Label>(current)) {
            f(*label);
            continue;
        }
        // The head is one of the components.
        for (const CycleOrLabel& inner : *std::get<std::shared_ptr<WtoCycle>>(*current)) {
            stack.push_back(&inner);
        }
    }
}

// Check if node is a member of the wto component.
bool is_component_member(const Label& label, const CycleOrLabel& component);

class Wto final {
    // Top level components, in reverse order.
    WtoPartition _components;

    // Table mapping label to the cycle containing the label.
    std::map<Label, std::weak_ptr<WtoCycle>> _containing_cycle;

    // Table mapping label to the list of heads of cycles containing the label.
    // This is an on-demand cache, since for most vertices the nesting is never
    // looked at so we only create a WtoNesting for cases we actually need it.
    mutable std::map<Label, WtoNesting> _nesting;

    std::vector<Label> collect_heads(const Label& label) const;
    std::optional<Label> head(const Label& label) const;

    Wto() = default;
    friend class WtoBuilder;

  public:
    // Consumers that follow the nesting structurally use one native stack frame (or more) per
    // level: the fixpoint iterator, operator<<, and the destructor of the shared_ptr chain itself.
    // Bounding the depth where cycles are created (RuntimeConfig::max_loop_nesting_depth, at most
    // RuntimeConfig::MAX_LOOP_NESTING_DEPTH_LIMIT) keeps a crafted CFG from overflowing the C++
    // stack in any of them.
    // The default rejects little that could be analyzed in practice: the fixpoint iterator runs the
    // body of a cycle several times unless the state at its head is stable from the start, and each
    // run solves the cycles nested in it again, so the work on a nest grows geometrically with its
    // depth (see RuntimeConfig::max_fixpoint_evaluations).
    //
    // Throws RuntimeInputError if the cycles of cfg nest deeper than max_nesting_depth.
    Wto(const Cfg& cfg, int max_nesting_depth);

    [[nodiscard]]
    WtoPartition::const_reverse_iterator begin() const {
        return _components.crbegin();
    }

    [[nodiscard]]
    WtoPartition::const_reverse_iterator end() const {
        return _components.crend();
    }

    friend std::ostream& operator<<(std::ostream& o, const Wto& wto);
    const WtoNesting& nesting(const Label& label) const;

    /**
     * Visit the heads of all loops in the WTO.
     *
     * @param f The callable to be invoked for each loop head.
     *
     * The order in which the heads are visited is not specified.
     */
    void for_each_loop_head(auto&& f) const { detail::wto_for_each_loop_head(*this, f); }
};
} // namespace prevail
