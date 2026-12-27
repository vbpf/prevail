// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include "crab/split_state.hpp"

#include <algorithm>
#include <cassert>
#include <ranges>
#include <utility>

namespace prevail {

bool SplitState::Fact::covers(const Fact& other) const {
    return other.types.is_subset_of(types) && (!number || number == other.number);
}

std::vector<SplitState::Fact> SplitState::facts_of(const EbpfDomain& state, const TestedValues& tested) {
    std::vector<Fact> facts;
    facts.reserve(tested.registers.size() + tested.slots.size());
    const auto add = [&](const Location& location) {
        const TypeSet types = state.state.types_of(location);
        std::optional<Number> number;
        // The null of a nullable pointer is a number too.
        if (types.contains(T_NUM)) {
            number = state.state.eval_interval(location[DataKind::svalues]).singleton();
        }
        facts.push_back(Fact{types, number});
    };
    for (const Reg& reg : tested.registers) {
        add(reg);
    }
    if (!tested.slots.empty()) {
        const std::optional<int64_t> frame_top = state.get_stack_offset(Reg{R10_STACK_POINTER});
        for (const auto& [offset, width] : tested.slots) {
            if (frame_top && *frame_top + offset >= 0) {
                add(Location::cell(gsl::narrow<uint64_t>(*frame_top + offset), gsl::narrow<uint64_t>(width)));
            } else {
                facts.push_back(Fact{TypeSet::all(), {}});
            }
        }
    }
    return facts;
}

void SplitState::add(const EbpfDomain& state, const TestedValues& tested, const size_t limit) {
    assert(limit > 0);
    if (state.is_bottom()) {
        return;
    }
    if (limit == 1) {
        if (parts_.empty()) {
            parts_.push_back(Part{EbpfDomain::bottom(), {}});
        }
        parts_.front().state |= state;
        return;
    }
    std::vector<Fact> facts = facts_of(state, tested);
    const auto same = std::ranges::find(parts_, facts, &Part::facts);
    if (same != parts_.end()) {
        same->state |= state;
        return;
    }
    // A state within another one adds no runs. This is only possible if the other one knows no more of the tested
    // values.
    const auto covers = [](const Part& a, const Part& b) {
        return std::ranges::equal(a.facts, b.facts, [](const Fact& x, const Fact& y) { return x.covers(y); }) &&
               b.state <= a.state;
    };
    // Joining with bottom closes the state, as joining several states does.
    Part part{EbpfDomain::bottom(), std::move(facts)};
    part.state |= state;
    if (std::ranges::any_of(parts_, [&](const Part& other) { return covers(other, part); })) {
        return;
    }
    std::erase_if(parts_, [&](const Part& other) { return covers(part, other); });
    if (parts_.size() < limit) {
        parts_.push_back(std::move(part));
        return;
    }
    Part& last = parts_.back();
    last.state |= part.state;
    last.facts = facts_of(last.state, tested);
}

std::vector<EbpfDomain> SplitState::take_states() && {
    std::vector<EbpfDomain> states;
    states.reserve(parts_.size());
    for (Part& part : parts_) {
        states.push_back(std::move(part.state));
    }
    parts_.clear();
    return states;
}

EbpfDomain SplitState::join(const std::vector<EbpfDomain>& states) {
    if (states.size() == 1) {
        return states.front();
    }
    EbpfDomain result = EbpfDomain::bottom();
    for (const EbpfDomain& state : states) {
        result |= state;
    }
    return result;
}

} // namespace prevail
