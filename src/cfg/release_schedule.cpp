// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <cstddef>
#include <map>
#include <memory>
#include <ranges>
#include <variant>
#include <vector>

#include "cfg/release_schedule.hpp"
#include "crab_utils/prevail_errors.hpp"

namespace prevail {

namespace {

/// A component of the order. Its labels are consecutive, so it is given by the first one, which is the head if it is a
/// cycle, and the last one.
struct Component {
    const CycleOrLabel* address;
    size_t first;
    size_t last;

    [[nodiscard]]
    bool contains(const size_t position) const {
        return first <= position && position <= last;
    }

    [[nodiscard]]
    bool over_after(const Component& other) const {
        return last != other.last ? last > other.last : first < other.first;
    }
};

/// The order written out as a list of labels, with the components that each label is in.
struct Layout {
    std::vector<Component> components;
    /// Indices of the components that have the label, from the largest to the label itself.
    std::map<Label, std::vector<size_t>> around;
    size_t labels = 0;

    /// `path` has the components around `scope`, which is the Wto or a cycle.
    // Recurses on cycle-nesting depth, which Wto bounds by max_loop_nesting_depth.
    void add(const auto& scope, std::vector<size_t>& path) {
        for (const CycleOrLabel& component : scope) {
            const size_t index = components.size();
            components.push_back({&component, labels, labels});
            path.push_back(index);
            if (const auto label = std::get_if<Label>(&component)) {
                around.emplace(*label, path);
                labels++;
            } else {
                add(*std::get<std::shared_ptr<WtoCycle>>(component), path);
                components[index].last = labels - 1;
            }
            path.pop_back();
        }
    }

    /// The component whose visit has the last read of the value of `label` by its child `child`.
    [[nodiscard]]
    const Component& last_read(const Label& label, const Label& child) const {
        const size_t from = components[around.at(label).back()].first;
        const std::vector<size_t>& around_child = around.at(child);
        const size_t to = components[around_child.back()].first;
        if (from < to) {
            for (const size_t index : around_child) {
                if (!components[index].contains(from)) {
                    return components[index];
                }
            }
        } else if (around_child.size() >= 2) {
            const Component& cycle = components[around_child[around_child.size() - 2]];
            if (cycle.first == to && cycle.contains(from)) {
                return cycle;
            }
        }
        // The soundness of the solver rests on this too: it would not visit the child again.
        CRAB_ERROR("The edge from ", to_string(label), " to ", to_string(child), " goes back, but not to a loop head");
    }
};

} // namespace

ReleaseSchedule::ReleaseSchedule(const Cfg& cfg, const Wto& wto) {
    Layout layout;
    std::vector<size_t> path;
    layout.add(wto, path);
    for (const Label& label : layout.around | std::views::keys) {
        const Component* last = nullptr;
        for (const Label& child : cfg.children_of(label)) {
            const Component& component = layout.last_read(label, child);
            if (!last || component.over_after(*last)) {
                last = &component;
            }
        }
        if (last) {
            _released_after[last->address].push_back(label);
        }
    }
}

std::span<const Label> ReleaseSchedule::released_after(const CycleOrLabel& component) const {
    const auto it = _released_after.find(&component);
    return it == _released_after.end() ? std::span<const Label>{} : std::span<const Label>{it->second};
}

} // namespace prevail
