// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <map>
#include <memory>
#include <random>
#include <variant>
#include <vector>

#include <catch2/catch_all.hpp>

#include "cfg/cfg.hpp"
#include "cfg/release_schedule.hpp"
#include "cfg/wto.hpp"
#include "config.hpp"

using namespace prevail;

namespace {

/// Visits a graph as a solver does (see ReleaseSchedule), with a random number of passes over each cycle, and forgets
/// values by the schedule. The values themselves do not matter, only when they are read.
class Visitor {
    const Cfg& cfg;
    const Wto wto;
    const ReleaseSchedule schedule;
    std::mt19937& random;

    enum class Value { none, held, released };
    std::map<Label, Value> values;
    std::map<Label, size_t> last_read;
    size_t now = 0;

    void read(const Label& label) {
        reads_after_release += values[label] == Value::released;
        last_read[label] = ++now;
    }

    void write(const Label& label) {
        values[label] = Value::held;
        peak = std::max<size_t>(peak, std::ranges::count(values | std::views::values, Value::held));
    }

    void visit(const CycleOrLabel& component) {
        const size_t start = now;
        if (const auto label = std::get_if<Label>(&component)) {
            for (const Label& parent : cfg.parents_of(*label)) {
                read(parent);
            }
            write(*label);
        } else {
            const WtoCycle& cycle = *std::get<std::shared_ptr<WtoCycle>>(component);
            for (const Label& parent : cfg.parents_of(cycle.head())) {
                if (!is_component_member(parent, component)) {
                    read(parent);
                }
            }
            for (size_t passes = 1 + random() % 3; passes > 0; passes--) {
                write(cycle.head());
                for (const CycleOrLabel& inner : cycle) {
                    if (inner != CycleOrLabel{cycle.head()}) {
                        visit(inner);
                    }
                }
                for (const Label& parent : cfg.parents_of(cycle.head())) {
                    read(parent);
                }
            }
        }
        for (const Label& label : schedule.released_after(component)) {
            late_releases += last_read[label] <= start;
            values[label] = Value::released;
        }
    }

  public:
    size_t reads_after_release = 0;
    /// Values released after a visit that did not read them, so that an earlier release would have done.
    size_t late_releases = 0;
    /// The most values held at a time.
    size_t peak = 0;

    Visitor(const Cfg& cfg, std::mt19937& random)
        : cfg(cfg), wto(cfg, RuntimeConfig{}.max_loop_nesting_depth), schedule(cfg, wto), random(random) {
        for (const CycleOrLabel& component : wto) {
            visit(component);
        }
    }

    /// The labels whose values are held in the end.
    [[nodiscard]]
    std::vector<Label> held() const {
        std::vector<Label> res;
        for (const auto& [label, value] : values) {
            if (value == Value::held) {
                res.push_back(label);
            }
        }
        return res;
    }
};

} // namespace

TEST_CASE("the release schedule of a graph with nested cycles", "[release_schedule]") {
    // The example of wto.hpp. Its order is: entry 1 2 (3 4 (5 6) 7) 8 exit
    const Cfg cfg = cfg_from_adjacency_list({{Label::entry, {Label{1}}},
                                             {Label{1}, {Label{2}, Label{8}}},
                                             {Label{2}, {Label{3}}},
                                             {Label{3}, {Label{4}}},
                                             {Label{4}, {Label{5}, Label{7}}},
                                             {Label{5}, {Label{6}}},
                                             {Label{6}, {Label{5}, Label{7}}},
                                             {Label{7}, {Label{3}, Label{8}}},
                                             {Label{8}, {Label::exit}}});
    const Wto wto(cfg, RuntimeConfig{}.max_loop_nesting_depth);
    const ReleaseSchedule schedule(cfg, wto);

    // For each component, named by its first label, what is released after it.
    std::map<Label, std::vector<Label>> after_label;
    std::map<Label, std::vector<Label>> after_cycle;
    const auto collect = [&](const auto& self, const auto& scope) -> void {
        for (const CycleOrLabel& component : scope) {
            const auto released = schedule.released_after(component);
            if (const auto label = std::get_if<Label>(&component)) {
                after_label[*label].assign(released.begin(), released.end());
            } else {
                const WtoCycle& cycle = *std::get<std::shared_ptr<WtoCycle>>(component);
                after_cycle[cycle.head()].assign(released.begin(), released.end());
                self(self, cycle);
            }
        }
    };
    collect(collect, wto);

    using Labels = std::vector<Label>;
    CHECK(after_label[Label{1}] == Labels{Label::entry});
    // The head of a cycle reads all its parents after every pass, also 2, which is outside.
    CHECK(after_label[Label{3}].empty());
    CHECK(after_cycle[Label{3}] == Labels{Label{2}});
    CHECK(after_label[Label{4}] == Labels{Label{3}});
    // 6 is read by 5, the head of its cycle, but 7 comes later.
    CHECK(after_cycle[Label{5}].empty());
    CHECK(after_label[Label{6}] == Labels{Label{5}});
    CHECK(after_label[Label{7}] == Labels{Label{4}, Label{6}});
    // 7 is read by 3, the head of its cycle, but 8 comes later. 1 is read by 8, behind the cycle.
    CHECK(after_label[Label{8}] == Labels{Label{1}, Label{7}});
    CHECK(after_label[Label::exit] == Labels{Label{8}});
}

TEST_CASE("no value is read after its release, and none is released later than it could be", "[release_schedule]") {
    std::mt19937 random{1}; // the same graphs with any standard library, unlike its distributions
    size_t with_cycles = 0;
    for (int graph = 0; graph < 3000; graph++) {
        // Any graph: cycles with several entries, nested ones, edges from a label to itself.
        const int size = 2 + static_cast<int>(random() % 12);
        std::map<Label, std::vector<Label>> children{{Label::entry, {Label{0}}}};
        for (int i = 0; i < size; i++) {
            auto& of_label = children[Label{i}];
            for (size_t count = random() % 4; count > 0; count--) {
                const int child = static_cast<int>(random() % (size + 1));
                const Label label = child == size ? Label::exit : Label{child};
                if (std::ranges::find(of_label, label) == of_label.end()) {
                    of_label.push_back(label);
                }
            }
        }
        const Cfg cfg = cfg_from_adjacency_list(children);
        const Visitor visitor{cfg, random};
        CAPTURE(graph);
        CHECK(visitor.reads_after_release == 0);
        CHECK(visitor.late_releases == 0);
        for (const Label& label : visitor.held()) {
            CHECK(cfg.children_of(label).empty());
        }
        bool has_cycle = false;
        Wto(cfg, RuntimeConfig{}.max_loop_nesting_depth).for_each_loop_head([&](const Label&) { has_cycle = true; });
        with_cycles += has_cycle;
    }
    CHECK(with_cycles > 1000);
}

TEST_CASE("the number of values held does not grow with the length of the graph", "[release_schedule]") {
    std::mt19937 random{1};
    // A loop whose body is a chain of branches that join: 3i -> 3i+1 -> 3i+2, and 3i -> 3i+2.
    const auto peak = [&](const int branches) {
        std::map<Label, std::vector<Label>> children{{Label::entry, {Label{0}}}};
        for (int i = 0; i < 3 * branches; i += 3) {
            children[Label{i}] = {Label{i + 1}, Label{i + 2}};
            children[Label{i + 1}] = {Label{i + 2}};
            children[Label{i + 2}] = {Label{i + 3}};
        }
        children[Label{3 * branches}] = {Label{0}, Label::exit};
        return Visitor{cfg_from_adjacency_list(children), random}.peak;
    };
    CHECK(peak(3) == peak(50));
    CHECK(peak(3) <= 5);
}
