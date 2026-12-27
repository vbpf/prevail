// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <set>
#include <sstream>

#include <catch2/catch_all.hpp>

#include "cfg/cfg.hpp"
#include "cfg/wto.hpp"
#include "config.hpp"

using namespace prevail;

static Wto make_figure1_wto() {
    return Wto(cfg_from_adjacency_list({{Label::entry, {Label{1}}},
                                        {Label{1}, {Label{2}}},
                                        {Label{2}, {Label{3}}},
                                        {Label{3}, {Label{4}}},
                                        {Label{4}, {Label{5}, Label{7}}},
                                        {Label{5}, {Label{6}}},
                                        {Label{6}, {Label{5}, Label{7}}},
                                        {Label{7}, {Label{3}, Label{8}}},
                                        {Label{8}, {Label::exit}}}),
               RuntimeConfig{}.max_loop_nesting_depth);
}

TEST_CASE("wto figure 1", "[wto]") {
    // Construct the example graph in figure 1 of Bourdoncle,
    // "Efficient chaotic iteration strategies with widenings", 1993.
    const Wto wto = make_figure1_wto();

    std::ostringstream os;
    os << wto;
    REQUIRE(os.str() == "entry 1 2 ( 3 4 ( 5 6 ) 7 ) 8 exit \n");
}

TEST_CASE("for_each_label visits each member of a component once", "[wto]") {
    const Wto wto = make_figure1_wto();
    size_t count = 0;
    for (const CycleOrLabel& component : wto) {
        std::set<Label> visited;
        for_each_label(component, [&](const Label& label) {
            CHECK(visited.insert(label).second);
            CHECK(is_component_member(label, component));
        });
        count += visited.size();
    }
    // The labels 1 to 8, the entry and the exit. Those of the inner cycle (5 6) are members of the outer one.
    CHECK(count == 10);
}

TEST_CASE("wto figure 2a", "[wto]") {
    // Construct the example graph in figure 2a of Bourdoncle,
    // "Efficient chaotic iteration strategies with widenings", 1993.
    const Wto wto(cfg_from_adjacency_list({{Label::entry, {Label{1}}},
                                           {Label{1}, {Label{2}, Label{4}}},
                                           {Label{2}, {Label{3}}},
                                           {Label{3}, {Label::exit}},
                                           {Label{4}, {Label{3}, Label{5}}},
                                           {Label{5}, {Label{4}}}}),
                  RuntimeConfig{}.max_loop_nesting_depth);

    std::ostringstream os;
    os << wto;
    REQUIRE(os.str() == "entry 1 ( 4 5 ) 2 3 exit \n");
}

TEST_CASE("wto figure 2b", "[wto]") {
    // Construct the example graph in figure 2b of Bourdoncle,
    // "Efficient chaotic iteration strategies with widenings", 1993.
    const Wto wto(cfg_from_adjacency_list({{Label::entry, {Label{1}}},
                                           {Label{1}, {Label{2}, Label{4}}},
                                           {Label{2}, {Label{3}}},
                                           {Label{3}, {Label{1}, Label::exit}},
                                           {Label{4}, {Label{3}}}}),
                  RuntimeConfig{}.max_loop_nesting_depth);

    std::ostringstream os;
    os << wto;
    REQUIRE(os.str() == "entry ( 1 4 2 3 ) exit \n");
}

TEST_CASE("wto nesting outermost head tracks maximal SCC", "[wto]") {
    const Wto wto = make_figure1_wto();

    REQUIRE(wto.nesting(Label{2}).outermost_head() == std::optional<Label>{});
    REQUIRE(wto.nesting(Label{1}).outermost_head() == std::optional<Label>{});
    REQUIRE(wto.nesting(Label{3}).outermost_head() == std::optional<Label>{});
    REQUIRE(wto.nesting(Label{4}).outermost_head() == std::optional<Label>{Label{3}});
    REQUIRE(wto.nesting(Label{5}).outermost_head() == std::optional<Label>{Label{3}});
    REQUIRE(wto.nesting(Label{6}).outermost_head() == std::optional<Label>{Label{3}});
    REQUIRE(wto.nesting(Label{7}).outermost_head() == std::optional<Label>{Label{3}});
    REQUIRE(wto.nesting(Label{8}).outermost_head() == std::optional<Label>{});
}

// `depth` cycles nested in one another: 1 -> 2 -> ... -> depth, with a back edge from the last
// vertex to every vertex (itself included).
static Cfg make_nested_cycles_cfg(const int depth) {
    std::map<Label, std::vector<Label>> adjacency{{Label::entry, {Label{1}}}};
    for (int i = 1; i < depth; i++) {
        adjacency[Label{i}] = {Label{i + 1}};
    }
    for (int i = 1; i <= depth; i++) {
        adjacency[Label{depth}].push_back(Label{i});
    }
    adjacency[Label{depth}].push_back(Label::exit);
    return cfg_from_adjacency_list(adjacency);
}

TEST_CASE("wto nesting depth is bounded", "[wto]") {
    const int limit = RuntimeConfig{}.max_loop_nesting_depth;

    const Wto wto(make_nested_cycles_cfg(limit), limit);
    int heads = 0;
    wto.for_each_loop_head([&](const Label&) { heads++; });
    REQUIRE(heads == limit);

    REQUIRE_THROWS_WITH(Wto(make_nested_cycles_cfg(limit + 1), limit),
                        Catch::Matchers::ContainsSubstring("loop nesting depth exceeds " + std::to_string(limit) +
                                                           " (max_loop_nesting_depth)"));
    // Deep enough to overflow the C++ stack in any consumer that recurses on nesting depth.
    REQUIRE_THROWS_AS(Wto(make_nested_cycles_cfg(20000), RuntimeConfig::MAX_LOOP_NESTING_DEPTH_LIMIT),
                      RuntimeInputError);
}

TEST_CASE("max_loop_nesting_depth sets the deepest nest a Wto accepts", "[wto][config]") {
    // Lowered, it rejects a nest the default accepts.
    REQUIRE_NOTHROW(Wto(make_nested_cycles_cfg(4), 4));
    REQUIRE_THROWS_WITH(Wto(make_nested_cycles_cfg(5), 4),
                        Catch::Matchers::ContainsSubstring("loop nesting depth exceeds 4 (max_loop_nesting_depth)"));

    // At the ceiling, the structural consumers that recurse once per level (construction, printing and
    // destruction) handle the deepest nest the option can admit.
    constexpr int ceiling = RuntimeConfig::MAX_LOOP_NESTING_DEPTH_LIMIT;
    {
        const Wto wto(make_nested_cycles_cfg(ceiling), ceiling);
        int heads = 0;
        wto.for_each_loop_head([&](const Label&) { heads++; });
        REQUIRE(heads == ceiling);
        std::ostringstream os;
        os << wto;
        REQUIRE_FALSE(os.str().empty());
    }
    REQUIRE_THROWS_AS(Wto(make_nested_cycles_cfg(ceiling + 1), ceiling), RuntimeInputError);
}
