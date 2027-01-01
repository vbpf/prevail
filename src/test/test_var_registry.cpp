// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <catch2/catch_all.hpp>

#include <chrono>
#include <functional>
#include <map>
#include <ranges>
#include <set>
#include <string>
#include <vector>

#include "config.hpp"
#include "crab/var_registry.hpp"

using namespace prevail;

TEST_CASE("Each field of each location is one variable", "[var_registry]") {
    const VariableRegistry registry;

    const Location r0 = Reg{0};
    const Location r10 = Reg{10};
    const Location byte = Location::cell(4095, 1);
    const Location word = Location::cell(4088, 8);
    const Location saved_r6 = registry.saved_reg("7", Reg{6});
    const Location deeper_r6 = registry.saved_reg("7/12", Reg{6});
    const std::map<std::string, Location> locations{{"r0", r0},         {"r10", r10},
                                                    {"s[4095]", byte},  {"s[4088...4095]", word},
                                                    {"7/r6", saved_r6}, {"7/12/r6", deeper_r6}};

    // Variable::operator< looks names up in the registry of the thread, which has not met the names of this one.
    const auto precedes = [&](const Variable a, const Variable b) { return registry.precedes(a, b); };
    std::set<Variable, decltype(precedes)> seen{{registry.packet_size(), registry.meta_offset(),
                                                 registry.data_meta_offset(), registry.loop_counter("0"),
                                                 registry.loop_counter("6")},
                                                precedes};
    REQUIRE(seen.size() == 5);
    for (const Variable quantity : seen) {
        // A quantity of the program as a whole describes no location.
        REQUIRE_FALSE(Location::of(quantity).has_value());
        REQUIRE_FALSE(Location::kind_of(quantity).has_value());
    }
    for (const auto& [name, location] : locations) {
        REQUIRE(registry.name(location) == name);
        for (const DataKind kind : iterate_kinds()) {
            const Variable field = location[kind];
            REQUIRE(seen.insert(field).second);
            REQUIRE(Location::of(field) == location);
            REQUIRE(Location::kind_of(field) == kind);
            REQUIRE(registry.name(field) == name + "." + name_of(kind));
        }
    }

    REQUIRE(registry.name(registry.packet_size()) == "packet_size");
    REQUIRE(registry.name(registry.meta_offset()) == "meta_offset");
    REQUIRE(registry.name(registry.data_meta_offset()) == "data_meta_offset");
    REQUIRE(registry.name(registry.loop_counter("6")) == "pc[6]");

    // Asking again gives the same one.
    REQUIRE(registry.saved_reg("7", Reg{6}) == saved_r6);
    REQUIRE(registry.loop_counter("6") == registry.loop_counter("6"));
}

// The order of variables and of locations reaches results (see VariableRegistry::compare). The registry of a thread
// outlives an analysis, so the order must not depend on which names the registry met first.
TEST_CASE("Variables and locations are ordered by what they describe, not by when the registry met them",
          "[var_registry]") {
    using MakeLocation = std::function<Location(const VariableRegistry&)>;
    using MakeVariable = std::function<Variable(const VariableRegistry&)>;
    // In the order they must have.
    const std::vector<MakeLocation> locations{
        // Registers by number: r10 after r2.
        [](const VariableRegistry&) { return Location{Reg{0}}; },
        [](const VariableRegistry&) { return Location{Reg{2}}; },
        [](const VariableRegistry&) { return Location{Reg{10}}; },
        // Cells by offset, 10000 after 4088, and then by size.
        [](const VariableRegistry&) { return Location::cell(4048, 8); },
        [](const VariableRegistry&) { return Location::cell(4088, 1); },
        [](const VariableRegistry&) { return Location::cell(4088, 8); },
        [](const VariableRegistry&) { return Location::cell(10000, 1); },
        // Saved registers by the name of the call site, and then by number.
        [](const VariableRegistry& r) { return r.saved_reg("12", Reg{6}); },
        [](const VariableRegistry& r) { return r.saved_reg("12", Reg{9}); },
        [](const VariableRegistry& r) { return r.saved_reg("12/20", Reg{6}); },
        [](const VariableRegistry& r) { return r.saved_reg("3", Reg{6}); },
        [](const VariableRegistry& r) { return r.saved_reg("3", Reg{7}); },
    };
    const auto field = [&](const size_t i, const DataKind kind) -> MakeVariable {
        return [&locations, i, kind](const VariableRegistry& r) { return locations.at(i)(r)[kind]; };
    };
    std::vector<MakeVariable> variables;
    const auto add_fields = [&](const size_t first, const size_t last) {
        for (size_t i = first; i < last; i++) {
            for (const DataKind kind : {DataKind::svalues, DataKind::uvalues, DataKind::alloc_mem_sizes}) {
                variables.push_back(field(i, kind));
            }
        }
    };
    add_fields(0, 3);
    variables.emplace_back([](const VariableRegistry& r) { return r.meta_offset(); });
    variables.emplace_back([](const VariableRegistry& r) { return r.packet_size(); });
    variables.emplace_back([](const VariableRegistry& r) { return r.data_meta_offset(); });
    add_fields(3, locations.size());
    variables.emplace_back([](const VariableRegistry& r) { return r.loop_counter("12"); });
    variables.emplace_back([](const VariableRegistry& r) { return r.loop_counter("5"); });

    // `backward` meets the names last to first.
    const auto require_order = [](const auto& makers, const bool backward, const auto& precedes) {
        const VariableRegistry registry;
        if (backward) {
            for (const auto& make : makers | std::views::reverse) {
                (void)make(registry);
            }
        }
        for (size_t i = 0; i < makers.size(); i++) {
            for (size_t j = 0; j < makers.size(); j++) {
                const auto a = makers[i](registry);
                const auto b = makers[j](registry);
                INFO(registry.name(a) << " and " << registry.name(b));
                REQUIRE(precedes(registry, a, b) == (i < j));
            }
        }
    };
    for (const bool backward : {false, true}) {
        require_order(locations, backward, [](const VariableRegistry& registry, const Location& a, const Location& b) {
            return registry.compare(a, b) < 0;
        });
        require_order(variables, backward, [](const VariableRegistry& registry, const Variable a, const Variable b) {
            return registry.precedes(a, b);
        });
    }

    // The operators, which ordered containers use, are this order for the registry of the thread.
    const VariableRegistry& registry = variable_registry;
    const Location later = registry.saved_reg("order test 2", Reg{6});
    const Location earlier = registry.saved_reg("order test 1", Reg{6});
    REQUIRE(earlier < later);
    REQUIRE_FALSE(later < earlier);
    REQUIRE(earlier[DataKind::uvalues] < later[DataKind::svalues]);
    REQUIRE(earlier[DataKind::svalues] < earlier[DataKind::uvalues]);
    const Variable later_counter = registry.loop_counter("order test 2");
    REQUIRE(registry.loop_counter("order test 1") < later_counter);
    REQUIRE(later[DataKind::alloc_mem_sizes] < later_counter);
}

TEST_CASE("The largest stack has a location for each of its cells", "[var_registry]") {
    const VariableRegistry registry;
    constexpr uint64_t largest =
        uint64_t{RuntimeConfig::MAX_SUBPROGRAM_STACK_SIZE} * RuntimeConfig::MAX_CALL_STACK_FRAMES_LIMIT;

    REQUIRE(registry.name(Location::cell(largest - 1, 1)) == "s[" + std::to_string(largest - 1) + "]");
    REQUIRE(registry.name(Location::cell(0, largest)) == "s[0..." + std::to_string(largest - 1) + "]");
    REQUIRE(Location::cell(largest - 1, 1) != Location::cell(largest - 2, 1));

    // An offset that no stack has is refused, not taken for that of another cell.
    REQUIRE_THROWS(Location::cell(uint64_t{1} << 28, 8));
    REQUIRE_THROWS(Location::cell(static_cast<uint64_t>(-8), 8));
}

// Regression test: a name was looked up by comparing it with every name created before it, and
// names are never removed. The analysed program decides how many there are (every inlined call
// has registers saved for its caller), so a few kilobytes of bytecode made the analysis, and every
// later analysis on the thread, several times slower. With that lookup this test case compares
// strings about 10^10 times.
TEST_CASE("VariableRegistry does not scan earlier names to find one", "[var_registry]") {
    constexpr int name_count = 100'000;

    const VariableRegistry registry;
    const auto start = std::chrono::steady_clock::now();
    std::vector<Location> locations;
    locations.reserve(name_count);
    for (int i = 0; i < name_count; ++i) {
        locations.push_back(registry.saved_reg(std::to_string(i), Reg{6}));
    }

    int stable = 0;
    int named = 0;
    for (int i = 0; i < name_count; ++i) {
        const std::string call_site = std::to_string(i);
        stable += registry.saved_reg(call_site, Reg{6}) == locations[i];
        named += registry.name(locations[i]) == call_site + "/r6";
    }
    // Tens of seconds with a lookup that scans, a fraction of a second with one that does not.
    REQUIRE(std::chrono::steady_clock::now() - start < std::chrono::seconds(10));
    REQUIRE(stable == name_count);
    REQUIRE(named == name_count);
}
