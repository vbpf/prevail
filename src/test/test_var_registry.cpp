// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <catch2/catch_all.hpp>

#include <chrono>
#include <functional>
#include <ranges>
#include <string>
#include <vector>

#include "crab/var_registry.hpp"

using namespace prevail;

TEST_CASE("VariableRegistry gives each name one variable", "[var_registry]") {
    const VariableRegistry registry;

    // Variables whose id is their description, and one known by name.
    const Variable r0_svalue = registry.reg(DataKind::svalues, 0);
    const Variable r0_type = registry.type_reg(0);
    const Variable cell_type = registry.cell_var(DataKind::types, 4095, 1);
    const Variable saved_r6_type = registry.stack_frame_var(DataKind::types, 6, "7");

    REQUIRE(registry.name(r0_svalue) == "r0.svalue");
    REQUIRE(registry.name(r0_type) == "r0.type");
    REQUIRE(registry.name(cell_type) == "s[4095].type");
    REQUIRE(registry.name(saved_r6_type) == "7/r6.type");
    REQUIRE(registry.name(registry.packet_size()) == "packet_size");

    REQUIRE(r0_svalue != r0_type);
    REQUIRE(cell_type != saved_r6_type);

    // Asking again, by the same route or by another one, gives the same variable.
    REQUIRE(registry.reg(DataKind::svalues, 0) == r0_svalue);
    REQUIRE(registry.kind_var(DataKind::svalues, r0_type) == r0_svalue);
    REQUIRE(registry.cell_var(DataKind::types, 4095, 1) == cell_type);
    REQUIRE(registry.stack_frame_var(DataKind::types, 6, "7") == saved_r6_type);

    const Variable cell_packet_offset = registry.kind_var(DataKind::packet_offsets, cell_type);
    REQUIRE(registry.name(cell_packet_offset) == "s[4095].packet_offset");
    REQUIRE(registry.kind_var(DataKind::packet_offsets, cell_type) == cell_packet_offset);
    REQUIRE(registry.cell_var(DataKind::packet_offsets, 4095, 1) == cell_packet_offset);
}

// Regression test: a name was looked up by comparing it with every name created before it, and
// names are never removed. The analysed program decides how many there are (every inlined call
// leaves a set for the saved registers, every stack cell has its own), and the fixpoint asks for
// the kind variables of every stack cell at each loop head, so a few kilobytes of bytecode made
// the analysis, and every later analysis on the thread, several times slower. With that lookup
// this test case compares strings about 10^10 times.
TEST_CASE("VariableRegistry does not scan earlier names to find one", "[var_registry]") {
    constexpr int name_count = 100'000;

    const VariableRegistry registry;
    const Variable first_builtin = registry.reg(DataKind::svalues, 0);
    const Variable last_builtin = registry.data_meta_offset();

    const auto start = std::chrono::steady_clock::now();
    std::vector<Variable> variables;
    variables.reserve(name_count);
    for (int i = 0; i < name_count; ++i) {
        variables.push_back(registry.stack_frame_var(DataKind::svalues, 6, std::to_string(i)));
    }

    int stable = 0;
    int named = 0;
    int distinct = 0;
    for (int i = 0; i < name_count; ++i) {
        const std::string prefix = std::to_string(i);
        stable += registry.stack_frame_var(DataKind::svalues, 6, prefix) == variables[i];
        named += registry.name(variables[i]) == prefix + "/r6.svalue";
        // Distinct names have distinct variables.
        distinct += variables[i] != (i == 0 ? last_builtin : variables[i - 1]);
    }
    // Tens of seconds with a lookup that scans, a fraction of a second with one that does not.
    REQUIRE(std::chrono::steady_clock::now() - start < std::chrono::seconds(10));
    REQUIRE(stable == name_count);
    REQUIRE(named == name_count);
    REQUIRE(distinct == name_count);

    // The names created since do not change the variables that are not known by name.
    REQUIRE(registry.reg(DataKind::svalues, 0) == first_builtin);
    REQUIRE(registry.data_meta_offset() == last_builtin);
    REQUIRE(registry.name(last_builtin) == "data_meta_offset");
}

// A variable is its description packed into an id where that fits, and the index of its name where it does not.
// Either way it has the name it always had, and the registry says of it what the name says.
TEST_CASE("VariableRegistry says the same of a variable whether it knows it by id or by name", "[var_registry]") {
    const VariableRegistry registry;
    constexpr int64_t too_far = int64_t{1} << 40;
    constexpr int too_large = 70000;
    const std::vector<std::pair<Variable, std::string>> variables{
        {registry.reg(DataKind::svalues, 10), "r10.svalue"},
        {registry.reg(DataKind::uvalues, 0), "r0.uvalue"},
        {registry.type_reg(3), "r3.type"},
        {registry.reg(DataKind::stack_numeric_sizes, 2), "r2.stack_numeric_size"},
        {registry.reg(DataKind::shared_region_sizes, 2), "r2.shared_region_size"},
        {registry.reg(DataKind::shared_accesses, 2), "r2.shared_access"},
        {registry.reg(DataKind::func_offsets, 9), "r9.func_offset"},
        {registry.meta_offset(), "meta_offset"},
        {registry.packet_size(), "packet_size"},
        {registry.data_meta_offset(), "data_meta_offset"},
        {registry.cell_var(DataKind::svalues, 4088, 8), "s[4088...4095].svalue"},
        {registry.cell_var(DataKind::uvalues, 4092, 4), "s[4092...4095].uvalue"},
        {registry.cell_var(DataKind::types, 4095, 1), "s[4095].type"},
        {registry.cell_var(DataKind::stack_numeric_sizes, 0, 8), "s[0...7].stack_numeric_size"},
        // A cell too far into the stack, and one too large, for an id.
        {registry.cell_var(DataKind::types, too_far, 8), "s[1099511627776...1099511627783].type"},
        {registry.cell_var(DataKind::uvalues, too_far, 8), "s[1099511627776...1099511627783].uvalue"},
        {registry.cell_var(DataKind::shared_region_sizes, 0, too_large), "s[0...69999].shared_region_size"},
        // A register saved for a call frame, and a loop counter.
        {registry.stack_frame_var(DataKind::types, 6, "7"), "7/r6.type"},
        {registry.stack_frame_var(DataKind::uvalues, 6, "7/12"), "7/12/r6.uvalue"},
        {registry.stack_frame_var(DataKind::stack_numeric_sizes, 7, "7"), "7/r7.stack_numeric_size"},
        {registry.stack_frame_var(DataKind::shared_accesses, 8, "7"), "7/r8.shared_access"},
        {registry.loop_counter("12"), "pc[12]"},
    };

    for (size_t i = 0; i < variables.size(); i++) {
        const auto& [variable, name] = variables[i];
        INFO(name);
        REQUIRE(registry.name(variable) == name);
        REQUIRE(registry.is_type(variable) == name.ends_with(".type"));
        REQUIRE(registry.is_unsigned(variable) == name.ends_with(".uvalue"));
        REQUIRE(registry.is_shared_access(variable) == name.ends_with(".shared_access"));
        REQUIRE(registry.is_min_only(variable) == (name.ends_with(".stack_numeric_size") ||
                                                   name.ends_with(".shared_region_size") || name == "packet_size"));
        REQUIRE(registry.is_in_stack(variable) == name.starts_with('s'));
        for (size_t j = 0; j < i; j++) {
            REQUIRE(variable != variables[j].first);
        }
        // Another kind of the same register or cell is reached from this one, and this one from it.
        if (const size_t dot = name.rfind('.'); dot != std::string::npos) {
            const Variable map_fd = registry.kind_var(DataKind::map_fds, variable);
            REQUIRE(registry.name(map_fd) == name.substr(0, dot) + ".map_fd");
            REQUIRE(registry.kind_var(regkind(name.substr(dot + 1)), map_fd) == variable);
        }
    }
}

// The order of variables reaches analysis results (see VariableRegistry::precedes), and a registry meets names in
// the order in which the programs of its thread use them. Were the variables known by name ordered by their
// indices, as all variables once were, one program on a thread could change the invariants, and the verdict, of
// the next.
TEST_CASE("VariableRegistry orders variables by what they describe, not by when it met them", "[var_registry]") {
    using Make = std::function<Variable(const VariableRegistry&)>;
    static constexpr int64_t too_far = int64_t{1} << 40;
    // In the order they must have.
    const std::vector<Make> in_order{
        // The variables of a register: by register number (r10 after r2), then by kind.
        [](const VariableRegistry& r) { return r.type_reg(0); },
        [](const VariableRegistry& r) { return r.reg(DataKind::svalues, 0); },
        [](const VariableRegistry& r) { return r.reg(DataKind::func_offsets, 0); },
        [](const VariableRegistry& r) { return r.reg(DataKind::svalues, 1); },
        [](const VariableRegistry& r) { return r.reg(DataKind::shared_accesses, 2); },
        [](const VariableRegistry& r) { return r.reg(DataKind::svalues, 10); },
        // The variables of neither a register nor a stack cell.
        [](const VariableRegistry& r) { return r.meta_offset(); },
        [](const VariableRegistry& r) { return r.packet_size(); },
        [](const VariableRegistry& r) { return r.data_meta_offset(); },
        // The variables of a stack cell: by offset (10000 after 4088), then size, then kind.
        [](const VariableRegistry& r) { return r.cell_var(DataKind::svalues, 4048, 8); },
        [](const VariableRegistry& r) { return r.cell_var(DataKind::uvalues, 4048, 8); },
        [](const VariableRegistry& r) { return r.cell_var(DataKind::uvalues, 4088, 1); },
        [](const VariableRegistry& r) { return r.cell_var(DataKind::types, 4088, 8); },
        [](const VariableRegistry& r) { return r.cell_var(DataKind::svalues, 4088, 8); },
        [](const VariableRegistry& r) { return r.cell_var(DataKind::svalues, 10000, 1); },
        // The variables known by name, by name: the registers saved for a call frame, the loop counters, and a
        // cell too far into the stack for its offset to fit in an id.
        [](const VariableRegistry& r) { return r.stack_frame_var(DataKind::svalues, 6, "3/7"); },
        [](const VariableRegistry& r) { return r.stack_frame_var(DataKind::svalues, 6, "3"); },
        [](const VariableRegistry& r) { return r.loop_counter("12"); },
        [](const VariableRegistry& r) { return r.loop_counter("5"); },
        [](const VariableRegistry& r) { return r.cell_var(DataKind::svalues, too_far, 8); },
        [](const VariableRegistry& r) { return r.cell_var(DataKind::uvalues, too_far, 8); },
    };

    const auto require_order = [&](const VariableRegistry& registry, const std::vector<Variable>& variables) {
        for (size_t i = 0; i < variables.size(); i++) {
            for (size_t j = 0; j < variables.size(); j++) {
                INFO(registry.name(variables[i]) << " and " << registry.name(variables[j]));
                REQUIRE(registry.precedes(variables[i], variables[j]) == (i < j));
            }
        }
    };

    // One registry meets the names first to last, the other last to first.
    const VariableRegistry forward;
    std::vector<Variable> named_forward;
    for (const Make& make : in_order) {
        named_forward.push_back(make(forward));
    }
    require_order(forward, named_forward);

    const VariableRegistry backward;
    std::vector<Variable> named_backward;
    for (const Make& make : in_order | std::views::reverse) {
        named_backward.push_back(make(backward));
    }
    std::ranges::reverse(named_backward);
    require_order(backward, named_backward);
}
