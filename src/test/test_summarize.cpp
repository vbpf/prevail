// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <map>
#include <string>
#include <vector>

#include <catch2/catch_all.hpp>

#include "platform.hpp"
#include "test/ebpf_yaml.hpp"
#include "test/parse.hpp"
#include "verifier.hpp"

using namespace prevail;

// That summarize() concludes the same as analyze() is checked for every YAML case, by the code that runs them.

namespace {

using Lines = std::vector<std::string>;

/// The program of `lines` for the Linux platform. A line ending in ':' names the instruction after it.
AnalysisContext context_of(const Lines& lines, const bool termination = false) {
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type("xdp", "")};
    std::map<std::string, Label> labels;
    int index = 0;
    for (const std::string& line : lines) {
        if (line.ends_with(":")) {
            labels.emplace(line.substr(0, line.size() - 1), Label{index});
        } else {
            index++;
        }
    }
    InstructionSeq instructions;
    index = 0;
    for (const std::string& line : lines) {
        if (!line.ends_with(":")) {
            instructions.emplace_back(Label{index++}, parse_instruction(line, labels, info.type), std::nullopt);
        }
    }
    VerifierOptions options{};
    options.runtime.check_for_termination = termination;
    return AnalysisContext{Program::from_sequence(instructions, info, options), options};
}

Lines concat(Lines lines, const Lines& more) {
    lines.insert(lines.end(), more.begin(), more.end());
    return lines;
}

/// `count` stores of a byte, each to a stack byte of its own: every one adds a cell to the state.
Lines byte_stores(const int count) {
    Lines lines;
    for (int i = 1; i <= count; i++) {
        lines.push_back("*(u8 *)(r10 - " + std::to_string(i) + ") = 1");
    }
    return lines;
}

Lines straight_line(const int stores) { return concat(byte_stores(stores), {"r0 = 0", "exit"}); }

Lines one_loop(const int stores) {
    return concat(concat({"r6 = 0", "<loop>:"}, byte_stores(stores)),
                  {"r6 += 1", "if r6 < 3 goto <loop>", "r0 = 0", "exit"});
}

Lines two_calls(const int stores) {
    return concat(concat({"call <sub>", "call <sub>", "r0 = 0", "exit", "<sub>:"}, byte_stores(stores)), {"exit"});
}

} // namespace

// All states together take memory in proportion to the length of the program times the size of a state, and the program
// chooses both.
TEST_CASE("summarize() holds few states at a time, however long the program is", "[summarize]") {
    const auto held = [](const Lines& lines, const bool termination = false) {
        const AnalysisSummary summary = summarize(context_of(lines, termination));
        CHECK_FALSE(summary.failed);
        return summary.peak_states_held;
    };
    CHECK(held(straight_line(16)) <= 3);
    CHECK(held(straight_line(256)) == held(straight_line(16)));
    CHECK(held(one_loop(16)) <= 8);
    CHECK(held(one_loop(256)) == held(one_loop(16)));
    CHECK(held(one_loop(256), true) == held(one_loop(16), true));
    CHECK(held(two_calls(128)) == held(two_calls(16)));

    // analyze() returns the states before and after every instruction.
    CHECK(analyze(context_of(straight_line(256))).peak_states_held >= 2 * 256);
}

TEST_CASE("summarize() applies the rule about an instruction in all its states", "[summarize]") {
    // The base of the load is the context on one path and the stack on the other. No single state shows that.
    const AnalysisContext context = context_of(
        {"*(u64 *)(r10 - 16) = 0", "*(u64 *)(r10 - 8) = 0", "r4 = *(u32 *)(r1 + 16)", "r2 = r10", "r2 += -16",
         "if r4 == 0 goto <load>", "r2 = r1", "<load>:", "r0 = *(u32 *)(r2 + 12)", "r0 = 0", "exit"});
    const AnalysisSummary summary = summarize(context);
    REQUIRE(summary.first_error);
    CHECK(summary.first_error->message.starts_with("Same instruction cannot be used with base pointers of types"));
    CHECK(conclusions(summary) == conclusions(analyze(context)));
}

TEST_CASE("The counter of a loop is not a copy of the instruction at its head", "[summarize]") {
    // The two have the same label indices. Only the load accesses memory.
    SECTION("a load that overwrites its own base register") {
        // r2 is the context at the load, and a number at the counter that follows it.
        const AnalysisContext context = context_of({"r6 = 0", "r2 = r1", "<load>:", "r2 = *(u32 *)(r2 + 12)", "r2 = r1",
                                                    "r6 += 1", "if r6 < 2 goto <load>", "r0 = 0", "exit"},
                                                   true);
        const AnalysisSummary summary = summarize(context);
        CHECK_FALSE(summary.failed);
        CHECK(summary.max_loop_count == 2);
        CHECK(conclusions(summary) == conclusions(analyze(context)));
    }
    SECTION("a load from the context or from the stack is one failure") {
        const AnalysisContext context =
            context_of({"r6 = 0", "*(u64 *)(r10 - 16) = 0", "*(u64 *)(r10 - 8) = 0", "r4 = *(u32 *)(r1 + 16)",
                        "r2 = r10", "r2 += -16", "if r4 == 0 goto <load>", "r2 = r1",
                        "<load>:", "r0 = *(u32 *)(r2 + 12)", "r6 += 1", "if r6 < 2 goto <load>", "r0 = 0", "exit"},
                       true);
        const AnalysisResult result = analyze(context);
        REQUIRE(result.first_error);
        CHECK(result.first_error->message.starts_with("Same instruction cannot be used with base pointers of types"));
        CHECK(conclusions(summarize(context)) == conclusions(result));
        const auto slices = result.compute_failure_slices(context);
        REQUIRE(slices.size() == 1);
        CHECK(slices.front().failing_label == Label{8});
    }
}
