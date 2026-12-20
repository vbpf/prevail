// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <sstream>

#include <catch2/catch_all.hpp>

#include "platform.hpp"
#include "test/parse.hpp"
#include "verifier.hpp"

using namespace prevail;

namespace {

/// The program of `lines` for the Linux platform. A line ending in ':' names the instruction after it.
Program program_of(const std::vector<std::string>& lines, const VerifierOptions& options,
                   const std::string& section = "xdp") {
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type(section, "")};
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
    return Program::from_sequence(instructions, info, options);
}

AnalysisResult analysis_of(const std::vector<std::string>& lines, const bool keep_invariants,
                           const bool termination = false, const std::string& section = "xdp") {
    VerifierOptions options{};
    options.verbosity_opts.keep_invariants = keep_invariants;
    options.runtime.check_for_termination = termination;
    return analyze(program_of(lines, options, section), options);
}

/// `count` stores of a byte, each to a stack byte of its own: every one adds a cell to the state.
std::vector<std::string> byte_stores(const int count) {
    std::vector<std::string> lines;
    for (int i = 1; i <= count; i++) {
        lines.push_back("*(u8 *)(r10 - " + std::to_string(i) + ") = 1");
    }
    return lines;
}

std::vector<std::string> concat(std::vector<std::string> lines, const std::vector<std::string>& more) {
    lines.insert(lines.end(), more.begin(), more.end());
    return lines;
}

std::vector<std::string> straight_line(const int stores) { return concat(byte_stores(stores), {"r0 = 0", "exit"}); }

std::vector<std::string> one_loop(const int stores) {
    return concat(concat({"r6 = 0", "<loop>:"}, byte_stores(stores)),
                  {"r6 += 1", "if r6 < 3 goto <loop>", "r0 = 0", "exit"});
}

/// `count` conditional jumps over one instruction each: every join has two parents.
std::vector<std::string> diamonds(const int count) {
    // r7 is a number that the analysis knows nothing about, so both ways out of each jump are taken.
    std::vector<std::string> lines{"r0 = 0", "r6 = 0", "r7 = *(u32 *)(r1 + 12)", "*(u8 *)(r10 - 1) = 1"};
    for (int i = 0; i < count; i++) {
        const std::string join = "<join" + std::to_string(i) + ">";
        lines.push_back("if r7 == " + std::to_string(i) + " goto " + join);
        lines.push_back("r6 += 1");
        lines.push_back(join + ":");
        lines.push_back("r0 = 0");
    }
    return concat(lines, {"exit"});
}

/// All that an analysis says of a program without showing a state.
struct Verdict {
    bool failed;
    std::string first_error;
    std::vector<std::string> errors;
    std::map<Label, std::vector<std::string>> unreachable;
    int max_loop_count;
    Interval exit_value;
    std::vector<Label> reachable;

    /// A failing instruction passes nothing on in either analysis, so the two find the same errors and
    /// reach the same code. The loop count and the exit value are computed for a program that passes.
    bool operator==(const Verdict& o) const {
        if (failed != o.failed || first_error != o.first_error || errors != o.errors || unreachable != o.unreachable ||
            reachable != o.reachable) {
            return false;
        }
        return failed || (max_loop_count == o.max_loop_count && exit_value == o.exit_value);
    }
};

Verdict verdict_of(const std::vector<std::string>& lines, const bool keep_invariants, const bool termination,
                   const std::string& section = "xdp") {
    VerifierOptions options{};
    options.verbosity_opts.keep_invariants = keep_invariants;
    options.runtime.check_for_termination = termination;
    const Program program = program_of(lines, options, section);
    const AnalysisResult result = analyze(program, options);
    Verdict verdict{.failed = result.failed,
                    .first_error = {},
                    .errors = {},
                    .unreachable = result.find_unreachable(program),
                    .max_loop_count = result.max_loop_count,
                    .exit_value = result.exit_value,
                    .reachable = {}};
    if (const auto error = result.find_first_error()) {
        verdict.first_error = to_string(*error);
    }
    for (const auto& [label, states] : result.invariants) {
        if (!states.pre.is_bottom()) {
            verdict.reachable.push_back(label);
            if (states.error) {
                verdict.errors.push_back(to_string(*states.error));
            }
        }
    }
    return verdict;
}

} // namespace

// A state grows with what the program has touched, so the states of all instructions together take memory in
// proportion to the length of the program times the size of a state. An analysis that is asked for no more
// than the verdict holds a number of states that depends on the shape of the control flow alone.
TEST_CASE("An analysis that does not keep the invariants holds few states at a time", "[fixpoint][invariants]") {
    SECTION("straight-line code") {
        const size_t small = analysis_of(straight_line(16), false).peak_states_held;
        CHECK(small <= 3);
        CHECK(analysis_of(straight_line(256), false).peak_states_held == small);
        // Two states for every instruction.
        CHECK(analysis_of(straight_line(256), true).peak_states_held >= 2 * 256);
    }
    SECTION("the body of a loop") {
        const size_t small = analysis_of(one_loop(16), false).peak_states_held;
        CHECK(small <= 8);
        CHECK(analysis_of(one_loop(256), false).peak_states_held == small);
        CHECK(analysis_of(one_loop(256), true).peak_states_held >= 2 * 256);
    }
    SECTION("the body of a loop, with a loop counter") {
        const size_t small = analysis_of(one_loop(16), false, true).peak_states_held;
        CHECK(analysis_of(one_loop(256), false, true).peak_states_held == small);
    }
    SECTION("a chain of branches that join") {
        REQUIRE_FALSE(analysis_of(diamonds(4), false).failed);
        const size_t small = analysis_of(diamonds(4), false).peak_states_held;
        CHECK(small <= 8);
        CHECK(analysis_of(diamonds(100), false).peak_states_held == small);
        CHECK(analysis_of(diamonds(100), true).peak_states_held >= 2 * 300);
    }
    SECTION("a subprogram called twice") {
        const std::vector<std::string> head{"call <sub>", "call <sub>", "r0 = 0", "exit", "<sub>:"};
        const auto calls = [&](const int stores) { return concat(concat(head, byte_stores(stores)), {"exit"}); };
        const size_t small = analysis_of(calls(16), false).peak_states_held;
        CHECK(analysis_of(calls(128), false).peak_states_held == small);
    }
}

// What an analysis concludes must not depend on whether it kept the invariants: the passes that follow the
// fixpoint take what they need from the states while the analysis has them.
TEST_CASE("The verdict does not depend on keeping the invariants", "[fixpoint][invariants]") {
    const auto same = [](const std::vector<std::string>& lines, const std::string& section = "xdp") {
        for (const bool termination : {false, true}) {
            if (verdict_of(lines, true, termination, section) != verdict_of(lines, false, termination, section)) {
                return false;
            }
        }
        return true;
    };

    CHECK(same(straight_line(8)));
    CHECK(same(one_loop(8)));
    CHECK(same(diamonds(8)));
    SECTION("nested loops") {
        CHECK(same({"r6 = 0", "<outer>:", "r7 = 0", "<inner>:", "*(u8 *)(r10 - 1) = 1", "r7 += 1",
                    "if r7 < 4 goto <inner>", "r6 += 1", "if r6 < 3 goto <outer>", "r0 = 0", "exit"}));
    }
    SECTION("a loop that the analysis cannot bound") {
        const std::vector<std::string> lines{"r0 = 0", "<loop>:", "r0 += 1", "if r1 != 0 goto <loop>", "exit"};
        CHECK(same(lines));
        CHECK(verdict_of(lines, false, true).failed);
        CHECK_FALSE(verdict_of(lines, false, false).failed);
    }
    SECTION("an error in the first evaluation of an instruction") {
        const std::vector<std::string> lines{"*(u8 *)(r10 + 8) = 1", "r0 = 0", "exit"};
        CHECK(same(lines));
        CHECK(verdict_of(lines, false, false).failed);
    }
    SECTION("an error in a later evaluation of an instruction") {
        // The store is in the frame on the first pass of the loop and may be below it afterwards.
        const std::vector<std::string> lines{
            "r6 = 0", "r2 = r10", "<loop>:", "*(u64 *)(r2 - 8) = 0", "r2 += -256", "r6 += 1", "if r6 < 9 goto <loop>",
            "r0 = 0", "exit"};
        CHECK(same(lines));
        CHECK(verdict_of(lines, false, false).failed);
    }
    SECTION("an error in a later evaluation, with code after the loop at a lower label") {
        // The load at <loop> passes on the first pass, where r1 points to the stack, and fails on the
        // second, where r1 is 0. The code at <after>, which comes first in the order of labels and fails
        // too, is reached only from the loop's exit: a failing instruction that passed on its last
        // successful post-state would reach it, and the first error found would be the one there.
        const std::vector<std::string> lines{"r7 = *(u32 *)(r1 + 16)",
                                             "r1 = r10",
                                             "r1 += -8",
                                             "*(u64 *)(r10 - 8) = 0",
                                             "goto <loop>",
                                             "<after>:",
                                             "r0 = *(u64 *)(r5 + 0)",
                                             "r0 = 0",
                                             "exit",
                                             "<loop>:",
                                             "r3 = *(u64 *)(r1 + 0)",
                                             "r1 = 0",
                                             "if r7 != 0 goto <loop>",
                                             "goto <after>"};
        CHECK(same(lines));
        const Verdict kept = verdict_of(lines, true, false);
        CHECK(kept.failed);
        CAPTURE(kept.first_error);
        CHECK(kept.first_error.starts_with("8: "));
        CHECK(kept.errors.size() == 1);
    }
    SECTION("an error that cuts off the code after it") {
        // The instruction at <first> would fail too, but nothing reaches it once <second> has failed.
        const std::vector<std::string> lines{"r6 = 0",      "goto <second>", "<first>:",  "*(u8 *)(r10 + 8) = 1",
                                             "r0 = 0",      "exit",          "<second>:", "*(u8 *)(r10 + 16) = 1",
                                             "goto <first>"};
        CHECK(same(lines));
    }
    SECTION("code that a comparison makes unreachable") {
        const std::vector<std::string> lines{"r0 = 0", "if r0 != 0 goto <dead>", "exit", "<dead>:", "r0 = 1", "exit"};
        CHECK(same(lines));
        CHECK_FALSE(verdict_of(lines, false, false).unreachable.empty());
    }
    SECTION("a rule about an instruction as a whole") {
        // One load whose base is the context on one path and the stack on the other.
        const std::vector<std::string> lines{"*(u64 *)(r10 - 16) = 0",
                                             "*(u64 *)(r10 - 8) = 0",
                                             "r4 = *(u32 *)(r1 + 16)",
                                             "r2 = r10",
                                             "r2 += -16",
                                             "if r4 == 0 goto <load>",
                                             "r2 = r1",
                                             "<load>:",
                                             "r0 = *(u32 *)(r2 + 12)",
                                             "r0 = 0",
                                             "exit"};
        CHECK(same(lines));
        CHECK(verdict_of(lines, false, false).failed);
    }
    SECTION("a subprogram called from two places") {
        CHECK(same({"r1 = r10", "r1 += -8", "*(u64 *)(r10 - 8) = 0", "call <sub>", "r1 = r10", "r1 += -8", "call <sub>",
                    "r0 = 0", "exit", "<sub>:", "r0 = *(u64 *)(r1 + 0)", "exit"}));
    }
}

// A state that was not kept must not pass for what the analysis found.
TEST_CASE("Invariants that were not kept are not shown", "[fixpoint][invariants]") {
    VerifierOptions options{};
    options.verbosity_opts.keep_invariants = false;
    const Program program =
        program_of({"r0 = 7", "if r0 != 0 goto <out>", "r0 = 1", "<out>:", "*(u8 *)(r10 - 1) = 1", "exit"}, options);
    const AnalysisContext context{program, options};
    const AnalysisResult result = analyze(context);

    REQUIRE_FALSE(result.failed);
    CHECK_FALSE(result.invariants_kept);
    // Each state says whether its point is reachable, and nothing else.
    const EbpfDomain top = EbpfDomain::top(context);
    size_t unreachable = 0;
    for (const auto& states : result.invariants | std::views::values) {
        for (const EbpfDomain* state : {&states.pre, &states.post}) {
            if (state->is_bottom()) {
                unreachable++;
            } else {
                // The placeholder of a reachable point holds no stack, whatever the configured size.
                const EbpfDomain placeholder = EbpfDomain::top(size_t{0});
                CHECK(placeholder <= *state);
                CHECK(*state <= placeholder);
            }
        }
    }
    CHECK(unreachable > 0);
    CHECK(result.exit_value == Interval{7});
    CHECK(result.find_unreachable(program).size() == 1);

    CHECK_THROWS_AS(result.invariant_at(Label::exit), InternalError);
    std::ostringstream out;
    CHECK_THROWS_AS(print_invariants(out, program, result, options.verbosity_opts), InternalError);
    // A failure slice starts from the assertion that fails in the pre-state, which was not kept.
    CHECK_THROWS_AS(result.compute_failure_slices(context), InternalError);
    for (const auto mode : {ObservationCheckMode::consistent, ObservationCheckMode::entailed}) {
        CHECK_FALSE(result.check_observation_at_label(Label{0}, InvariantPoint::post, top, mode).ok);
    }

    options.verbosity_opts.keep_invariants = true;
    const AnalysisResult kept = analyze(program, options);
    CHECK(kept.invariants_kept);
    CHECK_NOTHROW(kept.invariant_at(Label::exit));
    CHECK(kept.check_observation_at_label(Label{0}, InvariantPoint::post, top, ObservationCheckMode::consistent).ok);
}
