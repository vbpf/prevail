// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <iostream>
#include <map>
#include <optional>
#include <ranges>
#include <sstream>

#include "ir/program.hpp"
#include "test/ebpf_yaml.hpp"
#include "test/fuzz/containment.hpp"
#include "test/fuzz/program_check.hpp"
#include "test/fuzz/random_program.hpp"
#include "verifier.hpp"

namespace prevail::fuzz {

namespace {

/// A program that was analyzed, and what became of its runs.
class ProgramCheck final {
    static constexpr int RUNS = 24;
    /// A program that was not proved to terminate may run forever.
    static constexpr int MAX_STEPS = 2000;

    const RandomProgram& program;
    const AnalysisContext& context;
    const AnalysisResult& result;
    ProgramStatistics& statistics;
    Random& random;
    std::map<Label, PrintedState> printed;

    [[noreturn]]
    void fail(const std::string& where, const ConcreteState& run, const std::string& what) const {
        std::stringstream ss;
        ss << where << ": " << what << "\n" << program << "  The run:   " << to_string(run) << "\n";
        throw Disagreement{ss.str()};
    }

    ConcreteState initial_run() {
        ConcreteState run;
        run.packet_size = random.pick<int64_t>({0, 3, 4, 7, 8, 13, 14, 60});
        run.registers.at(R1_ARG) = ConcreteValue::pointer(T_CTX, 0);
        run.registers.at(R10_STACK_POINTER) = ConcreteValue::pointer(T_STACK, context.runtime().total_stack_size());
        return run;
    }

    void require_containment(const Label& label, const ConcreteState& run);
    Label next(const Label& label, const ConcreteState& run, ConcreteMachine& machine) const;

  public:
    ProgramCheck(const RandomProgram& program, const AnalysisContext& context, const AnalysisResult& result,
                 ProgramStatistics& statistics, Random& random)
        : program{program}, context{context}, result{result}, statistics{statistics}, random{random} {}

    /// Runs the program once. Returns whether it was safe, as far as the run went.
    bool run_once();

    void run() {
        bool is_safe = true;
        statistics.runs += RUNS;
        for (int i = 0; i < RUNS; i++) {
            is_safe &= run_once();
        }
        if (result.failed) {
            statistics.rejected++;
            statistics.seen_unsafe += !is_safe;
        } else {
            statistics.accepted++;
        }
    }
};

/// The state before `label` must contain every run of a program that was accepted. The states of a program that was
/// rejected leave out the runs that fail, and nothing is said about them.
void ProgramCheck::require_containment(const Label& label, const ConcreteState& run) {
    if (result.failed) {
        return;
    }
    auto it = printed.find(label);
    if (it == printed.end()) {
        it = printed.emplace(label, PrintedState{result.invariants.at(label).pre}).first;
    }
    statistics.states++;
    if (const auto untrue = it->second.untrue_of(run)) {
        std::stringstream ss;
        ss << "The state does not contain the run. It says " << *untrue
           << "\n  The state: " << result.invariants.at(label).pre;
        fail("before " + to_string(label), run, ss.str());
    }
}

/// Where the run goes from `label`. After a jump, this is up to the two conditions that it was replaced by, exactly
/// one of which must hold.
Label ProgramCheck::next(const Label& label, const ConcreteState& run, ConcreteMachine& machine) const {
    std::optional<Label> chosen;
    for (const Label& child : context.program.cfg().children_of(label)) {
        const Instruction& ins = context.program.instruction_at(child);
        ConcreteState copy = run;
        if (!std::holds_alternative<Assume>(ins) || machine.step(copy, ins)) {
            if (chosen) {
                fail("after " + to_string(label), run, "The run can go on in two ways.");
            }
            chosen = child;
        }
    }
    if (!chosen) {
        fail("after " + to_string(label), run, "The run cannot go on.");
    }
    return *chosen;
}

/// With check_for_termination, how often the run has come to the head of any loop.
static int64_t loop_count(const ConcreteState& run) {
    int64_t res = 0;
    for (const int64_t count : run.loop_counters | std::views::values) {
        res += count;
    }
    return res;
}

bool ProgramCheck::run_once() {
    ConcreteMachine machine{context, random};
    ConcreteState run = initial_run();
    Label label = context.program.cfg().entry_label();
    for (int steps = 0; steps < MAX_STEPS && label != Label::exit; steps++) {
        const Instruction& ins = context.program.instruction_at(label);
        if (label != Label::entry) {
            require_containment(label, run);
        }
        try {
            if (!std::holds_alternative<Undefined>(ins) && !std::holds_alternative<Jmp>(ins) &&
                !std::holds_alternative<Assume>(ins) && !std::holds_alternative<Exit>(ins)) {
                static_cast<void>(machine.step(run, ins));
            }
            if (!result.failed && loop_count(run) > result.max_loop_count) {
                fail("after " + to_string(label), run,
                     "The loops take more iterations than " + std::to_string(result.max_loop_count));
            }
            label = next(label, run, machine);
        } catch (const NotModelled&) {
            statistics.runs_not_modelled++;
            return true;
        } catch (const UnsafeOperation& e) {
            if (!result.failed) {
                fail("at " + to_string(label), run, std::string{"The program is accepted, but "} + e.what());
            }
            return false;
        }
    }
    statistics.iterations += loop_count(run);
    if (label != Label::exit) {
        statistics.runs_cut_off++;
        return true;
    }
    if (!result.failed) {
        const ConcreteValue& r0 = run.registers.at(R0_RETURN_VALUE);
        if (!r0.is_number() || !result.exit_value.contains(r0.position())) {
            std::stringstream ss;
            ss << "The program returns a value that is not in " << result.exit_value;
            fail("at the exit", run, ss.str());
        }
    }
    return true;
}

} // namespace

void check_random_program(const uint64_t seed, const ProgramInfo& info, ProgramStatistics& statistics,
                          const bool verbose) {
    Random random{seed};
    VerifierOptions options{};
    options.runtime.big_endian = false;
    options.runtime.check_for_termination = random.one_in(3);
    options.runtime.max_loop_iterations = 100;
    const RandomProgram program = random_program(random);
    const AnalysisContext context{Program::from_sequence(program.parse(info), info, options), options};
    if (verbose) {
        // Before the analysis, which may crash.
        std::cout << "seed " << seed << ":\n" << program << std::flush;
    }
    const auto fail = [&](const std::string& what) {
        std::stringstream ss;
        ss << what << "\n" << program;
        throw Disagreement{ss.str()};
    };
    AnalysisResult result;
    AnalysisSummary summary;
    try {
        result = analyze(context);
        summary = summarize(context);
    } catch (const std::exception& e) {
        // prevail rejects a program in this case, but it is a mistake all the same.
        fail(std::string{"The analysis ends with an internal error: "} + e.what());
    }
    if (verbose) {
        std::cout << (result.failed ? "  rejected: " + to_string(result.first_error.value()) : "  accepted") << "\n";
    }
    if (conclusions(summary) != conclusions(result)) {
        fail("The two ways to run the analysis do not agree.\n  analyze():   " + conclusions(result) +
             "\n  summarize(): " + conclusions(summary));
    }
    ProgramCheck{program, context, result, statistics, random}.run();
}

} // namespace prevail::fuzz
