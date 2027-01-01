// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <catch2/catch_all.hpp>

#include "analysis_context.hpp"
#include "crab/extrapolator.hpp"
#include "ir/program.hpp"
#include "platform.hpp"
#include "verifier.hpp"

using namespace prevail;

// The fixpoint iterator solves a loop by evaluating its body until the state at its head is stable, and it
// solves the loops nested in a body again on each of those evaluations. These tests pin how much of that
// work it does, and that it stops, rejecting the program, when the work exceeds
// RuntimeConfig::max_fixpoint_evaluations.

namespace {

ProgramInfo default_info() {
    return ProgramInfo{
        .platform = &g_ebpf_platform_linux,
        .type = g_ebpf_platform_linux.get_program_type("unspec", "unspec"),
    };
}

/// Builds a program one instruction at a time; the label of an instruction is its index.
struct ProgramBuilder {
    InstructionSeq sequence;

    [[nodiscard]]
    int next() const {
        return static_cast<int>(sequence.size());
    }

    void add(Instruction instruction) { sequence.emplace_back(Label{next()}, std::move(instruction), std::nullopt); }

    void set(const int reg, const int value) {
        add(Bin{.op = Bin::Op::MOV,
                .dst = Reg{static_cast<uint8_t>(reg)},
                .v = Imm{static_cast<uint64_t>(value)},
                .is64 = true});
    }

    void increment(const int reg) {
        add(Bin{.op = Bin::Op::ADD, .dst = Reg{static_cast<uint8_t>(reg)}, .v = Imm{1}, .is64 = true});
    }

    void jump_if_below(const int reg, const int bound, const int target) {
        add(Jmp{.cond = Condition{.op = Condition::Op::LT,
                                  .left = Reg{static_cast<uint8_t>(reg)},
                                  .right = Imm{static_cast<uint64_t>(bound)},
                                  .is64 = true},
                .target = Label{target}});
    }

    void return_zero() {
        set(0, 0);
        add(Exit{});
    }
};

/// `depth` do-while loops, each inside the previous one, all counting on r0:
///     r0 = 0;  h1: r0 += 1;  ...  hN: r0 += 1;  if r0 < 100 goto hN;  ...  if r0 < 100 goto h1
/// Only the innermost loop iterates. It leaves with r0 = 100, so no enclosing back edge is taken and the
/// state at the head of every enclosing loop is stable from the first evaluation.
InstructionSeq loops_on_one_counter(const int depth) {
    ProgramBuilder program;
    program.set(0, 0);
    for (int level = 1; level <= depth; level++) {
        program.increment(0);
    }
    for (int level = depth; level >= 1; level--) {
        program.jump_if_below(0, 100, level);
    }
    program.return_zero();
    return program.sequence;
}

/// `depth` do-while loops, each inside the previous one, each with a counter of its own that is reset in
/// front of its head:
///     r1 = 0;  h1: r1 += 1;  ...  rN = 0;  hN: rN += 1;  if rN < 100 goto hN;  ...  if r1 < 100 goto h1
/// The state at every head changes on every visit, so each level multiplies the work on the levels inside.
InstructionSeq loops_on_own_counters(const int depth) {
    ProgramBuilder program;
    for (int level = 1; level <= depth; level++) {
        program.set(level, 0);
        program.increment(level);
    }
    for (int level = depth; level >= 1; level--) {
        program.jump_if_below(level, 100, 2 * level - 1);
    }
    program.return_zero();
    return program.sequence;
}

/// Three loops, each inside the previous one, with counters of their own. In the innermost one is a branch of `length`
/// instructions that is never taken:
///     hN: rN += 1;  if r5 == 1 goto arm;  back: if rN < 100 goto hN;  ...;  exit;  arm: r6 = 0;  ...;  goto back
InstructionSeq loops_with_a_dead_branch(const int length) {
    ProgramBuilder program;
    constexpr int depth = 3;
    program.set(5, 0);
    for (int level = 1; level <= depth; level++) {
        program.set(level, 0);
        program.increment(level);
    }
    const int back = program.next() + 1;
    const int arm = back + depth + 2;
    program.add(Jmp{.cond = Condition{.op = Condition::Op::EQ, .left = Reg{5}, .right = Imm{1}, .is64 = true},
                    .target = Label{arm}});
    for (int level = depth; level >= 1; level--) {
        program.jump_if_below(level, 100, 2 * level);
    }
    program.return_zero();
    for (int i = 0; i < length; i++) {
        program.set(6, 0);
    }
    program.add(Jmp{.cond = {}, .target = Label{back}});
    return program.sequence;
}

AnalysisResult analyze_with_budget(const InstructionSeq& sequence, const int max_fixpoint_evaluations) {
    VerifierOptions options{};
    options.runtime.max_fixpoint_evaluations = max_fixpoint_evaluations;
    return analyze(Program::from_sequence(sequence, default_info(), options), options);
}

std::string first_error(const AnalysisResult& result) {
    const auto error = result.find_first_error();
    return error ? to_string(*error) : std::string{};
}

} // namespace

TEST_CASE("an exact fixpoint is not evaluated a second time", "[extrapolator][fixpoint]") {
    VerifierOptions options{};
    InstructionSeq sequence{{Label{0}, Exit{}, std::nullopt}};
    const AnalysisContext context{Program::from_sequence(sequence, default_info(), options), options};
    const Extrapolator extrapolator{context, {}};

    // A loop body that returns the state it was given: the first state is already the fixpoint.
    size_t step_count = 0;
    const auto step = [&](const EbpfDomain& invariant) {
        ++step_count;
        return invariant;
    };

    static_cast<void>(extrapolator.compute_fixpoint(EbpfDomain::top(context), step));

    REQUIRE(step_count == 1);
}

TEST_CASE("loops whose heads are stable are solved once each", "[fixpoint][budget]") {
    // 32 is the deepest nest that Wto admits. The 31 enclosing loops are stable on their first evaluation,
    // so the nest takes one evaluation of each instruction, and four more of the three instructions of the
    // innermost loop. A second evaluation at each level would double the work at each level: 2^32 solves
    // of the innermost loop. The budget of 100 re-evaluations tells the two apart.
    const AnalysisResult result = analyze_with_budget(loops_on_one_counter(32), 100);
    CHECK(first_error(result) == "");
    CHECK_FALSE(result.failed);
}

TEST_CASE("instructions that no state reaches count towards the budget", "[fixpoint][budget]") {
    // The iteration comes to the dead branch on every pass over the innermost loop, whatever it does there.
    CHECK(first_error(analyze_with_budget(loops_with_a_dead_branch(1), 5000)) == "");
    CHECK(first_error(analyze_with_budget(loops_with_a_dead_branch(500), 5000)) ==
          "Program is too complex to analyze: its loops take more than 5000 instruction re-evaluations "
          "(max_fixpoint_evaluations)");
}

TEST_CASE("a program that needs more evaluations than the budget is rejected", "[fixpoint][budget]") {
    // Four loops with a counter each take a few thousand re-evaluations: about five times as many with
    // each level.
    const InstructionSeq nest = loops_on_own_counters(4);

    SECTION("too few") {
        const AnalysisResult result = analyze_with_budget(nest, 1000);
        CHECK(result.failed);
        CHECK(first_error(result) == "Program is too complex to analyze: its loops take more than 1000 "
                                     "instruction re-evaluations (max_fixpoint_evaluations)");
    }
    SECTION("enough") {
        const AnalysisResult result = analyze_with_budget(nest, 10000);
        CHECK(first_error(result) == "");
        CHECK_FALSE(result.failed);
    }
    SECTION("the default") {
        const VerifierOptions options{};
        const AnalysisResult result = analyze(Program::from_sequence(nest, default_info(), options), options);
        CHECK(first_error(result) == "");
        CHECK_FALSE(result.failed);
    }
}

TEST_CASE("code without loops takes no evaluations from the budget", "[fixpoint][budget]") {
    ProgramBuilder program;
    for (int i = 0; i < 1000; i++) {
        program.increment(1);
    }
    program.return_zero();
    // r1 is not initialized, which an addition of a number does not mind.
    const AnalysisResult result = analyze_with_budget(program.sequence, 1);
    CHECK(first_error(result) == "");
    CHECK_FALSE(result.failed);
}

TEST_CASE("an error found before the budget runs out is the one reported", "[fixpoint][budget]") {
    // r0 is some number, so the jump may or may not be taken. If it is not, the load through r2, which
    // is not a pointer, fails its assertion; either way the loops are reached, and they exhaust the budget.
    ProgramBuilder program;
    program.add(Call{.func = 7}); // bpf_get_prandom_u32
    program.jump_if_below(0, 5, 3);
    program.add(Mem{.access = Deref{.width = 8, .basereg = Reg{2}, .offset = 0}, .value = Reg{3}, .is_load = true});
    const int base = program.next();
    for (int level = 1; level <= 4; level++) {
        program.set(level, 0);
        program.increment(level);
    }
    for (int level = 4; level >= 1; level--) {
        program.jump_if_below(level, 100, base + 2 * level - 1);
    }
    program.return_zero();

    const AnalysisResult result = analyze_with_budget(program.sequence, 100);
    CHECK(result.failed);
    CHECK_THAT(first_error(result), Catch::Matchers::StartsWith("2: Invalid type"));
}

TEST_CASE("an error in a loop that is not solved is not reported", "[fixpoint][budget]") {
    // The first of the loops stores to the stack. In the pass after widening its counter has no upper bound, and the
    // store fails. The budget ends the analysis before it is known that this is not so in the end.
    ProgramBuilder program;
    program.set(1, 0);
    const int head = program.next();
    program.add(Bin{.op = Bin::Op::MOV, .dst = Reg{2}, .v = Reg{10}, .is64 = true});
    program.add(Bin{.op = Bin::Op::ADD, .dst = Reg{2}, .v = Reg{1}, .is64 = true});
    program.add(Mem{.access = Deref{.width = 1, .basereg = Reg{2}, .offset = -100}, .value = Imm{0}, .is_load = false});
    program.increment(1);
    const int inner = program.next();
    program.set(3, 0);
    program.increment(3);
    program.jump_if_below(3, 100, inner + 1);
    program.jump_if_below(1, 100, head);
    program.return_zero();

    const AnalysisResult solved = analyze_with_budget(program.sequence, 10000);
    CHECK(first_error(solved) == "");
    CHECK_FALSE(solved.failed);

    // Whatever the budget is, the store is never the reason.
    int given_up = 0;
    for (int budget = 1; budget <= 200; budget++) {
        const AnalysisResult result = analyze_with_budget(program.sequence, budget);
        if (result.failed) {
            given_up++;
            CHECK_THAT(first_error(result), Catch::Matchers::StartsWith("Program is too complex to analyze"));
        }
    }
    CHECK(given_up > 0);
}
