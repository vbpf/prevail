// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <map>
#include <string>
#include <thread>
#include <vector>

#include "test/parse.hpp"
#include "test_verify.hpp"

static prevail::Program prepare(const std::string& section) {
    const auto& raw_progs = verify_test::read_elf_cached("ebpf-samples/bpf_cilium_test/bpf_netdev.o", section, "", {},
                                                         &prevail::g_ebpf_platform_linux);
    REQUIRE(raw_progs.size() == 1);
    prevail::RawProgram raw_prog = raw_progs.back();
    auto prog_or_error = prevail::unmarshal(raw_prog, {});
    auto inst_seq = std::get_if<prevail::InstructionSeq>(&prog_or_error);
    REQUIRE(inst_seq);
    return prevail::Program::from_sequence(*inst_seq, raw_prog.info, {});
}

static void test_analyze_thread(const prevail::Program* prog, bool* res) {
    try {
        *res = prevail::verify(*prog, {});
    } catch (...) {
        *res = false;
    }
}

static void test_analyze_context_thread(const prevail::AnalysisContext* context, bool* res) {
    try {
        *res = !prevail::analyze(*context).failed;
    } catch (...) {
        *res = false;
    }
}

static prevail::AnalysisContext prepare_context(const std::string& section) {
    return prevail::AnalysisContext{prepare(section), {}};
}

// Two programs analysed concurrently must both verify; per-program analysis
// state must not leak through shared mutable storage.
TEST_CASE("multithreading", "[verify][multithreading]") {
    const prevail::Program prog1 = prepare("2/1");
    const prevail::Program prog2 = prepare("2/2");

    bool res1 = false;
    bool res2 = false;
    std::thread a(test_analyze_thread, &prog1, &res1);
    std::thread b(test_analyze_thread, &prog2, &res2);
    a.join();
    b.join();

    REQUIRE(res1);
    REQUIRE(res2);
}

// Immutable platform is shared across programs by pointer; per-program
// loader and analysis-prep data are not. If a getter started aliasing
// through a static/thread_local, the two programs would expose identical
// content and this test would fail.
TEST_CASE("multi-program sharing invariant", "[verify][multithreading]") {
    const prevail::Program prog1 = prepare("2/1");
    const prevail::Program prog2 = prepare("2/2");

    REQUIRE(prog1.info().platform == prog2.info().platform);
    REQUIRE(prog1.info().platform == &prevail::g_ebpf_platform_linux);

    // Different instruction streams produce different loader and callback-target
    // sets. At least one of these pairs must differ in content.
    const bool info_diverges = prog1.info().builtin_call_offsets != prog2.info().builtin_call_offsets ||
                               prog1.info().line_info.size() != prog2.info().line_info.size();
    const bool callback_diverges = prog1.callback_target_labels() != prog2.callback_target_labels() ||
                                   prog1.callback_targets_with_exit() != prog2.callback_targets_with_exit();
    REQUIRE((info_diverges || callback_diverges));
}

// Sequential analyses must be independent: re-verifying an earlier program
// after later ones still succeeds. A regression leaking per-program state
// through global or thread-local storage would make results depend on
// analysis order.
TEST_CASE("multi-program sequential analysis", "[verify][multithreading]") {
    const prevail::Program prog1 = prepare("2/1");
    const prevail::Program prog2 = prepare("2/2");
    const prevail::Program prog3 = prepare("2/3");

    REQUIRE(prevail::verify(prog1, {}));
    REQUIRE(prevail::verify(prog2, {}));
    REQUIRE(prevail::verify(prog3, {}));
    REQUIRE(prevail::verify(prog1, {}));
}

// Three concurrent analyses over a shared immutable platform must all succeed.
TEST_CASE("multi-program parallel analysis", "[verify][multithreading]") {
    const prevail::Program prog1 = prepare("2/1");
    const prevail::Program prog2 = prepare("2/2");
    const prevail::Program prog3 = prepare("2/3");

    bool res1 = false;
    bool res2 = false;
    bool res3 = false;
    std::thread a(test_analyze_thread, &prog1, &res1);
    std::thread b(test_analyze_thread, &prog2, &res2);
    std::thread c(test_analyze_thread, &prog3, &res3);
    a.join();
    b.join();
    c.join();

    REQUIRE(res1);
    REQUIRE(res2);
    REQUIRE(res3);
}

// Drive the owning analyze(AnalysisContext&) path directly, bypassing the
// verify() convenience that builds a fresh context internally. Exercises
// AnalysisContext{std::move(prog), opts} construction and re-analysis of the
// same context.
TEST_CASE("multi-program sequential via AnalysisContext", "[verify][multithreading]") {
    const prevail::AnalysisContext ctx1 = prepare_context("2/1");
    const prevail::AnalysisContext ctx2 = prepare_context("2/2");
    const prevail::AnalysisContext ctx3 = prepare_context("2/3");

    REQUIRE_FALSE(prevail::analyze(ctx1).failed);
    REQUIRE_FALSE(prevail::analyze(ctx2).failed);
    REQUIRE_FALSE(prevail::analyze(ctx3).failed);
    REQUIRE_FALSE(prevail::analyze(ctx1).failed);
}

// Same as above but concurrent: three threads each calling analyze() on a
// distinct AnalysisContext. A regression that introduced mutable shared state
// on the owning path would surface here and not in the verify()-based tests.
TEST_CASE("multi-program parallel via AnalysisContext", "[verify][multithreading]") {
    const prevail::AnalysisContext ctx1 = prepare_context("2/1");
    const prevail::AnalysisContext ctx2 = prepare_context("2/2");
    const prevail::AnalysisContext ctx3 = prepare_context("2/3");

    bool res1 = false;
    bool res2 = false;
    bool res3 = false;
    std::thread a(test_analyze_context_thread, &ctx1, &res1);
    std::thread b(test_analyze_context_thread, &ctx2, &res2);
    std::thread c(test_analyze_context_thread, &ctx3, &res3);
    a.join();
    b.join();
    c.join();

    REQUIRE(res1);
    REQUIRE(res2);
    REQUIRE(res3);
}

// An XDP program from its text. A line ending in ':' names the instruction that follows it.
static prevail::Program program_of(const std::vector<std::string>& lines) {
    const prevail::ProgramInfo info{.platform = &prevail::g_ebpf_platform_linux,
                                    .type = prevail::g_ebpf_platform_linux.get_program_type("xdp", "")};
    std::map<std::string, prevail::Label> labels;
    int index = 0;
    for (const std::string& line : lines) {
        if (line.ends_with(":")) {
            labels.emplace(line.substr(0, line.size() - 1), prevail::Label{index});
        } else {
            index++;
        }
    }
    prevail::InstructionSeq instructions;
    index = 0;
    for (const std::string& line : lines) {
        if (!line.ends_with(":")) {
            instructions.emplace_back(prevail::Label{index++}, prevail::parse_instruction(line, labels, info.type),
                                      std::nullopt);
        }
    }
    return prevail::Program::from_sequence(instructions, info, {});
}

// The invariant before and after every instruction of `prog`, analysed on a new thread that analyses the
// programs in `earlier` first.
static std::vector<prevail::StringInvariant> invariants_after(const std::vector<const prevail::Program*>& earlier,
                                                              const prevail::Program& prog) {
    std::vector<prevail::StringInvariant> invariants;
    std::thread([&] {
        for (const prevail::Program* earlier_prog : earlier) {
            (void)prevail::analyze(*earlier_prog, {});
        }
        const prevail::AnalysisResult result = prevail::analyze(prog, {});
        for (const auto& [label, invariant] : result.invariants) {
            invariants.push_back(invariant.pre.to_set());
            invariants.push_back(invariant.post.to_set());
        }
    }).join();
    return invariants;
}

// The result of an analysis is a function of the program and the options. An earlier analysis on the thread
// leaves its variables in the thread's registry, each with an id that says when it was first named, and nothing
// of that may reach the next analysis.
//
// It did while variables were ordered by id. `stores` names three stack cells from the lowest address up; `later`
// uses the same three, the highest first. After `stores` their ids were in the opposite order, a join numbered
// its vertices in that order, and the closure of its operands kept a different, equivalent set of difference
// constraints, to be seen in the invariants from the loop on. Widening goes by which constraints are written
// down, so a program whose proof needs a loop bound could be accepted on one thread and rejected on another.
TEST_CASE("analysis does not depend on the programs analysed earlier on the thread", "[verify][multithreading]") {
    const prevail::Program stores = program_of({
        "r0 = 0",
        "*(u64 *)(r10 - 48) = r0",
        "*(u64 *)(r10 - 40) = r0",
        "*(u64 *)(r10 - 8) = r0",
        "exit",
    });
    const prevail::Program later = program_of({
        "call 7", // bpf_get_prandom_u32
        "r0 &= 63",
        "r8 = r0",
        "call 7",
        "r0 &= 255",
        "r9 = r0",
        "*(u64 *)(r10 - 8) = r0",
        "call 7",
        "r0 &= 255",
        "*(u64 *)(r10 - 48) = r0",
        "*(u64 *)(r10 - 40) = r0",
        "*(u64 *)(r10 - 8) = r8",
        "r6 = *(u64 *)(r10 - 48)",
        "r2 = *(u64 *)(r10 - 40)",
        "if r6 == r2 goto <same>",
        "r8 += 5",
        "if r8 <= r6 goto <small>",
        "goto <merge>",
        "<small>:",
        "r6 = 6",
        "<merge>:",
        "goto <loop>",
        "<same>:",
        "r9 = 32",
        "<loop>:",
        "call 7",
        "if r9 >= 119 goto <loop>",
        "exit",
    });

    const std::vector<prevail::StringInvariant> fresh = invariants_after({}, later);
    REQUIRE_FALSE(fresh.empty());
    REQUIRE(invariants_after({&stores}, later) == fresh);
    REQUIRE(invariants_after({&stores, &later, &stores}, later) == fresh);
}
