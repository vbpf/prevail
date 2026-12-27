// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <catch2/catch_all.hpp>
#include <filesystem>
#include <sstream>

#include "arith/dsl_syntax.hpp"
#include "crab_utils/num_safety.hpp"
#include "ebpf_verifier.hpp"
#include "test/parse.hpp"

using namespace prevail;

// Helper to check if a test sample file exists
static bool sample_exists(const std::string& filename) { return std::filesystem::exists(filename); }

// A sample written for a context of its own, which no Linux program type has, is analyzed as on a platform that
// runs context accesses as written: there a context without a layout is memory, and the sample's loads from it
// yield numbers. On Linux itself such a program is rejected at its first load from the context.
static void treat_context_as_memory(RawProgram& raw_prog) {
    static const ebpf_platform_t platform = [] {
        ebpf_platform_t flat = g_ebpf_platform_linux;
        flat.runs_ctx_access_as_written = true;
        return flat;
    }();
    raw_prog.info.platform = &platform;
    raw_prog.info.type.ctx_layout = nullptr;
}

// Helper to load a program, run analysis with deps collection, and compute slices
static std::vector<FailureSlice> get_failure_slices(const std::string& filename, const std::string& section,
                                                    const bool context_is_memory = false,
                                                    const int max_split_states = RuntimeConfig{}.max_split_states) {
    VerifierOptions options{};
    options.verbosity_opts.collect_instruction_deps = true;
    options.runtime.max_split_states = max_split_states;

    ElfObject elf{filename, options, &g_ebpf_platform_linux};
    const auto& raw_progs = elf.get_programs(section);
    REQUIRE(raw_progs.size() == 1);

    RawProgram raw_prog = raw_progs.back();
    if (context_is_memory) {
        treat_context_as_memory(raw_prog);
    }
    auto prog_or_error = unmarshal(raw_prog, options);
    auto inst_seq = std::get_if<InstructionSeq>(&prog_or_error);
    REQUIRE(inst_seq != nullptr);

    Program prog = Program::from_sequence(*inst_seq, raw_prog.info, options);
    const AnalysisContext context{std::move(prog), options};
    auto result = analyze(context);

    // So a test that expects no slices expects the program to be accepted.
    auto slices = result.compute_failure_slices(context);
    REQUIRE(result.failed == !slices.empty());
    return slices;
}

// Test that extract_instruction_deps correctly identifies register reads/writes
TEST_CASE("extract_instruction_deps for Bin instruction", "[failure_slice][deps]") {
    // r1 = r1 + r2 should read r1, r2 and write r1
    Bin bin_add{Bin::Op::ADD, Reg{1}, Reg{2}, true, false};
    Instruction ins = bin_add;
    EbpfDomain dom = EbpfDomain::top(to_unsigned(RuntimeConfig{}.total_stack_size()));

    auto deps = extract_instruction_deps(ins, dom, RuntimeConfig{}.total_stack_size());

    REQUIRE(deps.regs_written.contains(Reg{1}));
    REQUIRE(deps.regs_read.contains(Reg{1})); // ADD also reads dst
    REQUIRE(deps.regs_read.contains(Reg{2}));
}

TEST_CASE("extract_instruction_deps for MOV instruction", "[failure_slice][deps]") {
    // r1 = r2 should read r2 and write r1 (but not read r1)
    Bin bin_mov{Bin::Op::MOV, Reg{1}, Reg{2}, true, false};
    Instruction ins = bin_mov;
    EbpfDomain dom = EbpfDomain::top(to_unsigned(RuntimeConfig{}.total_stack_size()));

    auto deps = extract_instruction_deps(ins, dom, RuntimeConfig{}.total_stack_size());

    REQUIRE(deps.regs_written.contains(Reg{1}));
    REQUIRE_FALSE(deps.regs_read.contains(Reg{1})); // MOV doesn't read dst
    REQUIRE(deps.regs_read.contains(Reg{2}));
}

TEST_CASE("extract_instruction_deps for Mem load", "[failure_slice][deps]") {
    // r1 = *(r10 - 8) should read r10, write r1, and read stack[-8]
    Mem mem_load{Deref{8, Reg{10}, -8}, Reg{1}, true};
    Instruction ins = mem_load;
    EbpfDomain dom = EbpfDomain::top(to_unsigned(RuntimeConfig{}.total_stack_size()));

    auto deps = extract_instruction_deps(ins, dom, RuntimeConfig{}.total_stack_size());

    REQUIRE(deps.regs_written.contains(Reg{1}));
    REQUIRE(deps.regs_read.contains(Reg{10}));
    REQUIRE(deps.stack_read.contains(-8));
}

TEST_CASE("extract_instruction_deps for Mem load through a derived stack pointer", "[failure_slice][deps]") {
    // r2 = *(r1 + 0), where r1 is a copy of r10 moved by pointer arithmetic
    const Instruction ins = Mem{Deref{8, Reg{1}, 0}, Reg{2}, true};
    const int total_stack_size = RuntimeConfig{}.total_stack_size();
    const auto stack_read_at = [&](const Number& r10_delta) {
        using namespace dsl_syntax;
        const EbpfDomain dom = EbpfDomain::from_constraints({{Reg{1}, TypeSet{T_STACK}}},
                                                            {reg_pack(1).stack_offset == r10_delta + total_stack_size});
        return extract_instruction_deps(ins, dom, total_stack_size).stack_read;
    };

    REQUIRE(stack_read_at(-16) == std::set<int64_t>{-16});
    // Deps are collected before the access is checked, so the offset may be out of any machine integer's range.
    constexpr Number int64_max{std::numeric_limits<int64_t>::max()};
    REQUIRE(stack_read_at(int64_max).empty());
    REQUIRE(stack_read_at(int64_max + int64_max).empty());
    REQUIRE(stack_read_at(-int64_max - int64_max).empty());
}

TEST_CASE("extract_instruction_deps for Mem store", "[failure_slice][deps]") {
    // *(r10 - 8) = r1 should read r10, r1 and write stack[-8]
    Mem mem_store{Deref{8, Reg{10}, -8}, Reg{1}, false};
    Instruction ins = mem_store;
    EbpfDomain dom = EbpfDomain::top(to_unsigned(RuntimeConfig{}.total_stack_size()));

    auto deps = extract_instruction_deps(ins, dom, RuntimeConfig{}.total_stack_size());

    REQUIRE(deps.regs_read.contains(Reg{10}));
    REQUIRE(deps.regs_read.contains(Reg{1}));
    REQUIRE(deps.stack_written.contains(-8));
}

// Test that extract_assertion_registers correctly identifies assertion dependencies
TEST_CASE("extract_assertion_registers for ValidAccess", "[failure_slice][deps]") {
    ValidAccess va{0, Reg{1}, 0, Imm{8}, false, AccessType::read};
    const Assertion assertion = va;

    const auto regs = extract_assertion_registers(assertion);

    REQUIRE(regs.contains(Reg{1}));
}

TEST_CASE("extract_assertion_registers for Comparable", "[failure_slice][deps]") {
    Comparable comp{Reg{1}, Reg{2}, false};
    const Assertion assertion = comp;

    const auto regs = extract_assertion_registers(assertion);

    REQUIRE(regs.contains(Reg{1}));
    REQUIRE(regs.contains(Reg{2}));
}

TEST_CASE("extract_assertion_registers for ValidDivisor", "[failure_slice][deps]") {
    ValidDivisor vd{Reg{3}, false};
    const Assertion assertion = vd;

    const auto regs = extract_assertion_registers(assertion);

    REQUIRE(regs.contains(Reg{3}));
}

TEST_CASE("extract_assertion_registers for ValidDivisor with an immediate", "[failure_slice][deps]") {
    ValidDivisor vd{Imm{0}, false};
    const Assertion assertion = vd;

    const auto regs = extract_assertion_registers(assertion);

    REQUIRE(regs.empty());
}

TEST_CASE("extract_assertion_registers for BoundedLoopCount", "[failure_slice][deps]") {
    BoundedLoopCount blc{Label{0}, 100000};
    const Assertion assertion = blc;

    const auto regs = extract_assertion_registers(assertion);

    REQUIRE(regs.empty());
}

// Integration tests using real failing programs
TEST_CASE("failure slice for badmapptr.o", "[failure_slice][integration]") {
    const std::string sample = "ebpf-samples/build/badmapptr.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    auto slices = get_failure_slices(sample, "test");

    REQUIRE(slices.size() == 1);
    REQUIRE(slices[0].relevance.size() == 2); // Labels 2 and 4
    REQUIRE(slices[0].relevance.contains(slices[0].failing_label));

    // The failure is about r1 type (map_fd is not in {number, ctx, stack, packet, shared})
    auto& failing_relevance = slices[0].relevance.at(slices[0].failing_label);
    REQUIRE(failing_relevance.registers.size() == 1);
    REQUIRE(failing_relevance.registers.contains(Reg{1}));
}

TEST_CASE("failure slice for exposeptr.o", "[failure_slice][integration]") {
    const std::string sample = "ebpf-samples/build/exposeptr.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    const auto slices = get_failure_slices(sample, ".text");

    REQUIRE(slices.size() == 1);
    REQUIRE(!slices[0].relevance.empty());

    // The failure involves map update with registers r1, r3
    const auto& failing_relevance = slices[0].relevance.at(slices[0].failing_label);
    // At minimum r3 should be relevant (the value being stored)
    REQUIRE(!failing_relevance.registers.empty());
}

TEST_CASE("failure slice for nullmapref.o", "[failure_slice][integration]") {
    const std::string sample = "ebpf-samples/build/nullmapref.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    const auto slices = get_failure_slices(sample, "test");

    REQUIRE(!slices.empty());
    // Slice should have at least the failing label
    REQUIRE(!slices[0].relevance.empty());
}

// Test print_failure_slices produces output
TEST_CASE("print_failure_slices produces structured output", "[failure_slice][print]") {
    const std::string sample = "ebpf-samples/build/badmapptr.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    VerifierOptions options{};
    options.verbosity_opts.collect_instruction_deps = true;

    ElfObject elf{sample, options, &g_ebpf_platform_linux};
    const auto& raw_progs = elf.get_programs("test");
    REQUIRE(raw_progs.size() == 1);

    RawProgram raw_prog = raw_progs.back();
    auto prog_or_error = unmarshal(raw_prog, options);
    auto inst_seq = std::get_if<InstructionSeq>(&prog_or_error);
    REQUIRE(inst_seq != nullptr);

    Program prog = Program::from_sequence(*inst_seq, raw_prog.info, options);
    const AnalysisContext context{std::move(prog), options};
    auto result = analyze(context);
    auto slices = result.compute_failure_slices(context);

    std::stringstream output;
    VerbosityOptions verbosity{.simplify = false};
    print_failure_slices(output, context.program, result, slices, verbosity);

    std::string output_str = output.str();

    // Check expected sections are present
    REQUIRE(output_str.find("[ERROR]") != std::string::npos);
    REQUIRE(output_str.find("[LOCATION]") != std::string::npos);
    REQUIRE(output_str.find("[RELEVANT REGISTERS]") != std::string::npos);
    REQUIRE(output_str.find("[SLICE SIZE]") != std::string::npos);
    REQUIRE(output_str.find("[CAUSAL TRACE]") != std::string::npos);
}

// Test that passing programs produce no slices
TEST_CASE("passing program produces no failure slices", "[failure_slice][integration]") {
    const std::string sample = "ebpf-samples/build/stackok.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    VerifierOptions options{};
    options.verbosity_opts.collect_instruction_deps = true;

    ElfObject elf{sample, options, &g_ebpf_platform_linux};
    const auto& raw_progs = elf.get_programs(".text");
    REQUIRE(raw_progs.size() == 1);

    RawProgram raw_prog = raw_progs.back();
    auto prog_or_error = unmarshal(raw_prog, options);
    auto inst_seq = std::get_if<InstructionSeq>(&prog_or_error);
    REQUIRE(inst_seq != nullptr);

    Program prog = Program::from_sequence(*inst_seq, raw_prog.info, options);
    const AnalysisContext context{std::move(prog), options};
    auto result = analyze(context);

    REQUIRE_FALSE(result.failed);

    auto slices = result.compute_failure_slices(context);
    REQUIRE(slices.empty());
}

// Test that Assume control-dependency logic includes guard condition registers.
// When an Assume is a direct predecessor of the failing label, its condition
// registers should appear as relevant in the slice.
TEST_CASE("assume guard registers become relevant in slice", "[failure_slice][integration]") {
    const std::string sample = "ebpf-samples/build/dependent_read.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    // The access is safe because of a flag that is tested first. It fails only if the states are joined before that.
    CHECK(get_failure_slices(sample, "xdp").empty());
    auto slices = get_failure_slices(sample, "xdp", false, 1);

    REQUIRE(!slices.empty());
    const auto& slice = slices[0];
    REQUIRE(!slice.relevance.empty());

    // Check that at least one Assume label is in the slice
    // (the guard condition that determines reachability of the failing label)
    VerifierOptions options{};
    options.verbosity_opts.collect_instruction_deps = true;
    ElfObject elf{sample, options, &g_ebpf_platform_linux};
    const auto& raw_progs = elf.get_programs("xdp");
    REQUIRE(raw_progs.size() == 1);
    RawProgram raw_prog = raw_progs.back();
    auto prog_or_error = unmarshal(raw_prog, options);
    auto inst_seq = std::get_if<InstructionSeq>(&prog_or_error);
    REQUIRE(inst_seq != nullptr);
    const Program prog = Program::from_sequence(*inst_seq, raw_prog.info, options);

    bool found_assume_in_slice = false;
    for (const auto& [label, relevance] : slice.relevance) {
        if (std::holds_alternative<Assume>(prog.instruction_at(label))) {
            found_assume_in_slice = true;
            // The Assume's condition registers should be in the relevance set
            REQUIRE(!relevance.registers.empty());
            break;
        }
    }
    REQUIRE(found_assume_in_slice);
}

TEST_CASE("empty seed assertion still includes failing label", "[failure_slice][integration]") {
    const std::string sample = "ebpf-samples/build/bounded_loop.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    const auto slices = get_failure_slices(sample, "test");
    if (slices.empty()) {
        // bounded_loop may pass verification depending on build; skip if so
        SKIP("Program passed verification (no failure slices)");
    }

    // The slice should still contain the failing label even with no register deps
    for (const auto& slice : slices) {
        auto labels = slice.impacted_labels();
        REQUIRE(labels.contains(slice.failing_label));
    }
}

// The two loops of loop.o fill and sum an array of 40 bytes on the stack. After widening, the index has no upper bound,
// so in that pass both accesses fail. Neither does in the end. Its context is a struct of its own.
TEST_CASE("the loops over an array in loop.o have no failure", "[failure_slice][integration]") {
    const std::string sample = "ebpf-samples/build/loop.o";
    if (!sample_exists(sample)) {
        SKIP("Sample file not found: " << sample);
    }
    REQUIRE(get_failure_slices(sample, "test_md", true).empty());
}

/// Stores below the stack in one branch, and above it in the other.
static AnalysisContext two_independent_failures(const VerifierOptions& options) {
    const auto store_at = [](const int offset) {
        return Mem{.access = Deref{.width = 1, .basereg = Reg{1}, .offset = offset}, .value = Imm{0}, .is_load = false};
    };
    const InstructionSeq sequence{
        {Label{0}, Call{.func = 7}, std::nullopt}, // bpf_get_prandom_u32
        {Label{1}, Bin{.op = Bin::Op::MOV, .dst = Reg{1}, .v = Reg{10}, .is64 = true}, std::nullopt},
        {Label{2},
         Jmp{.cond = Condition{.op = Condition::Op::EQ, .left = Reg{0}, .right = Imm{0}, .is64 = true},
             .target = Label{5}},
         std::nullopt},
        {Label{3}, store_at(-8000), std::nullopt},
        {Label{4}, Exit{}, std::nullopt},
        {Label{5}, store_at(0), std::nullopt},
        {Label{6}, Exit{}, std::nullopt},
    };
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type("unspec", "unspec")};
    return AnalysisContext{Program::from_sequence(sequence, info, options), options};
}

TEST_CASE("compute_failure_slices reports all independent failures", "[failure_slice]") {
    VerifierOptions options{};
    options.verbosity_opts.collect_instruction_deps = true;
    const AnalysisContext context = two_independent_failures(options);
    const auto slices = analyze(context).compute_failure_slices(context);

    REQUIRE(slices.size() == 2);
    CHECK(slices[0].failing_label == Label{3});
    CHECK(slices[1].failing_label == Label{5});
}

// A subprogram that reads r9 before writing it fails because of itself. What the caller has in r9 does not matter.
TEST_CASE("the slice of a subprogram leaves out what its caller has in r6-r9", "[failure_slice]") {
    VerifierOptions options{};
    options.verbosity_opts.collect_instruction_deps = true;
    const std::map<std::string, Label> labels{{"<sub>", Label{3}}, {"<out>", Label{6}}};
    const std::vector<std::string> lines{
        "r9 = 1",
        "call <sub>",
        "exit",
        "r0 = 0", // <sub>
        "if r9 == 1 goto <out>",
        "r0 = 1",
        "exit", // <out>
    };
    InstructionSeq sequence;
    int index = 0;
    for (const std::string& line : lines) {
        sequence.emplace_back(Label{index++}, parse_instruction(line, labels, {}), std::nullopt);
    }
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type("unspec", "unspec")};
    const AnalysisContext context{Program::from_sequence(sequence, info, options), options};
    const auto slices = analyze(context).compute_failure_slices(context);

    REQUIRE(slices.size() == 1);
    CHECK(slices[0].failing_label.from == 4);
    CHECK(slices[0].relevance.contains(slices[0].failing_label));
    CHECK_FALSE(slices[0].relevance.contains(Label{0}));
}

// Verify print_failure_slices renders a distinct section per slice, not just the first.
TEST_CASE("print_failure_slices renders a section per independent failure", "[failure_slice][print]") {
    VerifierOptions options{};
    options.verbosity_opts.collect_instruction_deps = true;
    const AnalysisContext context = two_independent_failures(options);
    const auto result = analyze(context);
    const auto slices = result.compute_failure_slices(context);
    REQUIRE(slices.size() == 2);

    std::stringstream output;
    VerbosityOptions verbosity{.simplify = false};
    print_failure_slices(output, context.program, result, slices, verbosity);
    const std::string output_str = output.str();

    REQUIRE(output_str.find("Failure Slice 1 of 2") != std::string::npos);
    REQUIRE(output_str.find("Failure Slice 2 of 2") != std::string::npos);
}
