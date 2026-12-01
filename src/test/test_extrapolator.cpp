// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <vector>

#include <catch2/catch_all.hpp>
#include <gsl/narrow>

#include "arith/dsl_syntax.hpp"
#include "crab/extrapolator.hpp"
#include "crab/var_registry.hpp"
#include "ir/program.hpp"
#include "platform.hpp"
#include "spec/vm_isa.hpp"
#include "verifier.hpp"

using namespace prevail;

namespace {

ProgramInfo default_info() {
    return ProgramInfo{
        .platform = &g_ebpf_platform_linux,
        .type = g_ebpf_platform_linux.get_program_type("unspec", "unspec"),
    };
}

LabeledInstruction at(const int index, Instruction instruction) {
    return {Label{index}, std::move(instruction), std::nullopt};
}

EbpfDomain make_domain(const TypeSet& types, const int upper_bound) {
    using namespace dsl_syntax;

    const RegPack r0 = reg_pack(0);
    return EbpfDomain::from_constraints({{Reg{0}, types}}, {r0.svalue >= 0, r0.svalue <= upper_bound});
}

bool equivalent(const EbpfDomain& left, const EbpfDomain& right) { return left <= right && right <= left; }

/// The step function of a loop whose head state moves along `chain` by one state per pass: given an
/// invariant that has come as far as chain[k], it returns chain[k + 1], and at the end of the chain the last
/// state again. `reached(invariant, state)` tells whether the invariant has come as far as `state`.
template <typename Reached>
Extrapolator::Step one_link_per_step(const std::vector<EbpfDomain>& chain, size_t& step_count, Reached reached) {
    return [&chain, &step_count, reached](const EbpfDomain& invariant) {
        ++step_count;
        size_t position = 0;
        while (position + 1 < chain.size() && reached(invariant, chain[position + 1])) {
            ++position;
        }
        return chain[std::min(position + 1, chain.size() - 1)];
    };
}

/// In a chain of growing states, an invariant has come as far as the states it covers.
bool covers(const EbpfDomain& invariant, const EbpfDomain& state) { return state <= invariant; }

/// In a chain of shrinking states, an invariant has come as far as the states it is within.
bool is_within(const EbpfDomain& invariant, const EbpfDomain& state) { return invariant <= state; }

/// The head states of a loop that hands a value from each of `cells` stack bytes to the next: in state k the
/// first k bytes are 0 or 1 and the others are 0. Each state is strictly above the one before it, and
/// widening has nothing to extrapolate for a byte until its neighbour has changed.
std::vector<EbpfDomain> growing_chain(const size_t cells) {
    using namespace dsl_syntax;

    std::vector<EbpfDomain> chain;
    for (size_t changed = 0; changed <= cells; ++changed) {
        std::vector<std::pair<Location, TypeSet>> types;
        std::vector<LinearConstraint> constraints;
        for (size_t cell = 0; cell < cells; ++cell) {
            const Location location = Location::cell(cell, 1);
            const Variable value = location[DataKind::svalues];
            types.emplace_back(location, TypeSet{T_NUM});
            constraints.push_back(value >= 0);
            constraints.push_back(value <= (cell < changed ? 1 : 0));
        }
        chain.push_back(EbpfDomain::from_constraints(types, constraints));
    }
    return chain;
}

/// The head states of a loop that recovers one fact about a type per pass: each of r0..r9 starts as a
/// number or one of four kinds of pointer, and state k has ruled out k of those 40 alternatives. Each state
/// is strictly below the one before it.
std::vector<EbpfDomain> shrinking_chain() {
    const std::vector pointer_types{T_CTX, T_PACKET, T_STACK, T_SHARED};
    constexpr size_t registers = 10;
    std::vector<EbpfDomain> chain;
    for (size_t ruled_out = 0; ruled_out <= registers * pointer_types.size(); ++ruled_out) {
        std::vector<std::pair<Location, TypeSet>> types;
        for (size_t reg = 0; reg < registers; ++reg) {
            TypeSet possible{T_NUM};
            // Register `reg` loses its pointer types after those of the registers before it.
            for (size_t type = 0; type < pointer_types.size(); ++type) {
                if (reg * pointer_types.size() + type >= ruled_out) {
                    possible = possible | TypeSet{pointer_types[type]};
                }
            }
            types.emplace_back(Reg{gsl::narrow<uint8_t>(reg)}, possible);
        }
        chain.push_back(EbpfDomain::from_constraints(types, {}));
    }
    return chain;
}

/// A program that zeroes `bytes` bytes of its stack and then, in a loop that runs an unknown number of
/// times, moves each byte to the next one down, farthest first, and puts 1 in the nearest:
///
///             r6 = 0
///             *(u8 *)(r10 - 1) = r6  ...  *(u8 *)(r10 - bytes) = r6
///     shift:  r1 = *(u8 *)(r10 - (bytes - 1));  *(u8 *)(r10 - bytes) = r1  ...
///             r1 = 1;  *(u8 *)(r10 - 1) = r1
///             call bpf_get_prandom_u32;  if r0 != 0 goto shift
///             r0 = 0;  exit
///
/// A byte receives what its neighbour held before the pass, so the 1 moves one byte per pass. The code is
/// appended to `program`.
InstructionSeq delay_line(const int bytes, InstructionSeq program = {}) {
    const auto add = [&](Instruction instruction) {
        program.push_back(at(gsl::narrow<int>(program.size()), std::move(instruction)));
    };
    const auto set = [&](const uint8_t reg, const uint64_t value) {
        add(Bin{.op = Bin::Op::MOV, .dst = Reg{reg}, .v = Imm{value}, .is64 = true});
    };
    const auto byte_at = [](const int distance) {
        return Deref{.width = 1, .basereg = Reg{R10_STACK_POINTER}, .offset = -distance};
    };

    set(6, 0);
    for (int byte = 1; byte <= bytes; ++byte) {
        add(Mem{.access = byte_at(byte), .value = Reg{6}, .is_load = false});
    }
    const int shift = gsl::narrow<int>(program.size());
    for (int byte = bytes; byte > 1; --byte) {
        add(Mem{.access = byte_at(byte - 1), .value = Reg{1}, .is_load = true});
        add(Mem{.access = byte_at(byte), .value = Reg{1}, .is_load = false});
    }
    set(1, 1);
    add(Mem{.access = byte_at(1), .value = Reg{1}, .is_load = false});
    add(Call{.func = 7});
    add(Jmp{.cond = Condition{.op = Condition::Op::NE, .left = Reg{0}, .right = Imm{0}, .is64 = true},
            .target = Label{shift}});
    set(0, 0);
    add(Exit{});
    return program;
}

} // namespace

TEST_CASE("Extrapolator stops at a lattice-equivalent narrowing result", "[extrapolator][fixpoint]") {
    VerifierOptions options{};
    InstructionSeq sequence{at(0, Exit{})};
    AnalysisContext context{Program::from_sequence(sequence, default_info(), options), options};
    Extrapolator extrapolator{context, {}};

    const EbpfDomain initial = make_domain(TypeSet{T_NUM, T_STACK}, 10);
    const EbpfDomain ascending_result = make_domain(TypeSet{T_NUM, T_STACK}, 8);
    const EbpfDomain after_meet = make_domain(TypeSet{T_NUM, T_STACK}, 5);
    const EbpfDomain type_refinement = make_domain(TypeSet{T_NUM}, 4);
    const EbpfDomain stationary_numeric_refinement = make_domain(TypeSet{T_NUM}, 3);
    const EbpfDomain expected = make_domain(TypeSet{T_NUM}, 5);

    size_t step_count = 0;
    const auto step = [&](const EbpfDomain& invariant) {
        ++step_count;
        if (step_count > 4) {
            FAIL("Equivalent narrowing must not repeat until the iteration limit");
        }

        if (equivalent(invariant, initial)) {
            // Complete the ascending phase with a strict transfer refinement.
            return ascending_result;
        }
        if (equivalent(invariant, ascending_result)) {
            // The first descending iteration uses meet.
            return after_meet;
        }
        if (equivalent(invariant, after_meet)) {
            // Type narrowing makes strict progress and must not stop iteration.
            return type_refinement;
        }
        if (equivalent(invariant, expected)) {
            // Numeric narrowing is a no-op for this finite ZoneDomain.
            return stationary_numeric_refinement;
        }

        FAIL("Unexpected invariant passed to the transfer function");
        return stationary_numeric_refinement;
    };

    const std::optional<EbpfDomain> result = extrapolator.compute_fixpoint(initial, step);

    REQUIRE(step_count == 4);
    REQUIRE(result.has_value());
    REQUIRE(*result <= expected);
    REQUIRE(expected <= *result);
}

// Widening bounds how often one constraint changes, not how many steps pass until the last one has changed
// for the first time: a loop can make its head state grow by one stack cell per pass, for as many cells as
// it has written. Both sequences of the extrapolator are bounded so that the number of passes is not the
// program's choice (ANT-2026-R7H09TZ3).
TEST_CASE("Extrapolator follows an invariant that grows by one cell per step, up to its bound",
          "[extrapolator][fixpoint]") {
    VerifierOptions options{};
    InstructionSeq sequence{at(0, Exit{})};
    AnalysisContext context{Program::from_sequence(sequence, default_info(), options), options};
    Extrapolator extrapolator{context, {}};

    SECTION("a chain shorter than the bound is followed to its end") {
        const std::vector<EbpfDomain> chain = growing_chain(20);
        size_t step_count = 0;
        const std::optional<EbpfDomain> result =
            extrapolator.compute_fixpoint(chain.front(), one_link_per_step(chain, step_count, covers));
        REQUIRE(result.has_value());
        // The result covers the state in which every cell has changed.
        CHECK(chain.back() <= *result);
        CHECK(step_count <= 20 + 3);
    }
    SECTION("a longer chain is given up") {
        const std::vector<EbpfDomain> chain = growing_chain(100);
        size_t step_count = 0;
        const std::optional<EbpfDomain> result =
            extrapolator.compute_fixpoint(chain.front(), one_link_per_step(chain, step_count, covers));
        CHECK_FALSE(result.has_value());
        CHECK(step_count == gsl::narrow<size_t>(options.runtime.max_widening_iterations) + 1);
    }
}

TEST_CASE("Extrapolator stops refining an invariant after a bounded number of steps", "[extrapolator][fixpoint]") {
    VerifierOptions options{};
    InstructionSeq sequence{at(0, Exit{})};
    AnalysisContext context{Program::from_sequence(sequence, default_info(), options), options};
    Extrapolator extrapolator{context, {}};

    // The first step returns a state below the initial one, which ends the ascending sequence; each
    // step after it rules out one more type, 40 in all.
    const std::vector<EbpfDomain> chain = shrinking_chain();
    REQUIRE(chain.size() == 41);
    size_t step_count = 0;
    const std::optional<EbpfDomain> result =
        extrapolator.compute_fixpoint(chain.front(), one_link_per_step(chain, step_count, is_within));

    // Every state of the descending sequence is an invariant, so stopping early is sound: the result is
    // above the state that the whole chain leads to, only less precise than it.
    REQUIRE(result.has_value());
    CHECK(chain.back() <= *result);
    CHECK_FALSE(*result <= chain.back());
    CHECK(*result <= chain[1]);
    CHECK(step_count < chain.size());
}

TEST_CASE("a loop whose invariant grows by one stack byte per pass", "[extrapolator][fixpoint]") {
    const VerifierOptions options{};
    const auto first_error = [&](const int bytes) {
        const AnalysisResult result =
            analyze(Program::from_sequence(delay_line(bytes), default_info(), options), options);
        const auto error = result.find_first_error();
        REQUIRE(result.failed == error.has_value());
        return error ? to_string(*error) : std::string{};
    };

    // Up to the bound the loop is solved as before: it takes one pass per byte.
    CHECK(first_error(8) == "");
    CHECK(first_error(32) == "");
    // Beyond it the program is rejected, at the head of the loop: the states reached are not invariants.
    CHECK(first_error(40) == "41: Loop is too complex to analyze: its invariant is not stable after 32 widening "
                             "iterations (max_widening_iterations)");
}

// The states of a loop that was given up are not invariants, so nothing may be computed from them: neither the
// code after the loop nor another pass of a loop around it.
TEST_CASE("giving up a loop ends the analysis", "[extrapolator][fixpoint]") {
    const VerifierOptions options{};
    const std::string given_up = "41: Loop is too complex to analyze: its invariant is not stable after 32 widening "
                                 "iterations (max_widening_iterations)";
    const auto errors = [](const AnalysisResult& result) {
        std::vector<std::string> res;
        for (const auto& [label, states] : result.invariants) {
            if (states.error) {
                res.push_back(to_string(*states.error));
            }
        }
        return res;
    };
    InstructionSeq program = delay_line(40);

    SECTION("the code after the loop is not analyzed") {
        const AnalysisResult result = analyze(Program::from_sequence(program, default_info(), options), options);
        CHECK(result.failed);
        CHECK(errors(result) == std::vector{given_up});
        CHECK(result.invariants.at(Label::exit).pre.is_bottom());
    }
    SECTION("a loop around it is not analyzed either") {
        // Instead of `r0 = 0; exit`:  call bpf_get_prandom_u32;  if r0 != 0 goto 0;  r0 = 0;  exit
        const int end = gsl::narrow<int>(program.size()) - 2;
        program.erase(program.begin() + end, program.end());
        program.push_back(at(end, Call{.func = 7}));
        program.push_back(
            at(end + 1, Jmp{.cond = Condition{.op = Condition::Op::NE, .left = Reg{0}, .right = Imm{0}, .is64 = true},
                            .target = Label{0}}));
        program.push_back(at(end + 2, Bin{.op = Bin::Op::MOV, .dst = Reg{0}, .v = Imm{0}, .is64 = true}));
        program.push_back(at(end + 3, Exit{}));
        const AnalysisResult result = analyze(Program::from_sequence(program, default_info(), options), options);
        CHECK(result.failed);
        CHECK(errors(result) == std::vector{given_up});
        CHECK(result.invariants.at(Label{end}).pre.is_bottom());
    }
    SECTION("an assertion that failed before stands as the error") {
        // r0 is some number, so the jump may or may not be taken. If it is not, the load through r2, which is not
        // a pointer, fails its assertion; otherwise the loop is reached, and given up.
        InstructionSeq prefix;
        prefix.push_back(at(0, Call{.func = 7}));
        prefix.push_back(
            at(1, Jmp{.cond = Condition{.op = Condition::Op::NE, .left = Reg{0}, .right = Imm{0}, .is64 = true},
                      .target = Label{3}}));
        prefix.push_back(
            at(2, Mem{.access = Deref{.width = 1, .basereg = Reg{2}, .offset = 0}, .value = Reg{3}, .is_load = true}));
        const AnalysisResult result =
            analyze(Program::from_sequence(delay_line(40, prefix), default_info(), options), options);
        CHECK(result.failed);
        REQUIRE(errors(result).size() == 1);
        CHECK(errors(result).front().starts_with("2: Invalid type"));
        // The loop was entered, and the code after it was not.
        CHECK_FALSE(result.invariants.at(Label{44}).pre.is_bottom());
        CHECK(result.invariants.at(Label::exit).pre.is_bottom());
    }
}

TEST_CASE("max_widening_iterations sets how many passes a loop may take to become stable",
          "[extrapolator][fixpoint][config]") {
    const auto first_error = [](const int bytes, const int max_widening_iterations) {
        VerifierOptions options{};
        options.runtime.max_widening_iterations = max_widening_iterations;
        const AnalysisResult result =
            analyze(Program::from_sequence(delay_line(bytes), default_info(), options), options);
        const auto error = result.find_first_error();
        REQUIRE(result.failed == error.has_value());
        return error ? to_string(*error) : std::string{};
    };

    // A raised bound admits a loop that the default rejects.
    CHECK(first_error(40, 48) == "");
    // A lowered bound rejects a loop that the default admits, and the message gives the bound in force.
    CHECK(first_error(16, 8) == "17: Loop is too complex to analyze: its invariant is not stable after 8 widening "
                                "iterations (max_widening_iterations)");
    CHECK(first_error(8, 8) == "");
}

TEST_CASE("max_narrowing_iterations sets how many refinements a loop's invariant may take",
          "[extrapolator][fixpoint][config]") {
    const std::vector<EbpfDomain> chain = shrinking_chain();
    const auto refine = [&chain](const int max_narrowing_iterations, size_t& step_count) {
        VerifierOptions options{};
        options.runtime.max_narrowing_iterations = max_narrowing_iterations;
        InstructionSeq sequence{at(0, Exit{})};
        AnalysisContext context{Program::from_sequence(sequence, default_info(), options), options};
        const Extrapolator extrapolator{context, {}};
        return extrapolator.compute_fixpoint(chain.front(), one_link_per_step(chain, step_count, is_within));
    };

    // With room for every refinement, the descending sequence follows the whole chain.
    size_t long_steps = 0;
    const std::optional<EbpfDomain> refined = refine(64, long_steps);
    REQUIRE(refined.has_value());
    CHECK(equivalent(*refined, chain.back()));

    // With room for one, it stops early: the result is still an invariant, above the end of the chain.
    size_t short_steps = 0;
    const std::optional<EbpfDomain> coarse = refine(1, short_steps);
    REQUIRE(coarse.has_value());
    CHECK(chain.back() <= *coarse);
    CHECK_FALSE(*coarse <= chain.back());
    CHECK(short_steps < long_steps);
}
