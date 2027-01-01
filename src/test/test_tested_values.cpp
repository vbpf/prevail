// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "crab/split_state.hpp"
#include "ir/program.hpp"
#include "ir/tested_values.hpp"
#include "platform.hpp"
#include "verifier.hpp"

using namespace prevail;

namespace {

Reg r(const int n) { return Reg{static_cast<uint8_t>(n)}; }

Bin alu(const Bin::Op op, const int dst, const Value& v) { return Bin{.op = op, .dst = r(dst), .v = v, .is64 = true}; }
Bin set(const int dst, const int value) { return alu(Bin::Op::MOV, dst, Imm{static_cast<uint64_t>(value)}); }
Bin copy(const int dst, const int src) { return alu(Bin::Op::MOV, dst, r(src)); }

Jmp jump_if_equal(const int reg, const Value& v, const int target) {
    return Jmp{.cond = Condition{.op = Condition::Op::EQ, .left = r(reg), .right = v, .is64 = true},
               .target = Label{target}};
}

Mem spill(const int offset, const int width, const int reg) {
    return Mem{.access = Deref{.width = width, .basereg = r(10), .offset = offset}, .value = r(reg), .is_load = false};
}
Mem fill(const int reg, const int offset, const int width) {
    return Mem{.access = Deref{.width = width, .basereg = r(10), .offset = offset}, .value = r(reg), .is_load = true};
}

/// The tested values before each instruction of `code`; the label of an instruction is its index.
std::vector<TestedValues> tested_in(const std::vector<Instruction>& code) {
    InstructionSeq sequence;
    for (const Instruction& ins : code) {
        sequence.emplace_back(Label{gsl::narrow<int>(sequence.size())}, ins, std::nullopt);
    }
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type("unspec", "unspec")};
    const auto found = find_tested_values(Program::from_sequence(sequence, info, {}));
    std::vector<TestedValues> result;
    for (int i = 0; i < gsl::narrow<int>(code.size()); i++) {
        const auto it = found.find(Label{i});
        result.push_back(it == found.end() ? TestedValues{} : it->second);
    }
    return result;
}

using Slot = TestedValues::StackSlot;

} // namespace

TEST_CASE("a value is tested until the last comparison with a constant", "[tested_values]") {
    const auto tested = tested_in({
        set(5, 0),                   // 0
        set(0, 0),                   // 1
        jump_if_equal(5, Imm{0}, 4), // 2
        set(0, 1),                   // 3
        jump_if_equal(5, r(0), 6),   // 4: this compares with a register
        set(0, 2),                   // 5
        Exit{},                      // 6
    });
    CHECK(tested[0] == TestedValues{});
    CHECK(tested[1] == TestedValues{.registers = {r(5)}});
    CHECK(tested[2] == TestedValues{.registers = {r(5)}});
    CHECK(tested[3] == TestedValues{});
    CHECK(tested[4] == TestedValues{});
}

TEST_CASE("a tested value is followed through copies, the stack and constants", "[tested_values]") {
    const auto tested = tested_in({
        copy(2, 1),                   // 0
        spill(-8, 8, 2),              // 1
        set(2, 7),                    // 2
        fill(3, -8, 8),               // 3
        alu(Bin::Op::ADD, 3, Imm{1}), // 4
        jump_if_equal(3, Imm{0}, 7),  // 5
        set(0, 0),                    // 6
        Exit{},                       // 7
    });
    CHECK(tested[0] == TestedValues{.registers = {r(1)}});
    CHECK(tested[1] == TestedValues{.registers = {r(2)}});
    CHECK(tested[2] == TestedValues{.slots = {Slot{-8, 8}}});
    CHECK(tested[3] == TestedValues{.slots = {Slot{-8, 8}}});
    CHECK(tested[4] == TestedValues{.registers = {r(3)}});
    CHECK(tested[5] == TestedValues{.registers = {r(3)}});
    CHECK(tested[6] == TestedValues{});
}

TEST_CASE("a tested value ends where it is replaced", "[tested_values]") {
    SECTION("a part of a slot") {
        const auto tested = tested_in({
            spill(-8, 1, 1),             // 0
            fill(3, -8, 8),              // 1
            jump_if_equal(3, Imm{0}, 4), // 2
            set(0, 0),                   // 3
            Exit{},                      // 4
        });
        CHECK(tested[0] == TestedValues{});
        CHECK(tested[1] == TestedValues{.slots = {Slot{-8, 8}}});
    }
    SECTION("a result that depends on a register") {
        const auto tested = tested_in({
            alu(Bin::Op::ADD, 3, r(1)),  // 0
            jump_if_equal(3, Imm{0}, 3), // 1
            set(0, 0),                   // 2
            Exit{},                      // 3
        });
        CHECK(tested[0] == TestedValues{});
        CHECK(tested[1] == TestedValues{.registers = {r(3)}});
    }
}

TEST_CASE("a value may be tested in the next iteration of a loop", "[tested_values]") {
    const auto tested = tested_in({
        set(4, 0),                   // 0
        jump_if_equal(4, Imm{0}, 3), // 1: head of the loop
        set(0, 0),                   // 2
        copy(4, 5),                  // 3
        set(5, 1),                   // 4
        jump_if_equal(1, r(2), 1),   // 5
        set(0, 0),                   // 6
        Exit{},                      // 7
    });
    CHECK(tested[1] == TestedValues{.registers = {r(4), r(5)}});
    CHECK(tested[4] == TestedValues{.registers = {r(4)}});
    CHECK(tested[5] == TestedValues{.registers = {r(4), r(5)}});
    CHECK(tested[6] == TestedValues{});
}

namespace {

EbpfDomain number_state(const int r4, const Interval& r6) {
    using namespace dsl_syntax;
    const Variable v4 = Location{r(4)}[DataKind::svalues];
    const Variable v6 = Location{r(6)}[DataKind::svalues];
    return EbpfDomain::from_constraints({{r(4), TypeSet{T_NUM}}, {r(6), TypeSet{T_NUM}}},
                                        {v4 == r4, v6 >= *r6.lb().number(), v6 <= *r6.ub().number()});
}

Interval r6_of(const EbpfDomain& state) { return state.state.eval_interval(Location{r(6)}[DataKind::svalues]); }

} // namespace

TEST_CASE("states are kept apart by tested values", "[split_state]") {
    const TestedValues r4_is_tested{.registers = {r(4)}};
    const auto split = [](const TestedValues& tested, const size_t limit) {
        SplitState result;
        for (int i = 0; i < 4; i++) {
            result.add(number_state(i % 3, Interval{10 * i, 10 * i + 1}), tested, limit);
        }
        return std::move(result).take_states();
    };
    SECTION("those that agree are joined") {
        const auto states = split(r4_is_tested, 16);
        REQUIRE(states.size() == 3);
        CHECK(r6_of(states[0]) == Interval{0, 31});
        CHECK(r6_of(states[1]) == Interval{10, 11});
        CHECK(r6_of(states[2]) == Interval{20, 21});
    }
    SECTION("those beyond the limit are joined") {
        const auto states = split(r4_is_tested, 2);
        REQUIRE(states.size() == 2);
        CHECK(r6_of(SplitState::join(states)) == Interval{0, 31});
    }
    SECTION("all are joined if none can be told apart") {
        for (const size_t limit : {1, 16}) {
            const auto states = split({}, limit);
            REQUIRE(states.size() == 1);
            CHECK(r6_of(states[0]) == Interval{0, 31});
        }
        CHECK(split(r4_is_tested, 1).size() == 1);
    }
    SECTION("bottom is no state") {
        SplitState result;
        result.add(EbpfDomain::bottom(), r4_is_tested, 16);
        CHECK(result.is_bottom());
        CHECK(SplitState::join(std::move(result).take_states()).is_bottom());
    }
}
