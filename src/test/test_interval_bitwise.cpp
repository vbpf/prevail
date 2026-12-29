// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <catch2/catch_all.hpp>

#include <cstdint>
#include <limits>
#include <variant>
#include <vector>

#include "crab/finite_domain.hpp"
#include "crab/interval.hpp"
#include "crab/type_to_num.hpp"
#include "ebpf_verifier.hpp"
#include "ir/program.hpp"
#include "ir/unmarshal.hpp"
#include "platform.hpp"
#include "spec/vm_isa.hpp"

using namespace prevail;

TEST_CASE("bitwise_and with singleton all-ones preserves lhs modulo width", "[interval][bitwise]") {
    const Interval left{5, 100};
    const Interval right{std::numeric_limits<uint64_t>::max()};
    REQUIRE(left.bitwise_and(right) == Interval{5, 100});
}

TEST_CASE("bitwise_and with non-singleton containing all-ones includes zero", "[interval][bitwise]") {
    const Interval left{5, 100};
    const Interval anomalous_right{-5, 5};
    REQUIRE(left.bitwise_and(anomalous_right) == Interval{0, 100});
}

TEST_CASE("bitwise_or and bitwise_xor widen on upper bounds above UINT64_MAX", "[interval][bitwise]") {
    const Number uint64_max{std::numeric_limits<uint64_t>::max()};
    const Number derived_limit = Number{1} << 65;

    // 64-bit unsigned upper bounds remain precise via Number::fill_ones().
    REQUIRE(Interval{0, 5}.bitwise_or(Interval{0, 3}) == Interval{0, 7});
    REQUIRE(Interval{0, 5}.bitwise_xor(Interval{0, 3}) == Interval{0, 7});
    REQUIRE(Interval{1, 8}.bitwise_or(Interval{2, 16}) == Interval{0, 31});
    REQUIRE(Interval{1, 8}.bitwise_xor(Interval{2, 16}) == Interval{0, 31});
    REQUIRE(Interval{0, uint64_max}.bitwise_or(Interval{0, 1}) == Interval{0, uint64_max});
    REQUIRE(Interval{0, uint64_max}.bitwise_xor(Interval{0, 1}) == Interval{0, uint64_max});

    // Zone closure can derive finite non-negative bounds above UINT64_MAX (up to 2^65).
    // Falling back to [0, +oo] avoids Number::fill_ones()'s 64-bit precondition without losing soundness.
    REQUIRE(Interval{0, uint64_max + 1}.bitwise_or(Interval{0, 1}) == Interval{0, PLUS_INFINITY});
    REQUIRE(Interval{0, 1}.bitwise_or(Interval{0, uint64_max + 1}) == Interval{0, PLUS_INFINITY});
    REQUIRE(Interval{0, uint64_max + 10}.bitwise_or(Interval{0, 1}) == Interval{0, PLUS_INFINITY});
    REQUIRE(Interval{0, uint64_max + 10}.bitwise_xor(Interval{0, 1}) == Interval{0, PLUS_INFINITY});
    REQUIRE(Interval{0, 1}.bitwise_xor(Interval{0, uint64_max + 10}) == Interval{0, PLUS_INFINITY});
    REQUIRE(Interval{0, derived_limit}.bitwise_or(Interval{0, derived_limit}) == Interval{0, PLUS_INFINITY});
    REQUIRE(Interval{0, derived_limit}.bitwise_xor(Interval{0, derived_limit}) == Interval{0, PLUS_INFINITY});
}

TEST_CASE("verifier handles bitwise or/xor loop with zone-derived bounds above UINT64_MAX", "[interval][bitwise]") {
    const auto verify_bitwise_loop = [](const EbpfInst loop_op) {
        constexpr uint8_t MOV64_IMM = INST_ALU_OP_MOV | INST_SRC_IMM | INST_CLS_ALU64;
        constexpr uint8_t MOV64_REG = INST_ALU_OP_MOV | INST_SRC_REG | INST_CLS_ALU64;
        constexpr uint8_t SUB64_IMM = INST_ALU_OP_SUB | INST_SRC_IMM | INST_CLS_ALU64;
        constexpr uint8_t STDW = INST_MODE_MEM | INST_SIZE_DW | INST_CLS_ST;
        constexpr uint8_t STXDW = INST_MODE_MEM | INST_SIZE_DW | INST_CLS_STX;
        constexpr uint8_t LDXDW = INST_MODE_MEM | INST_SIZE_DW | INST_CLS_LDX;
        constexpr uint8_t JSGT_IMM = (0x6 << 4) | INST_SRC_IMM | INST_CLS_JMP;

        const std::vector<EbpfInst> instructions{
            // 00: r2 = 32
            EbpfInst{.opcode = MOV64_IMM, .dst = 2, .src = 0, .offset = 0, .imm = 32},
            // 01: r3 = -128
            EbpfInst{.opcode = MOV64_IMM, .dst = 3, .src = 0, .offset = 0, .imm = -128},
            // 02: *(u64 *)(r10 - 8) = 0
            EbpfInst{.opcode = STDW, .dst = R10_STACK_POINTER, .src = 0, .offset = -8, .imm = 0},
            // 03: r3 ^= r2 / r3 |= r2 / r3 ^= 7 / r3 |= 7
            loop_op,
            // 04: *(u64 *)(r10 - 8) = r3
            EbpfInst{.opcode = STXDW, .dst = R10_STACK_POINTER, .src = 3, .offset = -8, .imm = 0},
            // 05: r3 = *(u64 *)(r10 - 8)
            EbpfInst{.opcode = LDXDW, .dst = 3, .src = R10_STACK_POINTER, .offset = -8, .imm = 0},
            // 06: r2 -= 1
            EbpfInst{.opcode = SUB64_IMM, .dst = 2, .src = 0, .offset = 0, .imm = 1},
            // 07: if r2 s> 0 goto -5 (pc 3)
            EbpfInst{.opcode = JSGT_IMM, .dst = 2, .src = 0, .offset = -5, .imm = 0},
            // 08: r0 = r3
            EbpfInst{.opcode = MOV64_REG, .dst = 0, .src = 3, .offset = 0, .imm = 0},
            // 09: exit
            EbpfInst{.opcode = INST_OP_EXIT, .dst = 0, .src = 0, .offset = 0, .imm = 0},
        };

        const ProgramInfo info{
            .platform = &g_ebpf_platform_linux,
            .type = g_ebpf_platform_linux.get_program_type("xdp", ""),
        };
        const RawProgram raw_prog{
            .filename = "",
            .section_name = "xdp",
            .insn_off = 0,
            .function_name = "bitwise_loop",
            .prog = instructions,
            .info = info,
        };
        const VerifierOptions options{};
        const auto unmarshaled = unmarshal(raw_prog, options);
        const auto* inst_seq = std::get_if<InstructionSeq>(&unmarshaled);
        REQUIRE(inst_seq != nullptr);

        const ThreadLocalGuard guard;
        const Program prog = Program::from_sequence(*inst_seq, raw_prog.info, options);
        REQUIRE(verify(prog, options));
    };

    constexpr uint8_t XOR64_REG = INST_ALU_OP_XOR | INST_SRC_REG | INST_CLS_ALU64;
    constexpr uint8_t OR64_REG = INST_ALU_OP_OR | INST_SRC_REG | INST_CLS_ALU64;
    constexpr uint8_t XOR64_IMM = INST_ALU_OP_XOR | INST_SRC_IMM | INST_CLS_ALU64;
    constexpr uint8_t OR64_IMM = INST_ALU_OP_OR | INST_SRC_IMM | INST_CLS_ALU64;

    SECTION("XOR64_REG") {
        verify_bitwise_loop(EbpfInst{.opcode = XOR64_REG, .dst = 3, .src = 2, .offset = 0, .imm = 0});
    }
    SECTION("OR64_REG") {
        verify_bitwise_loop(EbpfInst{.opcode = OR64_REG, .dst = 3, .src = 2, .offset = 0, .imm = 0});
    }
    SECTION("XOR64_IMM") {
        verify_bitwise_loop(EbpfInst{.opcode = XOR64_IMM, .dst = 3, .src = 0, .offset = 0, .imm = 7});
    }
    SECTION("OR64_IMM") {
        verify_bitwise_loop(EbpfInst{.opcode = OR64_IMM, .dst = 3, .src = 0, .offset = 0, .imm = 7});
    }
}

TEST_CASE("shl gives up on operands whose product does not fit a Number", "[interval][bitwise]") {
    const Number uint64_max{std::numeric_limits<uint64_t>::max()};
    const Number int64_min{std::numeric_limits<int64_t>::min()};
    const Number factor = Number{1} << 63;

    // 64-bit machine values are shifted exactly, whatever the (masked) count.
    REQUIRE(Interval{int64_min, uint64_max}.shl(Interval{63}) == Interval{int64_min * factor, uint64_max * factor});
    REQUIRE(Interval{MINUS_INFINITY, uint64_max}.shl(Interval{63}) == Interval{MINUS_INFINITY, uint64_max * factor});

    // Zone closure can derive a finite bound that is not a 64-bit machine value.
    REQUIRE(Interval{MINUS_INFINITY, uint64_max + 100}.shl(Interval{63}) == Interval::top());
    REQUIRE(Interval{int64_min - 1, PLUS_INFINITY}.shl(Interval{63}) == Interval::top());
    REQUIRE(Interval{uint64_max + 1, uint64_max + 100}.shl(Interval{63}) == Interval::top());

    // 2^k itself must fit as well.
    REQUIRE(Interval{1}.shl(Interval{64}) == Interval::top());
    REQUIRE(Interval{1}.shl(Interval{128}) == Interval::top());
    REQUIRE(Interval{1}.ashr(Interval{126}) == Interval{0});
    REQUIRE(Interval{1}.ashr(Interval{127}) == Interval::top());
    REQUIRE(Interval{1}.ashr(Interval{128}) == Interval::top());
}

TEST_CASE("ExtendedNumber division flips an infinite bound for a negative divisor", "[extended_number][arithmetic]") {
    const auto pos_inf = ExtendedNumber::plus_infinity();
    const auto neg_inf = ExtendedNumber::minus_infinity();
    const ExtendedNumber neg{-2};
    const ExtendedNumber pos{2};

    // Signed division flips the sign of an infinite dividend when the divisor is negative.
    REQUIRE((neg_inf / neg) == pos_inf);
    REQUIRE((pos_inf / neg) == neg_inf);
    REQUIRE((neg_inf / pos) == neg_inf);
    REQUIRE((pos_inf / pos) == pos_inf);

    // Modulo keeps the dividend's infinity regardless of the divisor sign.
    REQUIRE((pos_inf % neg) == pos_inf);
    REQUIRE((neg_inf % neg) == neg_inf);
}

TEST_CASE("signed division by a negative singleton preserves interval order", "[interval][arithmetic]") {
    REQUIRE(Interval{-8, -4}.sdiv(Interval{-1}) == Interval{4, 8});
    REQUIRE(Interval{4, 8}.sdiv(Interval{-2}) == Interval{-4, -2});
    REQUIRE(Interval::top().sdiv(Interval{-1}) == Interval::top());
    REQUIRE((Interval::top() / Interval{-1}) == Interval::top());
}

TEST_CASE("signed division by a non-singleton divisor over-approximates truncated quotients",
          "[interval][arithmetic]") {
    // Regression test: the abstract result must CONTAIN every concrete eBPF SDIV
    // result (truncation toward zero). A previous dividend adjustment produced a
    // floored-division hull that was disjoint from the true set for negative
    // dividends, letting the verifier prune reachable paths.

    // -8 s/ 5 = -1 and -8 s/ 6 = -1  (both truncate toward zero to -1).
    REQUIRE(Interval{-8, -8}.sdiv(Interval{5, 6}) == Interval{-1, -1});
    REQUIRE((Interval{-8, -8} / Interval{5, 6}) == Interval{-1, -1});

    // -7 s/ 2 = -3, -7 s/ 3 = -2, -5 s/ 2 = -2, -5 s/ 3 = -1  ->  [-3, -1].
    REQUIRE(Interval{-7, -5}.sdiv(Interval{2, 3}) == Interval{-3, -1});

    // Positive dividend over negative divisor: 6/-3=-2, 6/-2=-3, 8/-3=-2, 8/-2=-4 -> [-4, -2].
    REQUIRE(Interval{6, 8}.sdiv(Interval{-3, -2}) == Interval{-4, -2});
    REQUIRE((Interval{6, 8} / Interval{-3, -2}) == Interval{-4, -2});

    // Positive and negative/negative boxes were already exact and stay so.
    REQUIRE(Interval{7, 8}.sdiv(Interval{2, 3}) == Interval{2, 4});
    REQUIRE(Interval{-8, -6}.sdiv(Interval{-3, -2}) == Interval{2, 4});
}

TEST_CASE("finite domain left shift by zero preserves 64-bit interval", "[finite_domain][bitwise]") {
    FiniteDomain::clear_thread_local_state();
    const auto r1 = reg_pack(1);
    FiniteDomain domain;
    domain.set(r1.svalue, Interval{1, 5});
    domain.set(r1.uvalue, Interval{1, 5});

    domain.shl(r1.svalue, r1.uvalue, 0, 64);

    REQUIRE(domain.eval_interval(r1.uvalue) == Interval{1, 5});
    REQUIRE(domain.eval_interval(r1.svalue) == Interval{1, 5});
}

TEST_CASE("finite domain 32-bit left shift by zero widens when high operand bits differ", "[finite_domain][bitwise]") {
    FiniteDomain::clear_thread_local_state();
    const auto r2 = reg_pack(2);
    FiniteDomain domain;
    const Number uint32_max{std::numeric_limits<uint32_t>::max()};
    domain.set(r2.svalue, Interval{uint32_max, uint32_max + 1});
    domain.set(r2.uvalue, Interval{uint32_max, uint32_max + 1});

    domain.shl(r2.svalue, r2.uvalue, 0, 32);

    REQUIRE(domain.eval_interval(r2.uvalue) == Interval::top());
    REQUIRE(domain.eval_interval(r2.svalue) == Interval::top());
}

TEST_CASE("finite domain left shift widens when high operand bits differ", "[finite_domain][bitwise]") {
    FiniteDomain::clear_thread_local_state();
    const auto r2 = reg_pack(2);
    FiniteDomain domain;
    const Number top_bit{uint64_t{1} << 63};
    domain.set(r2.svalue, Interval{top_bit - 1, top_bit});
    domain.set(r2.uvalue, Interval{top_bit - 1, top_bit});

    domain.shl(r2.svalue, r2.uvalue, 1, 64);

    REQUIRE(domain.eval_interval(r2.uvalue) == Interval{0, std::numeric_limits<uint64_t>::max() - 1});
    REQUIRE(domain.eval_interval(r2.svalue) == Interval::top());
}
