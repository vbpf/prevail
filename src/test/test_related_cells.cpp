// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// A state holds relations of a limited number of stack cells. Without the limit the size of a state is the square of
// the number of cells that hold the same unknown value, and a program chooses that number.

#include <map>
#include <optional>
#include <string>
#include <vector>

#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "crab/var_registry.hpp"
#include "crab/zone_domain.hpp"
#include "ebpf_verifier.hpp"
#include "test/parse.hpp"

using namespace prevail;

namespace {

constexpr int LIMIT = ZoneDomain::MAX_RELATED_CELL_VARIABLES;
constexpr int CELLS = 512; // The bytes of one stack frame.

Variable reg(const int i) { return reg_pack(i).svalue; }
Variable cell(const int i) { return Location::cell(i, 1)[DataKind::svalues]; }

/// The most edges that a state with all the cells and `others` other variables may have: two bounds for each variable,
/// and one edge from each related variable to each other one.
size_t largest_size(const size_t others) {
    const size_t related = LIMIT + others;
    return 2 * (CELLS + others) + related * (related - 1);
}

/// The cells that are known to be at most `v`.
std::vector<int> cells_up_to(const ZoneDomain& zone, const Variable v) {
    using namespace dsl_syntax;
    std::vector<int> res;
    for (int i = 0; i < CELLS; i++) {
        if (zone.entail(cell(i) <= v)) {
            res.push_back(i);
        }
    }
    return res;
}

/// The cells that are known to be equal to `v`.
std::vector<int> cells_equal_to(const ZoneDomain& zone, const Variable v) {
    using namespace dsl_syntax;
    std::vector<int> res;
    for (const int i : cells_up_to(zone, v)) {
        if (zone.entail(eq(cell(i), v))) {
            res.push_back(i);
        }
    }
    return res;
}

std::vector<int> first_cells(const int count) {
    std::vector<int> res;
    for (int i = 0; i < count; i++) {
        res.push_back(i);
    }
    return res;
}

} // namespace

TEST_CASE("Storing one unknown value into many cells relates a limited number of them", "[zone][cells]") {
    using namespace dsl_syntax;
    const bool upwards = GENERATE(true, false);
    CAPTURE(upwards);
    ZoneDomain zone;
    zone.set(reg(0), Interval{0, 127});
    for (int i = 0; i < CELLS; i++) {
        zone.assign(cell(upwards ? i : CELLS - 1 - i), reg(0));
        REQUIRE(zone.size().second <= largest_size(1));
    }
    // Which cells stay related does not depend on the order of the stores.
    CHECK(cells_equal_to(zone, reg(0)) == first_cells(LIMIT));
    CHECK(zone.entail(eq(cell(0), cell(LIMIT - 1))));

    // The other ones have the bounds of the value, and nothing is claimed about how they relate to it.
    for (int i = 0; i < CELLS; i++) {
        REQUIRE(zone.eval_interval(cell(i)) == Interval{0, 127});
    }
    CHECK(zone.intersect(neq(cell(CELLS - 1), reg(0))));
    CHECK(zone.intersect(neq(cell(CELLS - 1), cell(CELLS - 2))));

    // The registers do not count.
    zone.set(reg(1), Interval{0, 1000});
    REQUIRE(zone.add_constraint(reg(1) <= reg(0)));
    zone.assign(reg(2), reg(1));
    CHECK(zone.entail(reg(2) <= reg(0)));
    CHECK(zone.eval_interval(reg(2)) == Interval{0, 127});
    CHECK(cells_equal_to(zone, reg(0)) == first_cells(LIMIT));
}

TEST_CASE("Comparing many cells with one value relates a limited number of them", "[zone][cells]") {
    using namespace dsl_syntax;
    const bool through_register = GENERATE(true, false);
    CAPTURE(through_register);
    ZoneDomain zone;
    zone.set(reg(8), Interval{0, 127});
    for (int i = 0; i < CELLS; i++) {
        zone.set(cell(i), Interval{0, 127});
    }
    for (int i = 0; i < CELLS; i++) {
        if (through_register) {
            zone.assign(reg(1), cell(i));
            REQUIRE(zone.add_constraint(reg(1) <= reg(8)));
            REQUIRE(zone.entail(reg(1) <= reg(8)));
        } else {
            REQUIRE(zone.add_constraint(cell(i) <= reg(8)));
        }
        REQUIRE(zone.size().second <= largest_size(2));
    }
    CHECK(cells_up_to(zone, reg(8)) == first_cells(LIMIT));
    CHECK(zone.eval_interval(cell(CELLS - 1)) == Interval{0, 127});
}

TEST_CASE("Joining states whose cells hold different constants relates a limited number of them", "[zone][cells]") {
    using namespace dsl_syntax;
    ZoneDomain zeros;
    ZoneDomain ones;
    for (int i = 0; i < CELLS; i++) {
        zeros.set(cell(i), Interval{0});
        ones.set(cell(i), Interval{1});
    }
    for (int i = 0; i < 2; i++) {
        zeros.set(reg(i), Interval{0});
        ones.set(reg(i), Interval{1});
    }

    const ZoneDomain joined = zeros | ones;
    CHECK(joined.size().second <= largest_size(2));
    CHECK(zeros <= joined);
    CHECK(ones <= joined);
    CHECK((ones | zeros) <= joined);
    CHECK(joined <= (ones | zeros));

    CHECK(joined.entail(eq(reg(0), reg(1))));
    CHECK(cells_equal_to(joined, reg(0)) == first_cells(LIMIT));
    for (int i = 0; i < CELLS; i++) {
        REQUIRE(joined.eval_interval(cell(i)) == Interval{0, 1});
    }
    CHECK(joined.intersect(neq(cell(CELLS - 1), cell(CELLS - 2))));

    // A state is not changed by joining it with itself.
    CHECK((joined | joined) <= joined);
    CHECK(joined <= (joined | joined));
}

TEST_CASE("Joining states that relate different cells keeps the relations of a limited number of them",
          "[zone][cells]") {
    using namespace dsl_syntax;
    // In each state one half of the cells holds an unknown value, and the other half holds a constant. So each state is
    // within the limit, and each relation holds in both states: in one of them because the values are constants.
    ZoneDomain left;
    ZoneDomain right;
    left.set(reg(0), Interval{0, 127});
    left.set(reg(1), Interval{0});
    right.set(reg(0), Interval{0});
    right.set(reg(1), Interval{0, 127});
    for (int i = 0; i < LIMIT; i++) {
        for (ZoneDomain* zone : {&left, &right}) {
            zone->assign(cell(i), reg(0));
            zone->assign(cell(LIMIT + i), reg(1));
        }
    }
    REQUIRE(left.entail(eq(cell(LIMIT - 1), reg(0))));
    REQUIRE(right.entail(eq(cell(2 * LIMIT - 1), reg(1))));

    const ZoneDomain joined = left | right;
    CHECK(left <= joined);
    CHECK(right <= joined);
    CHECK(cells_equal_to(joined, reg(0)) == first_cells(LIMIT));
    CHECK(cells_equal_to(joined, reg(1)).empty());
    for (int i = 0; i < 2 * LIMIT; i++) {
        REQUIRE(joined.eval_interval(cell(i)) == Interval{0, 127});
    }
}

TEST_CASE("A meet keeps the relations of a limited number of cells", "[zone][cells]") {
    using namespace dsl_syntax;
    ZoneDomain left;
    ZoneDomain right;
    left.set(reg(0), Interval{0, 127});
    right.set(reg(0), Interval{0, 127});
    for (int i = 0; i < LIMIT; i++) {
        left.assign(cell(i), reg(0));
        right.assign(cell(LIMIT + i), reg(0));
    }
    REQUIRE(right.entail(eq(cell(2 * LIMIT - 1), reg(0))));

    const std::optional<ZoneDomain> met = left.meet(right);
    REQUIRE(met);
    CHECK(met->size().second <= largest_size(1));
    CHECK(cells_equal_to(*met, reg(0)) == first_cells(LIMIT));
    for (int i = 0; i < 2 * LIMIT; i++) {
        REQUIRE(met->eval_interval(cell(i)) == Interval{0, 127});
    }
}

namespace {

/// An XDP program that fills the lowest `stores` bytes of its stack with an unknown value, and then reads the packet
/// at that value, `past` bytes behind the byte that it compared with the end of the packet.
std::optional<VerificationError> read_packet_after_stores(const int stores, const int past) {
    std::vector<std::string> lines{"r6 = r1", "call 7", "r0 &= 127"};
    for (int i = 0; i < stores; i++) {
        lines.push_back("*(u8 *)(r10 - " + std::to_string(CELLS - i) + ") = r0");
    }
    for (const char* line : {"r2 = *(u32 *)(r6 + 4)", "r1 = *(u32 *)(r6 + 0)", "r1 += r0", "r3 = r1", "r3 += 1",
                             "if r3 > r2 goto <out>"}) {
        lines.emplace_back(line);
    }
    lines.push_back("r0 = *(u8 *)(r1 + " + std::to_string(past) + ")");
    lines.emplace_back("r0 = 0");
    lines.emplace_back("exit");
    const std::map<std::string, Label> labels{{"<out>", Label{static_cast<int>(lines.size()) - 2}}};

    InstructionSeq seq;
    for (size_t i = 0; i < lines.size(); i++) {
        seq.emplace_back(Label{static_cast<int>(i)}, parse_instruction(lines[i], labels, {}), std::nullopt);
    }
    const VerifierOptions options{};
    const ProgramInfo info{.platform = &g_ebpf_platform_linux,
                           .type = g_ebpf_platform_linux.get_program_type("xdp", "")};
    const AnalysisContext context{Program::from_sequence(seq, info, options), options};
    return analyze(context).find_first_error();
}

} // namespace

TEST_CASE("A packet access is proved however many stack cells hold the index", "[verify][cells]") {
    // The proof needs the relation of the index to the end of the packet, which are in registers.
    const int stores = GENERATE(1, 64, 512);
    CAPTURE(stores);
    CHECK_FALSE(read_packet_after_stores(stores, 0).has_value());
    CHECK(read_packet_after_stores(stores, 1).has_value());
}
