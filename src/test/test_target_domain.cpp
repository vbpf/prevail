// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
//
// Which maps and functions a value may refer to is a set (TargetDomain), and not a range of descriptor numbers. The
// first tests pin the operations on states that hold such sets, and the others the programs that need them.

#include <algorithm>
#include <map>
#include <numeric>
#include <optional>
#include <string>
#include <vector>

#include <catch2/catch_all.hpp>

#include "arith/dsl_syntax.hpp"
#include "ebpf_verifier.hpp"
#include "test/parse.hpp"

using namespace prevail;
using Catch::Matchers::ContainsSubstring;

namespace {

using Targets = TargetDomain::Targets;
constexpr Reg r1{1};
constexpr Reg r2{2};

TypeToNumDomain map_in(const Reg& reg, Targets fds, const bool maybe_null = false) {
    TypeToNumDomain res;
    res.assign_reference(reg, T_MAP, std::move(fds), maybe_null);
    return res;
}

/// The targets of `reg` where it is a map, or an empty set if they are unknown.
Targets maps_in(const TypeToNumDomain& state, const Reg& reg) {
    const Targets* fds = state.targets_of(reg, T_MAP);
    return fds ? *fds : Targets{};
}

} // namespace

TEST_CASE("The join of two references holds the targets of both and no other", "[targets]") {
    for (const bool widen : {false, true}) {
        CAPTURE(widen);
        const auto join = [&](const TypeToNumDomain& a, const TypeToNumDomain& b) {
            if (widen) {
                return a.widen(b);
            }
            TypeToNumDomain res = a;
            res |= b;
            return res;
        };
        const auto both = join(map_in(r1, {3}), map_in(r1, {1}));
        CHECK(maps_in(both, r1) == Targets{1, 3});
        CHECK(both.to_set().contains("r1.map_fd in {1, 3}"));

        // A value that is no map in one of the states has the targets that it has in the other.
        TypeToNumDomain number;
        number.assign_number(r1);
        for (const auto& mixed : {join(number, map_in(r1, {1})), join(map_in(r1, {1}), number)}) {
            CHECK(mixed.types_of(r1) == TypeSet{T_NUM, T_MAP});
            CHECK(maps_in(mixed, r1) == Targets{1});
        }

        // An unknown map may be any map. That is so of one whose type is known, and of a value of which nothing is.
        TypeToNumDomain unknown_map;
        unknown_map.assign_pointer(r1, T_MAP);
        for (const TypeToNumDomain& unknown : {unknown_map, TypeToNumDomain{}}) {
            CHECK(maps_in(join(unknown, map_in(r1, {1})), r1).empty());
            CHECK(maps_in(join(map_in(r1, {1}), unknown), r1).empty());
        }
    }
    TypeToNumDomain state = TypeToNumDomain::bottom();
    state |= map_in(r1, {1});
    CHECK(maps_in(state, r1) == Targets{1});
    state |= TypeToNumDomain::bottom();
    CHECK(maps_in(state, r1) == Targets{1});
}

TEST_CASE("A set of more targets than the limit is unknown, and not cut short", "[targets]") {
    Targets most(TargetDomain::MAX_TARGETS);
    std::iota(most.begin(), most.end(), 1);
    TypeToNumDomain state = map_in(r1, most);
    REQUIRE(maps_in(state, r1) == most);
    state |= map_in(r1, {1});
    REQUIRE(maps_in(state, r1) == most);
    state |= map_in(r1, {-7});
    REQUIRE(maps_in(state, r1).empty());
    state |= map_in(r1, {1});
    REQUIRE(maps_in(state, r1).empty());
}

TEST_CASE("Inclusion compares the targets of the types that a value may have", "[targets]") {
    CHECK(map_in(r1, {1}) <= map_in(r1, {1, 3}));
    CHECK_FALSE(map_in(r1, {1, 3}) <= map_in(r1, {1}));
    CHECK_FALSE(map_in(r1, {2}) <= map_in(r1, {1, 3}));

    TypeToNumDomain unknown;
    unknown.assign_pointer(r1, T_MAP);
    CHECK(map_in(r1, {1}) <= unknown);
    CHECK_FALSE(unknown <= map_in(r1, {1}));

    // Null is not a map, so it does not matter which map the other state has.
    TypeToNumDomain null;
    null.assign_number(r1);
    null.assign(reg_pack(r1).svalue, 0);
    null.assign(reg_pack(r1).uvalue, 0);
    CHECK(null <= map_in(r1, {1}, true));
    CHECK_FALSE(map_in(r1, {1}, true) <= null);
}

TEST_CASE("The meet of two references holds their common targets", "[targets]") {
    CHECK(maps_in(map_in(r1, {1, 2, 3}) & map_in(r1, {2, 3, 4}), r1) == Targets{2, 3});
    CHECK(maps_in(map_in(r1, {1, 2, 3}).narrow(map_in(r1, {2})), r1) == Targets{2});

    // Maps of which nothing is known add nothing.
    TypeToNumDomain unknown;
    unknown.assign_pointer(r1, T_MAP);
    CHECK(maps_in(unknown & map_in(r1, {1}), r1) == Targets{1});
    CHECK(maps_in(map_in(r1, {1}) & unknown, r1) == Targets{1});

    // No map is both map 1 and map 2: a value that would have to be does not exist, and one that may be null is null.
    CHECK((map_in(r1, {1}) & map_in(r1, {2})).is_bottom());
    const TypeToNumDomain null = map_in(r1, {1}, true) & map_in(r1, {2}, true);
    REQUIRE_FALSE(null.is_bottom());
    CHECK(null.get_type(r1) == T_NUM);
    CHECK(maps_in(null, r1).empty());

    // The targets of a type that does not survive are not kept.
    TypeToNumDomain number;
    number.assign_number(r1);
    CHECK((map_in(r1, {1}, true) & number).to_set() == null.to_set());
}

TEST_CASE("Targets move and end with the value that has them", "[targets]") {
    TypeToNumDomain state = map_in(r1, {1, 3});
    const Location cell = Location::cell(504, 8);
    state.assign(cell, r1);
    state.assign_reference(r1, T_MAP, {2});
    CHECK(maps_in(state, r1) == Targets{2});
    state.assign(r1, cell);
    CHECK(maps_in(state, r1) == Targets{1, 3});

    state.rename({{Location{r1}, Location{r2}}});
    CHECK(maps_in(state, r1).empty());
    CHECK(maps_in(state, r2) == Targets{1, 3});

    // Every way to replace the value forgets its targets: a later T_MAP at the location is another map.
    using Replace = void (*)(TypeToNumDomain&);
    for (const Replace replace :
         {Replace{[](TypeToNumDomain& s) { s.havoc(r2); }}, Replace{[](TypeToNumDomain& s) { s.assign_number(r2); }},
          Replace{[](TypeToNumDomain& s) { s.assign_pointer(r2, T_MAP); }},
          Replace{[](TypeToNumDomain& s) { s.havoc_all_locations_having_type(T_MAP); }},
          Replace{[](TypeToNumDomain& s) { s.assign(r2, r1); }}}) {
        TypeToNumDomain replaced = state;
        replace(replaced);
        CHECK(maps_in(replaced, r2).empty());
    }

    // So does a test that shows that the value is no map.
    TypeToNumDomain tested = map_in(r1, {1}, true);
    tested.assign(r2, r1);
    tested.restrict_to(r1, TypeSet{T_NUM});
    CHECK(maps_in(tested, r1).empty());
    CHECK(maps_in(tested, r2).empty());
}

namespace {

// Linux map types.
constexpr uint32_t HASH = 1;
constexpr uint32_t ARRAY_OF_MAPS = 12;

EbpfMapDescriptor hash_map(const int fd, const unsigned int key_size, const unsigned int value_size = 8) {
    return {.original_fd = fd,
            .type = HASH,
            .key_size = key_size,
            .value_size = value_size,
            .max_entries = 1,
            .inner_map_fd = NO_INNER_MAP_FD};
}

EbpfMapDescriptor map_of_maps(const int fd, const int inner_fd) {
    return {.original_fd = fd,
            .type = ARRAY_OF_MAPS,
            .key_size = 4,
            .value_size = 4,
            .max_entries = 1,
            .inner_map_fd = inner_fd};
}

/// The first error of a program, or nothing if it is accepted. A line "<name>:" is a label of the next instruction.
std::optional<std::string> error_of(const std::vector<std::string>& lines, const std::vector<EbpfMapDescriptor>& maps) {
    std::map<std::string, Label> labels;
    int index = 0;
    for (const std::string& line : lines) {
        if (line.ends_with(":")) {
            labels.emplace(line.substr(0, line.size() - 1), Label{index});
        } else {
            index++;
        }
    }
    InstructionSeq seq;
    for (const std::string& line : lines) {
        if (!line.ends_with(":")) {
            seq.emplace_back(Label{static_cast<int>(seq.size())}, parse_instruction(line, labels, {}), std::nullopt);
        }
    }
    const ProgramInfo info{
        .platform = &g_ebpf_platform_linux,
        .map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make(std::vector{maps}),
        .type = g_ebpf_platform_linux.get_program_type("xdp", ""),
    };
    const VerifierOptions options{};
    const ThreadLocalGuard guard;
    const auto error = analyze(Program::from_sequence(seq, info, options), options).find_first_error();
    return error ? std::optional{error->message} : std::nullopt;
}

} // namespace

TEST_CASE("The numbers of the maps do not decide a verdict", "[targets][verify]") {
    // r1 is map `a` or map `b`, by a runtime value. No instruction uses map `unused`, whose key has another size.
    const auto lookup = [](const int a, const int b, const int unused, const bool same_key_size) {
        return error_of(
            {
                "r3 = *(u32 *)(r1 + 12)",
                "r2 = 0",
                "*(u32 *)(r10 - 4) = r2",
                "r2 = r10",
                "r2 += -4",
                "r1 = map_fd " + std::to_string(a),
                "if r3 == 0 goto <lookup>",
                "r1 = map_fd " + std::to_string(b),
                "<lookup>:",
                "call 1",
                "r0 = 0",
                "exit",
            },
            {hash_map(a, 4), hash_map(b, same_key_size ? 4 : 8), hash_map(unused, 16)});
    };
    std::vector fds{1, 2, 3};
    do {
        CAPTURE(fds);
        CHECK_FALSE(lookup(fds[0], fds[1], fds[2], true));
        CHECK_THAT(lookup(fds[0], fds[1], fds[2], false).value_or(""), ContainsSubstring("Map key size"));
    } while (std::ranges::next_permutation(fds).found);
}

TEST_CASE("A loop that replaces a map keeps the set of maps finite", "[targets][verify]") {
    // Issue #1244. The store in the loop is reached only after the inner loop has been widened.
    const auto lookup = [](const unsigned int second_key_size) {
        return error_of(
            {
                "r8 = *(u32 *)(r1 + 12)",
                "r2 = 0",
                "*(u32 *)(r10 - 4) = r2",
                "r1 = map_fd 2",
                "*(u64 *)(r10 - 40) = r1",
                "r6 = 0",
                "<loop>:",
                "r6 += 1",
                "if r6 < 4 goto <loop>",
                "if r8 == 0 goto <lookup>",
                "r7 = map_fd 1",
                "*(u64 *)(r10 - 40) = r7",
                "if r6 < 8 goto <loop>",
                "<lookup>:",
                "r1 = *(u64 *)(r10 - 40)",
                "r2 = r10",
                "r2 += -4",
                "call 1",
                "r0 = 0",
                "exit",
            },
            {hash_map(1, second_key_size), hash_map(2, 4)});
    };
    CHECK_FALSE(lookup(4));
    CHECK_THAT(lookup(8).value_or(""), ContainsSubstring("Map key size"));
}

TEST_CASE("A lookup in one of several maps of maps finds one of their inner maps", "[targets][verify]") {
    // The inner maps have values of 8 bytes and of `value_size`. The program reads 8 bytes.
    const auto lookup = [](const unsigned int value_size, const std::string& null_check, const int inner = 7) {
        return error_of(
            {
                "r6 = *(u32 *)(r1 + 12)",
                "r2 = 0",
                "*(u32 *)(r10 - 4) = r2",
                "r2 = r10",
                "r2 += -4",
                "r1 = map_fd 1",
                "if r6 == 0 goto <outer>",
                "r1 = map_fd 3",
                "<outer>:",
                "call 1",
                null_check,
                "r1 = r0",
                "r2 = r10",
                "r2 += -4",
                "call 1",
                "if r0 == 0 goto <out>",
                "r0 = *(u64 *)(r0 + 0)",
                "<out>:",
                "r0 = 0",
                "exit",
            },
            {map_of_maps(1, 5), map_of_maps(3, inner), hash_map(5, 4), hash_map(6, 16), hash_map(7, 4, value_size)});
    };
    const std::string null_check = "if r0 == 0 goto <out>";
    CHECK_FALSE(lookup(8, null_check));
    CHECK_FALSE(lookup(16, null_check));
    CHECK_THAT(lookup(4, null_check).value_or(""), ContainsSubstring("Upper bound"));
    // The inner map of one of them is not declared, so nothing is known of what is found.
    CHECK_THAT(lookup(8, null_check, NO_INNER_MAP_FD).value_or(""), ContainsSubstring("Invalid type (r1.type == map_fd)"));
    CHECK_THAT(lookup(8, "r3 = 0").value_or(""), ContainsSubstring("Possible null argument"));
}

TEST_CASE("A function is a target too, apart from the maps", "[targets]") {
    TypeToNumDomain state;
    state.assign_reference(r1, T_FUNC, {3});
    TypeToNumDomain other;
    other.assign_reference(r1, T_FUNC, {9});
    state |= other;
    state |= map_in(r1, {3});
    REQUIRE(*state.targets_of(r1, T_FUNC) == Targets{3, 9});
    REQUIRE(maps_in(state, r1) == Targets{3});
    CHECK(state.to_set() == StringInvariant{{"r1.type in {map_fd, func}", "r1.map_fd=3", "r1.func in {3, 9}"}});
}
