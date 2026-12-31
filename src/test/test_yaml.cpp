// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <sstream>
#include <string>

#include <catch2/catch_all.hpp>

#include "ebpf_verifier.hpp"
#include "test/ebpf_yaml.hpp"

#define YAML_CASE(path)                                                                           \
    TEST_CASE("YAML suite: " path, "[yaml]") {                                                    \
        prevail::foreach_suite(path, [&](const prevail::TestCase& test_case) {                    \
            DYNAMIC_SECTION(test_case.name) {                                                     \
                std::optional<prevail::Failure> failure = prevail::run_yaml_test_case(test_case); \
                if (failure) {                                                                    \
                    std::cout << "test case: " << test_case.name << "\n";                         \
                    prevail::print_failure(*failure);                                             \
                }                                                                                 \
                REQUIRE(!failure);                                                                \
            }                                                                                     \
        });                                                                                       \
    }

YAML_CASE("test-data/add.yaml")
YAML_CASE("test-data/alloc_mem.yaml")
YAML_CASE("test-data/assign.yaml")
YAML_CASE("test-data/ctx.yaml")
YAML_CASE("test-data/atomic.yaml")
YAML_CASE("test-data/bitop.yaml")
YAML_CASE("test-data/observe.yaml")
YAML_CASE("test-data/call.yaml")
YAML_CASE("test-data/calllocal.yaml")
YAML_CASE("test-data/callx.yaml")
YAML_CASE("test-data/udivmod.yaml")
YAML_CASE("test-data/sdivmod.yaml")
YAML_CASE("test-data/full64.yaml")
YAML_CASE("test-data/jump.yaml")
YAML_CASE("test-data/loop.yaml")
YAML_CASE("test-data/loop-errors.yaml")
YAML_CASE("test-data/map.yaml")
YAML_CASE("test-data/map_access.yaml")
YAML_CASE("test-data/movsx.yaml")
YAML_CASE("test-data/muldiv.yaml")
YAML_CASE("test-data/packet.yaml")
YAML_CASE("test-data/parse.yaml")
YAML_CASE("test-data/pointer.yaml")
YAML_CASE("test-data/sext.yaml")
YAML_CASE("test-data/shift.yaml")
YAML_CASE("test-data/stack.yaml")
YAML_CASE("test-data/subtract.yaml")
YAML_CASE("test-data/uninit.yaml")
YAML_CASE("test-data/unop.yaml")
YAML_CASE("test-data/unsigned.yaml")
YAML_CASE("test-data/nonconvex.yaml")

// The error that reading `suite` ends with, or an empty string if it can be read.
static std::string suite_error(const std::string& suite) {
    std::istringstream input{suite};
    try {
        (void)prevail::read_yaml_suite(input, "suite.yaml");
    } catch (const prevail::RuntimeInputError& e) {
        return e.what();
    }
    return {};
}

// A case that would pass without checking what it says must stop the suite, and the error must say which it is.
TEST_CASE("A YAML suite that does not test what it says is an error", "[yaml]") {
    const std::string a = "---\ntest-case: a\npre: []\ncode:\n  <start>: r0 = 0\npost: []\n";
    const std::string b = "---\ntest-case: b\npre: []\ncode:\n  <start>: r0 = 0\npost: []\n";
    CHECK(suite_error(a + b).empty());
    CHECK(suite_error(a + b + "mesages: []\n") == "in YAML suite suite.yaml, test case 'b': unknown key 'mesages'");
    CHECK(suite_error(a + b + "observe:\n  - at: 0\n    constraints: []\n    pint: post\n") ==
          "in YAML suite suite.yaml, test case 'b': unknown key 'pint'");
    CHECK(suite_error(a + "---\ntest-case: b\npre: []\ncode:\n  <start>: mov r0, 0\npost: []\n") ==
          "in YAML suite suite.yaml, test case 'b': cannot parse instruction 'mov r0, 0'");
    CHECK(suite_error(a + b + a) == "in YAML suite suite.yaml: two test cases are named 'a'");
}
