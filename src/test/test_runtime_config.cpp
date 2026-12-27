// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#include <catch2/catch_all.hpp>

#include "config.hpp"

using namespace prevail;

TEST_CASE("RuntimeConfig defaults are accepted", "[config][runtime]") {
    RuntimeConfig cfg{};
    REQUIRE_NOTHROW(cfg.validate());
    CHECK(cfg.subprogram_stack_size == 512);
    CHECK(cfg.max_call_stack_frames == 8);
    CHECK(cfg.max_inlined_calls == 256);
    CHECK(cfg.max_inlined_nodes == 16384);
    CHECK(cfg.max_packet_size == 0xffff);
    CHECK(cfg.max_fixpoint_evaluations == 1'000'000);
    CHECK(cfg.total_stack_size() == 512 * 8);
}

TEST_CASE("RuntimeConfig loop iteration defaults", "[config][runtime]") {
    const RuntimeConfig cfg{};
    CHECK(cfg.max_widening_iterations == 32);
    CHECK(cfg.max_narrowing_iterations == 32);
}

TEST_CASE("RuntimeConfig::total_stack_size is the product", "[config][runtime]") {
    RuntimeConfig cfg{};
    cfg.subprogram_stack_size = 1024;
    cfg.max_call_stack_frames = 16;
    CHECK(cfg.total_stack_size() == 1024 * 16);
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range subprogram_stack_size", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.subprogram_stack_size = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.subprogram_stack_size = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.subprogram_stack_size = RuntimeConfig::MAX_SUBPROGRAM_STACK_SIZE + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.subprogram_stack_size = RuntimeConfig::MAX_SUBPROGRAM_STACK_SIZE;
    CHECK_NOTHROW(cfg.validate());

    cfg.subprogram_stack_size = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_call_stack_frames", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_call_stack_frames = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_call_stack_frames = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_call_stack_frames = RuntimeConfig::MAX_CALL_STACK_FRAMES_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_call_stack_frames = RuntimeConfig::MAX_CALL_STACK_FRAMES_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_call_stack_frames = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_inlined_calls", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_inlined_calls = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_inlined_calls = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_inlined_calls = RuntimeConfig::MAX_INLINED_CALLS_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_inlined_calls = RuntimeConfig::MAX_INLINED_CALLS_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_inlined_calls = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_inlined_nodes", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_inlined_nodes = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_inlined_nodes = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_inlined_nodes = RuntimeConfig::MAX_INLINED_NODES_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_inlined_nodes = RuntimeConfig::MAX_INLINED_NODES_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_inlined_nodes = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_widening_iterations", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_widening_iterations = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_widening_iterations = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_widening_iterations = RuntimeConfig::MAX_WIDENING_ITERATIONS_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_widening_iterations = RuntimeConfig::MAX_WIDENING_ITERATIONS_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_widening_iterations = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_narrowing_iterations", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_narrowing_iterations = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_narrowing_iterations = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_narrowing_iterations = RuntimeConfig::MAX_NARROWING_ITERATIONS_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_narrowing_iterations = RuntimeConfig::MAX_NARROWING_ITERATIONS_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_narrowing_iterations = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_packet_size", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_packet_size = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_packet_size = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_packet_size = RuntimeConfig::MAX_PACKET_SIZE_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_packet_size = RuntimeConfig::MAX_PACKET_SIZE_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_packet_size = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig loop and map limit defaults", "[config][runtime]") {
    const RuntimeConfig cfg{};
    CHECK(cfg.max_loop_nesting_depth == 32);
    CHECK(cfg.max_loop_iterations == 100000);
    CHECK(cfg.max_map_fd_range == 32);
    CHECK(cfg.max_split_states == 16);
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_loop_nesting_depth", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_loop_nesting_depth = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_loop_nesting_depth = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_loop_nesting_depth = RuntimeConfig::MAX_LOOP_NESTING_DEPTH_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_loop_nesting_depth = RuntimeConfig::MAX_LOOP_NESTING_DEPTH_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_loop_nesting_depth = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_loop_iterations", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_loop_iterations = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_loop_iterations = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_loop_iterations = RuntimeConfig::MAX_LOOP_ITERATIONS_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_loop_iterations = RuntimeConfig::MAX_LOOP_ITERATIONS_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_loop_iterations = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_map_fd_range", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_map_fd_range = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_map_fd_range = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_map_fd_range = RuntimeConfig::MAX_MAP_FD_RANGE_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_map_fd_range = RuntimeConfig::MAX_MAP_FD_RANGE_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_map_fd_range = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_split_states", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_split_states = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_split_states = RuntimeConfig::MAX_SPLIT_STATES_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_split_states = RuntimeConfig::MAX_SPLIT_STATES_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_split_states = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("RuntimeConfig::validate rejects out-of-range max_fixpoint_evaluations", "[config][runtime]") {
    RuntimeConfig cfg{};

    cfg.max_fixpoint_evaluations = 0;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_fixpoint_evaluations = -1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_fixpoint_evaluations = RuntimeConfig::MAX_FIXPOINT_EVALUATIONS_LIMIT + 1;
    CHECK_THROWS_AS(cfg.validate(), std::invalid_argument);

    cfg.max_fixpoint_evaluations = RuntimeConfig::MAX_FIXPOINT_EVALUATIONS_LIMIT;
    CHECK_NOTHROW(cfg.validate());

    cfg.max_fixpoint_evaluations = 1;
    CHECK_NOTHROW(cfg.validate());
}

TEST_CASE("VerifierOptions composes RuntimeConfig", "[config][runtime]") {
    VerifierOptions options{};
    static_assert(std::is_same_v<decltype(options.runtime), RuntimeConfig>);

    options.runtime.strict = true;
    options.runtime.allow_division_by_zero = false;
    CHECK(options.runtime.strict);
    CHECK_FALSE(options.runtime.allow_division_by_zero);

    REQUIRE_NOTHROW(options.runtime.validate());
}
