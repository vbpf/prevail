// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>

#include "spec/type_descriptors.hpp"

namespace prevail::fuzz {

struct ProgramStatistics {
    uint64_t accepted{};
    uint64_t rejected{};
    /// Of the programs that were rejected: how many did something unsafe in one of the runs.
    uint64_t seen_unsafe{};
    uint64_t runs{};
    /// Of the runs: how many ended at an instruction that the concrete machine has no semantics for. Nothing is known
    /// of the rest of such a run.
    uint64_t runs_not_modelled{};
    /// Of the runs: how many were ended because they took too many steps.
    uint64_t runs_cut_off{};
    /// How many states of runs were compared with what the analysis says.
    uint64_t states{};
    /// How often a run came to the head of a loop, in the programs that must terminate.
    uint64_t iterations{};
};

/// Analyzes a random program, runs it a few times, and compares. All of it follows from the seed.
/// Throws Disagreement.
void check_random_program(uint64_t seed, const ProgramInfo& info, ProgramStatistics& statistics, bool verbose);

} // namespace prevail::fuzz
