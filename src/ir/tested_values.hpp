// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <compare>
#include <map>
#include <set>

#include "cfg/label.hpp"
#include "ir/program.hpp"

namespace prevail {

/// The registers and stack slots whose values at some point of a program may be compared with a constant later on:
/// directly, or after they were copied, spilled and loaded back, or combined with constants.
///
/// Compilers make a decision once and act on it in several places. In between, the decision is a value:
///
///     r5 = 0  or  r5 = -22    ; whether a bounds check has succeeded
///     ...                     ; here, r5 is a tested value
///     if r5 != 0 goto out
///
/// What the value tells of the path that was taken is lost if the states of the paths are joined before the test. So
/// the analysis keeps them apart as long as they differ in a tested value (see SplitState). This is the only use: a
/// value that is missing here costs precision, one too many costs time, and neither can make the analysis unsound.
struct TestedValues {
    /// The `width` bytes at r10 + `offset`, in the frame of the function that the point belongs to.
    struct StackSlot {
        int offset{};
        int width{};
        std::strong_ordering operator<=>(const StackSlot&) const = default;
    };

    std::set<Reg> registers;
    std::set<StackSlot> slots;

    bool operator==(const TestedValues&) const = default;
};

/// The tested values before each instruction. A label that is not in the map has none.
std::map<Label, TestedValues> find_tested_values(const Program& program);

} // namespace prevail
