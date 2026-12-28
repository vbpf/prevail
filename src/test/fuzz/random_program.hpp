// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <iosfwd>
#include <map>
#include <string>
#include <vector>

#include "test/fuzz/concrete_machine.hpp"

namespace prevail::fuzz {

/// A program with branches and loops, in the notation of the YAML tests.
struct RandomProgram {
    std::vector<std::string> lines;
    /// The jump targets, by name: the index of a line.
    std::map<std::string, int> targets;

    /// Throws std::logic_error if a line is not an instruction that is supported.
    [[nodiscard]]
    InstructionSeq parse(const ProgramInfo& info) const;
};
std::ostream& operator<<(std::ostream& os, const RandomProgram& program);

/// An XDP program that calls only what ConcreteMachine models. `info` must describe a hash map with descriptor 2, with
/// keys of 4 bytes and values of 8.
///
/// Instructions chosen blindly would make no program that is worth analyzing: nearly every access would be out of
/// bounds, and nearly every program rejected. So these programs do what compiled ones do. They check something, perhaps
/// note the result in a register or on the stack, and access memory if the check allows it; and they go over arrays in
/// loops. Now and then one of these steps is wrong.
RandomProgram random_program(Random& random);

} // namespace prevail::fuzz
