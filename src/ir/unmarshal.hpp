// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

// Not installed, and not to be included by a header that is: this needs C++23, while users of the library are
// promised C++20 (target_compile_features in CMakeLists.txt). They have Program::from_raw() and disassemble().

#include <expected>
#include <string>
#include <vector>

#include "ir/syntax.hpp"
#include "platform.hpp"
#include "spec/type_descriptors.hpp"

namespace prevail {

/** Translate a sequence of eBPF instructions (elf binary format) to a sequence
 *  of Instructions.
 *
 *  \param raw_prog is the input program to parse.
 *  \param[out] notes is a vector for storing errors and warnings.
 *  \return a sequence of instructions if successful, an error string otherwise.
 *
 *  Every fault of the program is reported by the error string, which starts with the index of the instruction
 *  at fault. That includes a program with no instructions (reported at index 0). A caller may therefore pass
 *  bytecode it did not write without guarding the call.
 *
 *  \throw std::invalid_argument if options.runtime is invalid (RuntimeConfig::validate). That is a fault of the
 *  caller, not of the program.
 */
[[nodiscard]]
std::expected<InstructionSeq, std::string>
unmarshal(const RawProgram& raw_prog, std::vector<std::vector<std::string>>& notes, const VerifierOptions& options);
[[nodiscard]]
std::expected<InstructionSeq, std::string> unmarshal(const RawProgram& raw_prog, const VerifierOptions& options);

} // namespace prevail
