// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "platform.hpp"

namespace prevail {
/// The program type of a section whose name names none.
extern const EbpfProgramType linux_unknown_program_type;

/// The program types that a section name can name, in the order in which their prefixes are tried.
extern const std::vector<EbpfProgramType> linux_program_types;

EbpfHelperPrototype get_helper_prototype_linux(int32_t n, const EbpfProgramType& program_type);
bool is_helper_usable_linux(int32_t n, const EbpfProgramType& program_type);
std::optional<int32_t> resolve_helper_id_linux(const std::string& name);
std::optional<int32_t> resolve_builtin_call_linux(const std::string& name);
std::optional<KsymBtfId> resolve_ksym_btf_id_linux(const std::string& name);
} // namespace prevail
