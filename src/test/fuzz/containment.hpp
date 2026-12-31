// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "analysis_context.hpp"
#include "arith/num_big.hpp"
#include "crab/ebpf_domain.hpp"
#include "test/fuzz/concrete_machine.hpp"

namespace prevail::fuzz {

/// The analysis is wrong about a run.
struct Disagreement final : std::runtime_error {
    using std::runtime_error::runtime_error;
};

/// An abstract state that contains `state` and says all that it can of it.
EbpfDomain describe(const ConcreteState& state, const AnalysisContext& context);

/// What an abstract state says, read from the text that it prints.
///
/// Reading the text keeps the judge independent of what it judges: a mistake in the inclusion test of the domain, or in
/// how it answers questions, cannot hide a state that is wrong.
class PrintedState final {
    /// `from - to <= weight`. The name "0" stands for the constant zero.
    struct Difference {
        size_t from;
        size_t to;
        Number weight;
    };

    bool bottom{};
    std::vector<std::pair<std::string, std::set<std::string>>> types;
    std::vector<std::pair<std::string, std::string>> same_types;
    std::vector<std::string> variables{"0"};
    std::map<std::string, size_t> index{{"0", 0}};
    /// The least known bound on the difference of each two variables, row by row.
    std::vector<std::optional<Number>> bounds;

    size_t variable(const std::string& name);
    void read(const std::string& constraint, std::vector<Difference>& differences);
    void close(const std::vector<Difference>& differences);

  public:
    explicit PrintedState(const EbpfDomain& state);

    /// Something that this state says and that is not true of `run`, or nothing if it contains the run.
    [[nodiscard]]
    std::optional<std::string> untrue_of(const ConcreteState& run) const;
};

} // namespace prevail::fuzz
