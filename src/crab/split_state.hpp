// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <optional>
#include <vector>

#include "crab/ebpf_domain.hpp"
#include "crab/type_encoding.hpp"
#include "ir/tested_values.hpp"

namespace prevail {

/// What is known at a point of the program that several paths lead to, as a few states instead of their join.
///
/// Each run that reaches the point is in at least one of the states. So something holds at this point if it holds in
/// each of them, and going on from each of them covers all runs. Joining two of the states is always allowed: it
/// covers the same runs. It is a matter of precision and time which of them are joined.
///
/// Two states are kept apart if they differ in what they know of a tested value (see TestedValues): the number that it
/// is, or its types. States that agree on all these are joined, and so are those beyond a limit. Once the value has
/// been tested, or can no longer be, it does not keep states apart, so that they meet again at the next join.
class SplitState final {
    /// What a state knows of one tested value.
    struct Fact {
        TypeSet types;
        std::optional<Number> number;

        bool operator==(const Fact&) const = default;
        /// Whether a value of which `other` is known satisfies this too.
        [[nodiscard]]
        bool covers(const Fact& other) const;
    };

    struct Part {
        EbpfDomain state;
        std::vector<Fact> facts;
    };

    std::vector<Part> parts_;

    static std::vector<Fact> facts_of(const EbpfDomain& state, const TestedValues& tested);

  public:
    /// Let the runs of `state` be among those that reach this point. There will be at most `limit` states, at least 1.
    /// `tested` must be the same in all calls.
    void add(const EbpfDomain& state, const TestedValues& tested, size_t limit);

    [[nodiscard]]
    bool is_bottom() const {
        return parts_.empty();
    }

    /// The states. None of them is bottom.
    [[nodiscard]]
    std::vector<EbpfDomain> take_states() &&;

    /// The least state that covers all of `states`.
    static EbpfDomain join(const std::vector<EbpfDomain>& states);
};

} // namespace prevail
