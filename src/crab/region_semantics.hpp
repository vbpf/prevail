// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <optional>
#include <string>

#include "analysis_context.hpp"
#include "arith/linear_expression.hpp"
#include "arith/variable.hpp"
#include "crab/location.hpp"
#include "crab/type_encoding.hpp"

namespace prevail {

/// The variable that tells where in its region the value at `location` points to when it is a `type`, or which map it
/// is. A number has no position.
Variable position_of(const Location& location, TypeEncoding type);

/// A bound on the position of a pointer.
struct PositionBound {
    LinearExpression value;
    /// What to call it in error messages, if not by its value.
    const char* name{};
};
std::string to_string(const PositionBound& bound);

/// The memory that a pointer points into: the bytes from `floor` up to, and not including, `ceiling`, in terms of the
/// pointer's own position.
struct RegionExtent {
    Variable position;
    PositionBound floor;
    PositionBound ceiling;
    /// How far up an address may lie that is compared and not accessed, if this is further than the region goes.
    std::optional<PositionBound> comparison_ceiling;
};

/// The region of the pointer at `location` when it is a `type`, or nothing if a value of that type has no region of
/// known extent.
std::optional<RegionExtent> region_extent(const AnalysisContext& context, const Location& location, TypeEncoding type);

} // namespace prevail
