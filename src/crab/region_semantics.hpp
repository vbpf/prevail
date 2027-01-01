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
    std::string name{};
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
///
/// The region of a stack pointer is the call frame that it was derived from. The frames of a program share one axis of
/// stack_offsets, a frame apart, but that is bookkeeping: where a runtime puts a callee's frame relative to its
/// caller's is its own choice. So the bytes just above a function's r10 are not known to be its caller's, and a pointer
/// moved out of its frame is not a pointer into the next one.
std::optional<RegionExtent> region_extent(const AnalysisContext& context, const Location& location, TypeEncoding type);

/// The part of the stack that is there at all for the pointer at `location`: the frames of the running function and of
/// its callers. This contains the region of every stack pointer.
RegionExtent live_stack_extent(const AnalysisContext& context, const Location& location);

/// The fields of the structure that a pointer of `type`, one of TS_SOCKET, points to, or null if the platform has none.
const EbpfStructDescriptor* socket_layout(const AnalysisContext& context, TypeEncoding type);

} // namespace prevail
