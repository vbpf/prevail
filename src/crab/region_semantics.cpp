// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <cassert>
#include <sstream>

#include "arith/dsl_syntax.hpp"
#include "crab/region_semantics.hpp"
#include "crab/type_to_num.hpp"
#include "platform.hpp"

namespace prevail {

Variable position_of(const Location& location, const TypeEncoding type) {
    assert(type != T_NUM && type != T_UNINIT);
    return location[type_to_kinds.at(type).front()];
}

std::string to_string(const PositionBound& bound) {
    std::stringstream ss;
    if (!bound.name.empty()) {
        ss << bound.name;
    } else if (bound.value.is_constant()) {
        ss << bound.value.constant_term();
    } else {
        ss << bound.value;
    }
    return ss.str();
}

std::optional<RegionExtent> region_extent(const AnalysisContext& context, const Location& location,
                                          const TypeEncoding type) {
    using namespace dsl_syntax;
    const auto extent = [&](const PositionBound& floor, const PositionBound& ceiling) {
        return RegionExtent{position_of(location, type), floor, ceiling, {}};
    };
    switch (type) {
    case T_STACK: {
        const Variable frame_top = location[DataKind::stack_frame_tops];
        return extent({frame_top - context.runtime().subprogram_stack_size,
                       variable_registry.name(frame_top) + " - subprogram_stack_size"},
                      {frame_top});
    }
    case T_CTX: return extent({0}, {context.program_info().type.ctx_descriptor->size});
    case T_PACKET: {
        // A packet pointer may be compared past the end of the packet, as `data + 14 > data_end` does. So that its
        // address cannot wrap around, it must then lie within max_packet_size of data. A pointer that is provably
        // inside the packet (data_end itself, or a pointer already checked against it) is a real address in the packet
        // buffer and cannot wrap, whatever the packet's length, which max_packet_size does not bound (see do_load_ctx).
        RegionExtent res = extent({variable_registry.meta_offset()}, {variable_registry.packet_size()});
        res.comparison_ceiling = PositionBound{context.runtime().max_packet_size};
        return res;
    }
    case T_SHARED: return extent({0}, {location[DataKind::shared_region_sizes]});
    case T_ALLOC_MEM: return extent({0}, {location[DataKind::alloc_mem_sizes]});
    case T_SOCK_COMMON:
    case T_SOCK:
    case T_TCP_SOCK: {
        const EbpfStructDescriptor* layout = socket_layout(context, type);
        if (!layout) {
            return {};
        }
        return extent({0}, {layout->size});
    }
    default: return {};
    }
}

const EbpfStructDescriptor* socket_layout(const AnalysisContext& context, const TypeEncoding type) {
    const ebpf_platform_t* platform = context.program_info().platform;
    if (!platform) {
        return nullptr;
    }
    switch (type) {
    case T_SOCK_COMMON: return platform->sock_common_layout;
    case T_SOCK: return platform->sock_layout;
    case T_TCP_SOCK: return platform->tcp_sock_layout;
    default: CRAB_ERROR("Not a socket");
    }
}

RegionExtent live_stack_extent(const AnalysisContext& context, const Location& location) {
    using namespace dsl_syntax;
    // The frame of the running function ends below r10, and those of its callers are above it.
    const auto r10 = reg_pack(R10_STACK_POINTER);
    return RegionExtent{
        position_of(location, T_STACK),
        {r10.stack_offset - context.runtime().subprogram_stack_size, "r10.stack_offset - subprogram_stack_size"},
        {context.runtime().total_stack_size(), "total_stack_size"},
        {}};
}

} // namespace prevail
