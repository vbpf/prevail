// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
/*
 * Factories for locations, variables and their names.
 */

#include <ostream>

#include "arith/variable.hpp"
#include "cfg/label.hpp"
#include "config.hpp"
#include "crab/location.hpp"
#include "crab/var_registry.hpp"
#include "crab_utils/debug.hpp"

namespace prevail {

// ============================================================================
// Location
// ============================================================================

Location Location::cell(const uint64_t offset, const uint64_t size) {
    // No stack is as large as this. Truncating would make two cells one, so refuse instead.
    constexpr uint64_t limit = uint64_t{1} << CELL_SIZE_BITS;
    static_assert(2 * CELL_SIZE_BITS <= PLACE_BITS);
    static_assert(static_cast<uint64_t>(RuntimeConfig::MAX_SUBPROGRAM_STACK_SIZE) *
                      RuntimeConfig::MAX_CALL_STACK_FRAMES_LIMIT <
                  limit);
    if (offset >= limit || size >= limit) {
        CRAB_ERROR("Stack cell at offset ", offset, " of size ", size, " is out of range");
    }
    return Location{Space::cell, offset << CELL_SIZE_BITS | size};
}

std::optional<Location> Location::of(const Variable v) {
    Location res{Reg{0}};
    res.code_ = v._id >> FIELD_BITS;
    if (res.space() == Space::quantity || res.space() == Space::loop_counter) {
        return {};
    }
    return res;
}

std::optional<DataKind> Location::kind_of(const Variable v) {
    if (!of(v)) {
        return {};
    }
    return static_cast<DataKind>(v._id & ((uint64_t{1} << FIELD_BITS) - 1));
}

std::string to_string(const Location& location) { return variable_registry.name(location); }

std::ostream& operator<<(std::ostream& os, const Location& location) { return os << to_string(location); }

std::string type_name(const Location& location) { return to_string(location) + ".type"; }

// ============================================================================
// Variables
// ============================================================================

RegPack reg_pack(const Location& location) {
    return {
        .svalue = location[DataKind::svalues],
        .uvalue = location[DataKind::uvalues],
        .ctx_offset = location[DataKind::ctx_offsets],
        .map_fd = location[DataKind::map_fds],
        .map_fd_programs = location[DataKind::map_fd_programs],
        .packet_offset = location[DataKind::packet_offsets],
        .shared_offset = location[DataKind::shared_offsets],
        .stack_offset = location[DataKind::stack_offsets],
        .shared_region_size = location[DataKind::shared_region_sizes],
        .shared_access = location[DataKind::shared_accesses],
        .stack_numeric_size = location[DataKind::stack_numeric_sizes],
        .stack_frame_top = location[DataKind::stack_frame_tops],
        .sock_common_offset = location[DataKind::sock_common_offsets],
        .sock_offset = location[DataKind::sock_offsets],
        .tcp_sock_offset = location[DataKind::tcp_sock_offsets],
        .btf_id_offset = location[DataKind::btf_id_offsets],
        .alloc_mem_offset = location[DataKind::alloc_mem_offsets],
        .alloc_mem_size = location[DataKind::alloc_mem_sizes],
        .func_offset = location[DataKind::func_offsets],
    };
}

bool is_min_only(const Variable v) {
    const auto kind = Location::kind_of(v);
    return kind == DataKind::stack_numeric_sizes || kind == DataKind::shared_region_sizes ||
           v == variable_registry.packet_size();
}

bool is_unsigned(const Variable v) { return Location::kind_of(v) == DataKind::uvalues; }

bool is_shared_access(const Variable v) { return Location::kind_of(v) == DataKind::shared_accesses; }

std::ostream& operator<<(std::ostream& o, const Variable& v) { return o << variable_registry.name(v); }

std::ostream& operator<<(std::ostream& o, const DataKind& s) { return o << name_of(s); }

// ============================================================================
// VariableRegistry
// ============================================================================

uint64_t VariableRegistry::NameTable::intern(const std::string& name) {
    const auto [it, inserted] = ids.try_emplace(name, names.size());
    if (inserted) {
        try {
            names.emplace_back(name);
        } catch (...) {
            // Keep `ids` the inverse of `names`. The registry outlives a failed analysis, and an index left here
            // without a name would be given again to the next new name: two variables with one id.
            ids.erase(it);
            throw;
        }
    }
    return it->second;
}

VariableRegistry& get_variable_registry() {
    // Use function-local thread_local to defer construction until first use,
    // avoiding TLS dynamic-init callbacks that can race with CRT startup
    // (e.g. ASan threads created before CRT debug locks are initialized).
    thread_local VariableRegistry instance;
    return instance;
}

Location VariableRegistry::saved_reg(const std::string& call_site, const Reg& reg) const {
    return Location{Location::Space::saved_reg, call_sites.intern(call_site) << Location::REG_BITS | reg.v};
}

Variable VariableRegistry::quantity(const Location::Space space, const uint64_t which) {
    return Variable{Location{space, which}.code_ << Location::FIELD_BITS};
}

Variable VariableRegistry::packet_size() const { return quantity(Location::Space::quantity, PACKET_SIZE); }
Variable VariableRegistry::meta_offset() const { return quantity(Location::Space::quantity, META_OFFSET); }
Variable VariableRegistry::data_meta_offset() const { return quantity(Location::Space::quantity, DATA_META_OFFSET); }

Variable VariableRegistry::loop_counter(const std::string& label) const {
    return quantity(Location::Space::loop_counter, loop_heads.intern(label));
}

std::strong_ordering VariableRegistry::compare(const Location& a, const Location& b) const {
    if (a.space() == Location::Space::saved_reg && b.space() == Location::Space::saved_reg) {
        // The numbers of two call sites say which one the thread met first. Their names do not.
        const uint64_t a_site = a.place() >> Location::REG_BITS;
        const uint64_t b_site = b.place() >> Location::REG_BITS;
        if (a_site != b_site) {
            return call_sites.at(a_site) <=> call_sites.at(b_site);
        }
    }
    return a.code_ <=> b.code_;
}

std::strong_ordering Location::compare_named(const Location& a, const Location& b) {
    return get_variable_registry().compare(a, b);
}

bool VariableRegistry::precedes(const Variable a, const Variable b) const {
    static_assert(Variable::named == static_cast<uint64_t>(Location::Space::saved_reg)
                                         << (Location::PLACE_BITS + Location::FIELD_BITS));
    const auto location_a = Location::of(a);
    const auto location_b = Location::of(b);
    if (location_a && location_b && *location_a != *location_b) {
        return compare(*location_a, *location_b) < 0;
    }
    if (!location_a && !location_b && a.is_named() && b.is_named()) {
        // Two loop counters. As for call sites, the number of a loop head is history.
        const auto head = [&](const Variable v) -> const std::string& {
            return loop_heads.at(v._id >> Location::FIELD_BITS & ((uint64_t{1} << Location::PLACE_BITS) - 1));
        };
        return head(a) < head(b);
    }
    // Two fields of one location, or two variables of different spaces, or two quantities that are not known by name.
    return a._id < b._id;
}

bool Variable::named_precedes(const Variable a, const Variable b) { return get_variable_registry().precedes(a, b); }

std::string VariableRegistry::name(const Location& location) const {
    const uint64_t place = location.place();
    switch (location.space()) {
    case Location::Space::reg: return "r" + std::to_string(place);
    case Location::Space::saved_reg:
        return call_sites.at(place >> Location::REG_BITS) + STACK_FRAME_DELIMITER + "r" +
               std::to_string(place & ((1 << Location::REG_BITS) - 1));
    case Location::Space::cell: {
        const uint64_t offset = place >> Location::CELL_SIZE_BITS;
        const uint64_t size = place & ((uint64_t{1} << Location::CELL_SIZE_BITS) - 1);
        return "s[" + std::to_string(offset) + (size == 1 ? "" : "..." + std::to_string(offset + size - 1)) + "]";
    }
    case Location::Space::quantity:
    case Location::Space::loop_counter: break;
    }
    CRAB_ERROR("Not a location");
}

std::string VariableRegistry::name(const Variable v) const {
    if (const auto location = Location::of(v)) {
        return name(*location) + "." + name_of(*Location::kind_of(v));
    }
    Location as_quantity{Reg{0}};
    as_quantity.code_ = v._id >> Location::FIELD_BITS;
    if (as_quantity.space() == Location::Space::loop_counter) {
        return "pc[" + loop_heads.at(as_quantity.place()) + "]";
    }
    switch (as_quantity.place()) {
    case META_OFFSET: return "meta_offset";
    case PACKET_SIZE: return "packet_size";
    case DATA_META_OFFSET: return "data_meta_offset";
    default: CRAB_ERROR("Not a variable");
    }
}

bool VariableRegistry::printing_order(const Variable& a, const Variable& b) {
    return variable_registry.name(a) < variable_registry.name(b);
}

} // end namespace prevail
