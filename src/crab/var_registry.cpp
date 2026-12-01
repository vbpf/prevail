// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
/*
 * Factories for variable names.
 */

#include <cassert>

#include "arith/variable.hpp"
#include "cfg/label.hpp"
#include "crab/var_registry.hpp"

namespace prevail {

Variable VariableRegistry::intern(const std::string& name) const {
    const auto [it, inserted] = ids.try_emplace(name, names.size());
    if (inserted) {
        try {
            names.emplace_back(name);
        } catch (...) {
            // Keep `ids` the inverse of `names`. The registry outlives a failed analysis, and an id left here
            // without a name would be given again to the next new name: two variables with one id.
            ids.erase(it);
            throw;
        }
    }
    return Variable(it->second);
}

static std::vector<std::string> default_variable_names() {
    return std::vector<std::string>{
        "r0.svalue",
        "r0.uvalue",
        "r0.ctx_offset",
        "r0.map_fd",
        "r0.packet_offset",
        "r0.shared_offset",
        "r0.stack_offset",
        "r0.type",
        "r0.shared_region_size",
        "r0.stack_numeric_size",
        "r1.svalue",
        "r1.uvalue",
        "r1.ctx_offset",
        "r1.map_fd",
        "r1.packet_offset",
        "r1.shared_offset",
        "r1.stack_offset",
        "r1.type",
        "r1.shared_region_size",
        "r1.stack_numeric_size",
        "r2.svalue",
        "r2.uvalue",
        "r2.ctx_offset",
        "r2.map_fd",
        "r2.packet_offset",
        "r2.shared_offset",
        "r2.stack_offset",
        "r2.type",
        "r2.shared_region_size",
        "r2.stack_numeric_size",
        "r3.svalue",
        "r3.uvalue",
        "r3.ctx_offset",
        "r3.map_fd",
        "r3.packet_offset",
        "r3.shared_offset",
        "r3.stack_offset",
        "r3.type",
        "r3.shared_region_size",
        "r3.stack_numeric_size",
        "r4.svalue",
        "r4.uvalue",
        "r4.ctx_offset",
        "r4.map_fd",
        "r4.packet_offset",
        "r4.shared_offset",
        "r4.stack_offset",
        "r4.type",
        "r4.shared_region_size",
        "r4.stack_numeric_size",
        "r5.svalue",
        "r5.uvalue",
        "r5.ctx_offset",
        "r5.map_fd",
        "r5.packet_offset",
        "r5.shared_offset",
        "r5.stack_offset",
        "r5.type",
        "r5.shared_region_size",
        "r5.stack_numeric_size",
        "r6.svalue",
        "r6.uvalue",
        "r6.ctx_offset",
        "r6.map_fd",
        "r6.packet_offset",
        "r6.shared_offset",
        "r6.stack_offset",
        "r6.type",
        "r6.shared_region_size",
        "r6.stack_numeric_size",
        "r7.svalue",
        "r7.uvalue",
        "r7.ctx_offset",
        "r7.map_fd",
        "r7.packet_offset",
        "r7.shared_offset",
        "r7.stack_offset",
        "r7.type",
        "r7.shared_region_size",
        "r7.stack_numeric_size",
        "r8.svalue",
        "r8.uvalue",
        "r8.ctx_offset",
        "r8.map_fd",
        "r8.packet_offset",
        "r8.shared_offset",
        "r8.stack_offset",
        "r8.type",
        "r8.shared_region_size",
        "r8.stack_numeric_size",
        "r9.svalue",
        "r9.uvalue",
        "r9.ctx_offset",
        "r9.map_fd",
        "r9.packet_offset",
        "r9.shared_offset",
        "r9.stack_offset",
        "r9.type",
        "r9.shared_region_size",
        "r9.stack_numeric_size",
        "r10.svalue",
        "r10.uvalue",
        "r10.ctx_offset",
        "r10.map_fd",
        "r10.packet_offset",
        "r10.shared_offset",
        "r10.stack_offset",
        "r10.type",
        "r10.shared_region_size",
        "r10.stack_numeric_size",
        "data_size",
        "meta_size",
        "meta_offset",
        "packet_size",
        "data_meta_offset",
    };
}

VariableRegistry::VariableRegistry() : names(default_variable_names()) {
    for (size_t i = 0; i < names.size(); i++) {
        [[maybe_unused]]
        const bool inserted = ids.emplace(names[i], i).second;
        assert(inserted); // A name listed twice would have two ids.
    }
}

VariableRegistry& get_variable_registry() {
    // Use function-local thread_local to defer construction until first use,
    // avoiding TLS dynamic-init callbacks that can race with CRT startup
    // (e.g. ASan threads created before CRT debug locks are initialized).
    thread_local VariableRegistry instance;
    return instance;
}

std::ostream& operator<<(std::ostream& o, const Variable& v) { return o << get_variable_registry().name(v); }

std::ostream& operator<<(std::ostream& o, const DataKind& s) { return o << name_of(s); }

Variable VariableRegistry::reg(const DataKind kind, const int i) const {
    return intern("r" + std::to_string(i) + "." + name_of(kind));
}

Variable VariableRegistry::type_reg(const int i) const {
    return intern("r" + std::to_string(i) + "." + name_of(DataKind::types));
}

Variable VariableRegistry::stack_frame_var(const DataKind kind, const int i, const std::string& prefix) const {
    return intern(prefix + STACK_FRAME_DELIMITER + "r" + std::to_string(i) + "." + name_of(kind));
}

static std::string mk_scalar_name(const DataKind kind, const Number& o, const Number& size) {
    std::stringstream os;
    os << "s" << "[" << o;
    if (size != 1) {
        os << "..." << o + size - 1;
    }
    os << "]." << name_of(kind);
    return os.str();
}

Variable VariableRegistry::cell_var(const DataKind array, const Number& offset, const Number& size) const {
    return intern(mk_scalar_name(array, offset.cast_to<uint64_t>(), size));
}

// Given a type variable, get the associated variable of a given kind.
Variable VariableRegistry::kind_var(const DataKind kind, const Variable type_variable) const {
    const std::string name = VariableRegistry::name(type_variable);
    const auto dot_pos = name.rfind('.');
    if (dot_pos == std::string::npos) {
        CRAB_ERROR("Variable name '", name, "' does not contain a dot");
    }
    return intern(name.substr(0, dot_pos + 1) + name_of(kind));
}

Variable VariableRegistry::meta_offset() const { return intern("meta_offset"); }
Variable VariableRegistry::data_meta_offset() const { return intern("data_meta_offset"); }
Variable VariableRegistry::packet_size() const { return intern("packet_size"); }

bool VariableRegistry::is_min_only(const Variable& v) const {
    const auto& n = name(v);
    return n.ends_with(".stack_numeric_size") || n.ends_with(".shared_region_size") || n == "packet_size";
}

bool VariableRegistry::is_shared_access(const Variable& v) const { return name(v).ends_with(".shared_access"); }

Variable VariableRegistry::loop_counter(const std::string& label) const { return intern("pc[" + label + "]"); }

std::string VariableRegistry::name(const Variable& v) const { return names.at(v._id); }

[[nodiscard]]
bool VariableRegistry::is_type(const Variable& v) const {
    return name(v).ends_with(".type");
}

[[nodiscard]]
bool VariableRegistry::is_unsigned(const Variable& v) const {
    return name(v).ends_with(".uvalue");
}

bool VariableRegistry::is_in_stack(const Variable& v) const { return name(v)[0] == 's'; }

bool VariableRegistry::printing_order(const Variable& a, const Variable& b) {
    return variable_registry.name(a) < variable_registry.name(b);
}

RegPack VariableRegistry::reg_pack(const int i) const {
    return {
        .svalue = reg(DataKind::svalues, i),
        .uvalue = reg(DataKind::uvalues, i),
        .ctx_offset = reg(DataKind::ctx_offsets, i),
        .map_fd = reg(DataKind::map_fds, i),
        .map_fd_programs = reg(DataKind::map_fd_programs, i),
        .packet_offset = reg(DataKind::packet_offsets, i),
        .shared_offset = reg(DataKind::shared_offsets, i),
        .stack_offset = reg(DataKind::stack_offsets, i),
        .shared_region_size = reg(DataKind::shared_region_sizes, i),
        .shared_access = reg(DataKind::shared_accesses, i),
        .stack_numeric_size = reg(DataKind::stack_numeric_sizes, i),
        .stack_frame_top = reg(DataKind::stack_frame_tops, i),
        .socket_offset = reg(DataKind::socket_offsets, i),
        .btf_id_offset = reg(DataKind::btf_id_offsets, i),
        .alloc_mem_offset = reg(DataKind::alloc_mem_offsets, i),
        .alloc_mem_size = reg(DataKind::alloc_mem_sizes, i),
        .func_offset = reg(DataKind::func_offsets, i),
    };
}

std::vector<Variable> VariableRegistry::get_loop_counters() const {
    std::vector<Variable> res;
    for (const std::string& name : names) {
        if (name.starts_with("pc")) {
            res.push_back(intern(name));
        }
    }
    return res;
}
} // end namespace prevail
