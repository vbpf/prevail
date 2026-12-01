// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
/*
 * Factories for variable names.
 */

#include <array>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>

#include "arith/variable.hpp"
#include "cfg/label.hpp"
#include "crab/var_registry.hpp"

namespace prevail {

namespace {

// The layout of an id.
//
//   bits 62..63   what the id is:
//                   0  a kind of a register      index: the number of the register
//                   1  a global variable         index: its place in global_names
//                   2  a kind of a stack cell    index: the offset of the cell
//                   3  a variable known by name  the other bits: its index in VariableRegistry::names
//   bits 24..55   the index
//   bits  8..23   the size of the cell, in bytes
//   bits  0..7    the kind
//
// The first three are descriptions, and a description has one id. They are packed so that their ids are ordered as
// the variables are (VariableRegistry::precedes): by what the variable is of, then its index, its size, its kind.
enum class Group : uint64_t { reg, global, cell, named };

constexpr int group_shift = 62;
constexpr int index_shift = 24;
constexpr int size_shift = 8;
// What fits. A register or a cell beyond these is known by name instead.
constexpr uint64_t max_index = 0xffff'ffff;
constexpr uint64_t max_size = 0xffff;
constexpr uint64_t kind_mask = 0xff;
static_assert(static_cast<uint64_t>(KIND_MAX) <= kind_mask);

constexpr uint64_t pack(const Group group, const uint64_t index, const uint64_t size = 0, const uint64_t kind = 0) {
    return static_cast<uint64_t>(group) << group_shift | index << index_shift | size << size_shift | kind;
}

constexpr uint64_t pack(const Group group, const uint64_t index, const uint64_t size, const DataKind kind) {
    return pack(group, index, size, static_cast<uint64_t>(kind));
}

constexpr Group group_of(const uint64_t id) { return static_cast<Group>(id >> group_shift); }
constexpr uint64_t index_of(const uint64_t id) { return id >> index_shift & max_index; }
constexpr uint64_t size_of(const uint64_t id) { return id >> size_shift & max_size; }
constexpr DataKind packed_kind_of(const uint64_t id) { return static_cast<DataKind>(id & kind_mask); }

// The variables that describe neither a register nor a stack cell, in their order.
constexpr std::array<std::string_view, 3> global_names{"meta_offset", "packet_size", "data_meta_offset"};
constexpr uint64_t meta_offset_id = pack(Group::global, 0);
constexpr uint64_t packet_size_id = pack(Group::global, 1);
constexpr uint64_t data_meta_offset_id = pack(Group::global, 2);

std::optional<DataKind> kind_named(const std::string_view text) {
    for (int kind = static_cast<int>(KIND_MIN); kind <= static_cast<int>(KIND_MAX); kind++) {
        if (name_of(static_cast<DataKind>(kind)) == text) {
            return static_cast<DataKind>(kind);
        }
    }
    return {};
}

std::string reg_name(const DataKind kind, const std::string& reg) { return "r" + reg + "." + name_of(kind); }

std::string cell_name(const DataKind kind, const Number& o, const Number& size) {
    std::stringstream os;
    os << "s" << "[" << o;
    if (size != 1) {
        os << "..." << o + size - 1;
    }
    os << "]." << name_of(kind);
    return os.str();
}

} // namespace

Variable VariableRegistry::intern(const std::string& name) const {
    static_assert(Variable::named == pack(Group::named, 0));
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
    return Variable(Variable::named | it->second);
}

VariableRegistry::VariableRegistry() = default;

VariableRegistry& get_variable_registry() {
    // Use function-local thread_local to defer construction until first use,
    // avoiding TLS dynamic-init callbacks that can race with CRT startup
    // (e.g. ASan threads created before CRT debug locks are initialized).
    thread_local VariableRegistry instance;
    return instance;
}

std::ostream& operator<<(std::ostream& o, const Variable& v) { return o << get_variable_registry().name(v); }

std::ostream& operator<<(std::ostream& o, const DataKind& s) { return o << name_of(s); }

bool VariableRegistry::precedes(const Variable& a, const Variable& b) const {
    if (a.is_named() && b.is_named()) {
        // The indices say which name the thread met first. The names do not.
        return a != b && names.at(a._id & ~Variable::named) < names.at(b._id & ~Variable::named);
    }
    // Two descriptions, ordered as their ids; or one of each, and a name comes after every description.
    return a._id < b._id;
}

bool Variable::named_precedes(const Variable a, const Variable b) { return get_variable_registry().precedes(a, b); }

Variable VariableRegistry::reg(const DataKind kind, const int i) const {
    if (i >= 0) {
        return Variable(pack(Group::reg, gsl::narrow<uint64_t>(i), 0, kind));
    }
    return intern(reg_name(kind, std::to_string(i)));
}

Variable VariableRegistry::type_reg(const int i) const { return reg(DataKind::types, i); }

Variable VariableRegistry::stack_frame_var(const DataKind kind, const int i, const std::string& prefix) const {
    return intern(prefix + STACK_FRAME_DELIMITER + reg_name(kind, std::to_string(i)));
}

Variable VariableRegistry::cell_var(const DataKind array, const Number& offset, const Number& size) const {
    const uint64_t o = offset.cast_to<uint64_t>();
    if (o <= max_index && size >= 1 && size <= max_size) {
        return Variable(pack(Group::cell, o, size.cast_to<uint64_t>(), array));
    }
    return intern(cell_name(array, o, size));
}

// Given a type variable, get the associated variable of a given kind.
Variable VariableRegistry::kind_var(const DataKind kind, const Variable type_variable) const {
    switch (group_of(type_variable._id)) {
    case Group::reg:
    case Group::cell: return Variable((type_variable._id & ~kind_mask) | static_cast<uint64_t>(kind));
    case Group::global:
    case Group::named: break;
    }
    // A variable known by name is of something that does not fit in an id, and so are its other kinds.
    const std::string name = VariableRegistry::name(type_variable);
    const auto dot_pos = name.rfind('.');
    if (dot_pos == std::string::npos) {
        CRAB_ERROR("Variable name '", name, "' does not contain a dot");
    }
    return intern(name.substr(0, dot_pos + 1) + name_of(kind));
}

Variable VariableRegistry::meta_offset() const { return Variable(meta_offset_id); }
Variable VariableRegistry::data_meta_offset() const { return Variable(data_meta_offset_id); }
Variable VariableRegistry::packet_size() const { return Variable(packet_size_id); }

Variable VariableRegistry::loop_counter(const std::string& label) const { return intern("pc[" + label + "]"); }

std::string VariableRegistry::name(const Variable& v) const {
    switch (group_of(v._id)) {
    case Group::reg: return reg_name(packed_kind_of(v._id), std::to_string(index_of(v._id)));
    case Group::global: return std::string{global_names.at(index_of(v._id))};
    case Group::cell: return cell_name(packed_kind_of(v._id), index_of(v._id), size_of(v._id));
    case Group::named: break;
    }
    return names.at(v._id & ~Variable::named);
}

std::optional<DataKind> VariableRegistry::kind_of(const Variable& v) const {
    switch (group_of(v._id)) {
    case Group::reg:
    case Group::cell: return packed_kind_of(v._id);
    case Group::global: return {};
    case Group::named: break;
    }
    const std::string_view name = names.at(v._id & ~Variable::named);
    const size_t dot_pos = name.rfind('.');
    if (dot_pos == std::string_view::npos) {
        return {};
    }
    return kind_named(name.substr(dot_pos + 1));
}

bool VariableRegistry::is_min_only(const Variable& v) const {
    const auto kind = kind_of(v);
    return kind == DataKind::stack_numeric_sizes || kind == DataKind::shared_region_sizes || v._id == packet_size_id;
}

bool VariableRegistry::is_shared_access(const Variable& v) const { return kind_of(v) == DataKind::shared_accesses; }

[[nodiscard]]
bool VariableRegistry::is_type(const Variable& v) const {
    return kind_of(v) == DataKind::types;
}

[[nodiscard]]
bool VariableRegistry::is_unsigned(const Variable& v) const {
    return kind_of(v) == DataKind::uvalues;
}

bool VariableRegistry::is_in_stack(const Variable& v) const {
    // A cell that does not fit in an id is known by its name, which says that it is one.
    return group_of(v._id) == Group::cell || (v.is_named() && names.at(v._id & ~Variable::named).starts_with('s'));
}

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
