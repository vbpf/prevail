// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "arith/num_big.hpp"
#include "arith/variable.hpp"
#include "crab/type_encoding.hpp"

namespace prevail {

/// The fan of variables that describe one register: every field is
/// `VariableRegistry::reg(kind, i)` for the corresponding DataKind.
/// Produced by `VariableRegistry::reg_pack(i)`.
struct RegPack {
    Variable svalue; // int64_t value.
    Variable uvalue; // uint64_t value.
    Variable ctx_offset;
    Variable map_fd;
    Variable map_fd_programs;
    Variable packet_offset;
    Variable shared_offset;
    Variable stack_offset;
    Variable shared_region_size;
    Variable shared_access; // What the program may do with the region, as an EbpfMapAccess value.
    Variable stack_numeric_size;
    Variable socket_offset;
    Variable btf_id_offset;
    Variable alloc_mem_offset;
    Variable alloc_mem_size;
    Variable func_offset; // The label of the function a T_FUNC register points to.
};

// Variables are represented throughout the domains as compact ids rather than as structured eBPF variable keys.
// The registry owns the mapping between canonical variable descriptions and ids, and provides the eBPF-specific
// constructors/classifiers for those descriptions.
//
// The result of an analysis must be a function of the program and the options alone. A thread's registry outlives
// its analyses, so nothing an analysis can see of a variable may depend on what the registry met before. Hence:
//
//   - The id of a kind of a register, of a kind of a stack cell, and of a global variable is its description,
//     packed (var_registry.cpp has the layout). No state is involved: the id is the same in every registry.
//   - A variable that does not fit (a register saved for a call frame, a loop counter) is known by name, and its
//     id is the index of the name in `names`, in order of first use. That order is history, so the index is used
//     for identity only; such variables are ordered by name.
//
// See `precedes` for the order of variables and for how an order by index would reach results.
//
// The registry is stored thread-locally, so `intern`'s append path has no
// concurrency concerns on the current design. Sharing a registry across
// threads would require synchronization on `names` and `ids`.
//
// Names are never removed, so the registry grows for the life of its thread, over every analysis the thread runs.
// The analyzed program decides how many names there are: a set per inlined call site and one per loop.
class VariableRegistry final {
    /// The variable known by `name`, which must not be the name of a variable whose description fits in an id.
    Variable intern(const std::string& name) const;
    // The names of the variables known by name, in order of first use.
    mutable std::vector<std::string> names;
    // The inverse of `names`: ids.at(names[i]) == i for every i. Looking a name up must not scan `names`, whose
    // length the analyzed programs choose.
    mutable std::unordered_map<std::string, uint64_t> ids;

    /// The kind of `v`, if it is a kind of a register (saved or not) or of a stack cell.
    [[nodiscard]]
    std::optional<DataKind> kind_of(const Variable& v) const;

  public:
    VariableRegistry();

    // Copying would fork the name cache: two registries could then assign
    // different ids to the same name (or the same id to different names),
    // and since `Variable` is a bare index with no back-pointer, a Variable
    // from one registry would silently misinterpret against the other.
    // Move is fine — it transfers identity rather than duplicating it.
    VariableRegistry(const VariableRegistry&) = delete;
    VariableRegistry& operator=(const VariableRegistry&) = delete;
    VariableRegistry(VariableRegistry&&) = default;
    VariableRegistry& operator=(VariableRegistry&&) = default;

    [[nodiscard]]
    std::string name(const Variable& v) const;

    /// The order of variables (`Variable::operator<`): a strict total order that is a function of what the two
    /// variables describe, and of nothing a registry has met before.
    ///
    /// Ordered containers decide the order in which the domains visit variables, and that order reaches results.
    /// It numbers the vertices of a zone join; the numbering breaks ties between equally short paths when the
    /// join closes its operands; the ties decide which of several equivalent sets of difference constraints the
    /// state keeps; and widening keeps a constraint only if it is written down in both operands. An order by
    /// index would let the programs a thread analysed earlier choose all that for the next one.
    ///
    /// The order: the variables of a register, by register and then kind; the global variables (meta_offset,
    /// packet_size, data_meta_offset); the variables of a stack cell, by offset, size and kind; then the variables
    /// known by name, by name.
    [[nodiscard]]
    bool precedes(const Variable& a, const Variable& b) const;

    [[nodiscard]]
    bool is_type(const Variable& v) const;

    [[nodiscard]]
    bool is_unsigned(const Variable& v) const;

    [[nodiscard]]
    bool is_in_stack(const Variable& v) const;

    Variable reg(DataKind, int) const;
    Variable type_reg(int) const;
    Variable stack_frame_var(DataKind kind, int i, const std::string& prefix) const;
    Variable cell_var(DataKind array, const Number& offset, const Number& size) const;
    Variable kind_var(DataKind kind, Variable type_variable) const;
    Variable meta_offset() const;
    /// The packet offset held by the context's data_meta field. It is at least meta_offset, the lowest
    /// accessible offset, but need not equal it.
    Variable data_meta_offset() const;
    Variable packet_size() const;

    /// EXPERIMENTAL: Variables where only the lower bound is semantically meaningful.
    /// The numeric domain drops constant upper bounds on them. Relations between them are kept, so the transfer
    /// functions must record only relations that are true of the quantity itself; for stack_numeric_size see
    /// EbpfTransformer::advance_stack_numeric_size.
    [[nodiscard]]
    bool is_min_only(const Variable& v) const;

    /// Whether `v` is a register's shared_access, which invariants show only where it is not read-write.
    [[nodiscard]]
    bool is_shared_access(const Variable& v) const;

    std::vector<Variable> get_loop_counters() const;
    Variable loop_counter(const std::string& label) const;
    static bool printing_order(const Variable& a, const Variable& b);

    /// All variables associated with register `i`. A bulk version of `reg(kind, i)`.
    [[nodiscard]]
    RegPack reg_pack(int i) const;
};

/// Returns the per-thread VariableRegistry, constructing it on first access.
/// Uses function-local thread_local so construction is deferred until first
/// call rather than running in a TLS dynamic-init callback (which can race
/// with CRT startup when extra threads are created early, e.g. by ASan).
VariableRegistry& get_variable_registry();

} // namespace prevail

// Backward-compatible alias: all existing code uses `variable_registry.method()`.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define variable_registry (::prevail::get_variable_registry())
