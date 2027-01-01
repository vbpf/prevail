// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <compare>
#include <string>
#include <unordered_map>
#include <vector>

#include <gsl/narrow>

#include "arith/variable.hpp"
#include "crab/location.hpp"
#include "crab/type_encoding.hpp"

namespace prevail {

/// The variables that describe one register: every field is `Location{reg}[kind]` for the corresponding DataKind.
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
    // The stack_offset of the top of the call frame that a T_STACK register points into: the value r10 has
    // in the function that owns the frame. A stack pointer belongs to the frame of the r10 it was derived
    // from, wherever arithmetic has moved its stack_offset since.
    Variable stack_frame_top;
    Variable sock_common_offset;
    Variable sock_offset;
    Variable tcp_sock_offset;
    Variable btf_id_offset;
    Variable alloc_mem_offset;
    Variable alloc_mem_size;
    Variable func_offset; // The label of the function a T_FUNC register points to.
};

RegPack reg_pack(const Location& location);
inline RegPack reg_pack(const int i) { return reg_pack(Reg{gsl::narrow<uint8_t>(i)}); }

/// EXPERIMENTAL: Variables where only the lower bound is semantically meaningful.
/// The numeric domain drops constant upper bounds on them. Relations between them are kept, so the transfer
/// functions must record only relations that are true of the quantity itself; for stack_numeric_size see
/// EbpfDomain::move_pointer.
[[nodiscard]]
bool is_min_only(Variable v);

[[nodiscard]]
bool is_unsigned(Variable v);

/// Whether `v` is the shared_access of a location, which invariants show only where it is not read-write.
[[nodiscard]]
bool is_shared_access(Variable v);

// Variables are represented throughout the domains as compact ids rather than as structured keys. A field of a
// location is packed into its id (see Location). What remains is what the analyzed program names: the registry
// numbers the call sites whose callers have registers saved, and the loop heads that have a counter.
//
// The result of an analysis must be a function of the program and the options alone. A thread's registry outlives its
// analyses, so nothing an analysis can see of a variable or a location may depend on what the registry met before. The
// numbers are in order of first use, which is history. So they are used for identity only, and call sites and loop
// heads are ordered by name. See `compare` for the order, and for how an order by number would reach results.
//
// The registry is stored thread-locally, so interning has no concurrency concerns on the current design. Sharing a
// registry across threads would require synchronization on the tables.
//
// Names are never removed, so the registry grows for the life of its thread, over every analysis the thread runs:
// by one name for each inlined call site and for each loop head.
class VariableRegistry final {
    /// Numbers names in order of first use. Looking a name up must not scan the earlier ones, whose number the
    /// analyzed programs choose.
    class NameTable final {
        std::vector<std::string> names;
        // The inverse of `names`: ids.at(names[i]) == i for every i.
        std::unordered_map<std::string, uint64_t> ids;

      public:
        uint64_t intern(const std::string& name);
        [[nodiscard]]
        const std::string& at(const uint64_t id) const {
            return names.at(id);
        }
    };

    mutable NameTable call_sites;
    mutable NameTable loop_heads;

    // The quantities that belong to the program as a whole and not to a location.
    enum Quantity : uint64_t { META_OFFSET, PACKET_SIZE, DATA_META_OFFSET };
    static Variable quantity(Location::Space space, uint64_t which);

  public:
    VariableRegistry() = default;

    // Copying would fork the name tables: two registries could then assign
    // different ids to the same name (or the same id to different names),
    // and since `Variable` is a bare id with no back-pointer, a Variable
    // from one registry would silently misinterpret against the other.
    // Move is fine — it transfers identity rather than duplicating it.
    VariableRegistry(const VariableRegistry&) = delete;
    VariableRegistry& operator=(const VariableRegistry&) = delete;
    VariableRegistry(VariableRegistry&&) = default;
    VariableRegistry& operator=(VariableRegistry&&) = default;

    [[nodiscard]]
    std::string name(Variable v) const;
    [[nodiscard]]
    std::string name(const Location& location) const;

    /// Where the call at `call_site` keeps register `reg` of its caller.
    [[nodiscard]]
    Location saved_reg(const std::string& call_site, const Reg& reg) const;

    [[nodiscard]]
    Variable meta_offset() const;
    /// The packet offset held by the context's data_meta field. It is at least meta_offset, the lowest
    /// accessible offset, but need not equal it.
    [[nodiscard]]
    Variable data_meta_offset() const;
    [[nodiscard]]
    Variable packet_size() const;
    [[nodiscard]]
    Variable loop_counter(const std::string& label) const;

    /// The order of locations (`Location::operator<=>`): a strict total order that is a function of what the two
    /// locations name, and of nothing a registry has met before.
    ///
    /// Ordered containers decide the order in which the domains visit variables, and that order reaches results.
    /// It numbers the vertices of a zone join; the numbering breaks ties between equally short paths when the
    /// join closes its operands; the ties decide which of several equivalent sets of difference constraints the
    /// state keeps; and widening keeps a constraint only if it is written down in both operands. An order by the
    /// numbers of the names would let the programs a thread analysed earlier choose all that for the next one.
    ///
    /// The order: registers, by number; stack cells, by offset and then size; then saved registers, by the name of
    /// their call site and then the number of the register.
    [[nodiscard]]
    std::strong_ordering compare(const Location& a, const Location& b) const;

    /// The order of variables (`Variable::operator<`), in the same way: the fields of registers; the quantities of the
    /// program (meta_offset, packet_size, data_meta_offset); the fields of stack cells; those of saved registers; and
    /// the loop counters, by the name of the loop head. The fields of one location are ordered by kind.
    [[nodiscard]]
    bool precedes(Variable a, Variable b) const;

    static bool printing_order(const Variable& a, const Variable& b);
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
