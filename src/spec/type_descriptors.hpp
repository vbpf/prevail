// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <numeric>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "crab/cow.hpp"
#include "spec/ebpf_base.h"
#include "spec/vm_isa.hpp"

namespace prevail {
enum class EbpfMapValueType { ANY, MAP, PROGRAM };

/// What a program, as opposed to user space, may do with the memory of a map's values. The values are those of the
/// shared_access variable of a register that points into such memory: reading needs shared_access <= 0 and writing
/// needs shared_access >= 0, so a register that may point into maps of different access may do only what all of
/// them allow.
enum class EbpfMapAccess : int { read_only = -1, read_write = 0, write_only = 1 };

struct EbpfMapType {
    uint32_t platform_specific_type{}; // EbpfMapDescriptor.type value.
    std::string name;                  // For ease of display, not used by the verifier.
    bool is_array{};                   // True if key is integer in range [0,max_entries-1].
    EbpfMapValueType value_type{};     // The type of items stored in the map.
    bool usable_in_sleepable{};        // True if a sleepable program may use maps of this type.
    // True if a program may reference at most one map of this type: the runtime binds the program to one
    // such map, and a helper given any map of the type reaches the bound one.
    bool one_per_program{};
};

/// EbpfMapDescriptor::inner_map_fd of a map whose definition names no inner map.
constexpr int NO_INNER_MAP_FD = -1;

struct EbpfMapDescriptor {
    int original_fd;
    uint32_t type; // Platform-specific type value in ELF file.
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    int inner_map_fd;
    std::string name;                  // Map name from ELF (empty if not available).
    bool is_inner_map_template{false}; // True if this descriptor is referenced as an inner map template.
    EbpfMapAccess program_access{EbpfMapAccess::read_write}; // E.g., BPF_F_RDONLY_PROG, or the map behind .rodata.
};

/// @brief Distinct mock fds for maps of the given platform-specific types, starting at @p first_fd.
///
/// Maps are numbered by type, with declaration order breaking ties. A register that may hold one of several
/// maps holds an interval of fds, and map checks consider every fd in that interval, so numbering maps of one
/// type adjacently keeps an interval spanning compatible maps free of unrelated ones.
inline std::vector<int> mock_map_fds_by_type(const std::vector<uint32_t>& types, const int first_fd) {
    std::vector<size_t> order(types.size());
    std::iota(order.begin(), order.end(), size_t{0});
    std::ranges::stable_sort(order, {}, [&](const size_t i) { return types[i]; });
    std::vector<int> fds(types.size());
    int fd = first_fd;
    for (const size_t i : order) {
        fds[i] = fd++;
    }
    return fds;
}

struct EbpfStructDescriptor;
/// Inclusive range of values that a program may return.
struct EbpfReturnRange {
    int32_t min{};
    int32_t max{};
};

struct EbpfProgramType {
    // Identifies the program type to the platform, which may go by it to tell what a program may call (Linux does,
    // for helpers and kfuncs). The verifier itself does not read it.
    std::string name{};
    const ebpf_ctx_descriptor_t* ctx_descriptor{};
    uint64_t platform_specific_data{}; // E.g., integer program type.
    std::vector<std::string> section_prefixes{};
    bool is_privileged{};
    bool is_sleepable{};
    // The program may store through the context pointer. Not so where the context is live kernel
    // state (e.g. the pt_regs of a probed function) rather than a scratch structure.
    bool ctx_writable{};
    // LD_ABS/LD_IND may be used: they read through R6 as the platform's packet buffer object (an sk_buff on Linux),
    // so the context must be one.
    bool legacy_packet_access{};
    // Direct packet access may write the packet. It may always read it.
    bool packet_writable{};
    // The fields of the context and the accesses each one admits, for a runtime that does not run a context
    // access as written but rewrites it by the field it names (see runs_ctx_access_as_written in
    // ebpf_platform_t). A load or store through the context must then be an access that one field admits.
    // Null when the context is plain memory: any access within ctx_descriptor->size is allowed. That is for a
    // platform that runs context accesses as written. On one that rewrites them, a program type without a
    // layout says nothing about what an access to its context does, and none is admitted.
    const EbpfStructDescriptor* ctx_layout{};
    // The values the runtime gives a meaning to when a program of this type returns: r0 must be provably in
    // this range at the program's exit. The runtime acts on the value as returned (a netfilter verdict, for
    // instance, carries an errno in its upper bits), so a value outside the range is not a harmless "unknown
    // verdict". Unset means any number may be returned.
    std::optional<EbpfReturnRange> return_range{};
};

enum class EbpfStructFieldPermission { read_only, read_write };

/// A field of a structure that the runtime exposes field by field, and the accesses it admits.
/// A load: with allow_narrow_access, any load of a power-of-two width up to max_access_width that lies within
/// the field. Without it, only a load of exactly max_access_width at the start of the field.
/// A store, where the permission is read_write: the same, by allow_narrow_store.
/// Every access must also be aligned to its own width (is_valid_struct_access).
/// Fields may overlap: an access is valid if any one field admits it.
/// A structure may have bytes that no field covers: they admit no access.
struct EbpfStructFieldDescriptor {
    int offset{};
    int span{};
    // Default read_only so a descriptor that omits an explicit permission fails
    // closed (rejects writes); writable fields must opt in with read_write.
    EbpfStructFieldPermission permission{EbpfStructFieldPermission::read_only};
    int max_access_width{};
    bool allow_narrow_access{};
    // Whether a store may be narrow as a load may. A runtime that narrows a load by loading the whole field
    // and masking has no such form for a store, so narrow loads do not imply narrow stores: it is opt-in.
    bool allow_narrow_store{};
    // Further loads that are admitted at the start of the field only: the set of their widths, each a power
    // of two, as their sum.
    int extra_read_widths_at_start{};
    // No load of the field may sign-extend its result. For a field whose load the runtime runs as a load of
    // something wider than the field (a pointer): the extension would be applied to that, not to the field.
    bool no_sign_extension{};
    // The field is an array of this many elements, `span` bytes each, of which `offset` is the first.
    // Each element admits the accesses described above.
    int count{1};
};

/// A field that admits only an access of its whole width.
constexpr EbpfStructFieldDescriptor
exact_field(const int offset, const int width,
            const EbpfStructFieldPermission permission = EbpfStructFieldPermission::read_only) {
    return {.offset = offset, .span = width, .permission = permission, .max_access_width = width};
}

/// A field whose load the runtime runs as the load of a pointer, which may be wider than the field: it admits
/// only a load of its whole width that does not sign-extend, and no store.
constexpr EbpfStructFieldDescriptor pointer_field(const int offset, const int width) {
    return {.offset = offset, .span = width, .max_access_width = width, .no_sign_extension = true};
}

/// A field that admits any aligned load of a power-of-two width within it, and a store of its whole width only.
constexpr EbpfStructFieldDescriptor
narrow_field(const int offset, const int width,
             const EbpfStructFieldPermission permission = EbpfStructFieldPermission::read_only) {
    return {.offset = offset,
            .span = width,
            .permission = permission,
            .max_access_width = width,
            .allow_narrow_access = true};
}

/// A field that admits a load of its whole width or of a narrower power-of-two width at its start, and no
/// load elsewhere within it. A store must be of its whole width.
constexpr EbpfStructFieldDescriptor
narrow_at_start_field(const int offset, const int width,
                      const EbpfStructFieldPermission permission = EbpfStructFieldPermission::read_only) {
    return {.offset = offset,
            .span = width,
            .permission = permission,
            .max_access_width = width,
            .extra_read_widths_at_start = width - 1};
}

/// `span` bytes that are accessed as the memory they are: any aligned load or store of a power-of-two width
/// up to `max_width` that lies within them.
constexpr EbpfStructFieldDescriptor
memory_field(const int offset, const int span, const int max_width,
             const EbpfStructFieldPermission permission = EbpfStructFieldPermission::read_only) {
    return {.offset = offset,
            .span = span,
            .permission = permission,
            .max_access_width = max_width,
            .allow_narrow_access = true,
            .allow_narrow_store = true};
}

/// `count` consecutive copies of `element`, which describes the first.
constexpr EbpfStructFieldDescriptor array_of(EbpfStructFieldDescriptor element, const int count) {
    element.count = count;
    return element;
}

struct EbpfStructDescriptor {
    int size{};
    const EbpfStructFieldDescriptor* fields{};
    size_t field_count{};
};

/// The descriptor of a structure of `size` bytes with the given fields, which must outlive it.
template <size_t N>
constexpr EbpfStructDescriptor struct_layout(const int size, const std::array<EbpfStructFieldDescriptor, N>& fields) {
    return {.size = size, .fields = fields.data(), .field_count = N};
}

/// The bytes of a structure from `begin` up to, not including, `end`.
struct EbpfFieldRange {
    int begin{};
    int end{};
};

/// One structure as a particular user sees it: `fields` without those that lie within a range of `hidden`,
/// and with those that start at an offset of `writable` made read_write.
///
/// A table of fields states once how each field is accessed where it is accessible at all. Who may access
/// which field, and who may store to it, differs between the users of one structure (the program types
/// that share a context struct), and is stated here, by naming the fields.
///
/// A range of `hidden` that cuts through a field, or names none, and an offset of `writable` at which no
/// visible field starts, are mistakes in the table: they make the call not a constant expression, so a
/// table built at compile time does not compile.
template <size_t N>
constexpr std::array<EbpfStructFieldDescriptor, N> select_fields(std::array<EbpfStructFieldDescriptor, N> fields,
                                                                 const std::initializer_list<EbpfFieldRange> hidden,
                                                                 const std::initializer_list<int> writable = {}) {
    for (const EbpfFieldRange& range : hidden) {
        bool found = false;
        for (EbpfStructFieldDescriptor& field : fields) {
            const int field_end = field.offset + field.span * field.count;
            if (field.span <= 0 || field_end <= range.begin || field.offset >= range.end) {
                continue;
            }
            if (field.offset < range.begin || field_end > range.end) {
                throw std::invalid_argument("hidden range cuts through a field");
            }
            // A field without a span is absent: it admits no access.
            field.span = 0;
            found = true;
        }
        if (!found) {
            throw std::invalid_argument("hidden range names no field");
        }
    }
    for (const int offset : writable) {
        bool found = false;
        for (EbpfStructFieldDescriptor& field : fields) {
            if (field.span > 0 && field.offset == offset) {
                field.permission = EbpfStructFieldPermission::read_write;
                found = true;
            }
        }
        if (!found) {
            throw std::invalid_argument("no visible field starts at a writable offset");
        }
    }
    return fields;
}

/// The fields of `first` followed by those of `second`.
template <size_t N, size_t M>
constexpr std::array<EbpfStructFieldDescriptor, N + M>
join_fields(const std::array<EbpfStructFieldDescriptor, N>& first,
            const std::array<EbpfStructFieldDescriptor, M>& second) {
    std::array<EbpfStructFieldDescriptor, N + M> result{};
    for (size_t i = 0; i < N; ++i) {
        result[i] = first[i];
    }
    for (size_t i = 0; i < M; ++i) {
        result[N + i] = second[i];
    }
    return result;
}

struct btf_line_info_t {
    std::string file_name{};
    std::string source_line{};
    uint32_t line_number{};
    uint32_t column_number{};
};

// Per-program environment: a pointer to the immutable platform plus loader-derived facts
// for one program. Stable after ELF load. CFG-derived facts (e.g. callback metadata) live
// on `Program`, not here.
struct ProgramInfo {
    // --- Platform reference (non-owning; immutable across programs) ---
    const struct ebpf_platform_t* platform{};

    // --- Loader outputs (populated during ELF parse; stable thereafter) ---
    // One table per ELF object, shared by all of its programs rather than copied into each.
    Cow<std::vector<EbpfMapDescriptor>> map_descriptors = Cow<std::vector<EbpfMapDescriptor>>::make();
    EbpfProgramType type{};
    std::map<size_t, btf_line_info_t> line_info{};
    // Instruction indices rewritten from builtin-call relocations.
    std::set<size_t> builtin_call_offsets{};
    // Instruction indices of the lddw instructions that load the address of an extern symbol the loader cannot
    // resolve: whatever immediate they hold, the loader that resolves the symbol writes its address there, so
    // their destination holds an unknown number.
    std::set<size_t> extern_address_offsets{};
    // Instruction indices of the lddw instructions that load the address of a function, by a relocation against
    // code. The loader does not resolve which function: their destination holds a function pointer that is not
    // null and whose target is unknown.
    std::set<size_t> func_address_offsets{};
};

struct RawProgram {
    std::string filename{};
    std::string section_name{};
    uint32_t insn_off{}; // Byte offset in section of first instruction in this program.
    std::string function_name{};
    std::vector<EbpfInst> prog{};
    ProgramInfo info{};
    size_t core_relocation_count{}; // Number of CO-RE relocation records applied to this program.
};

void print_map_descriptors(const std::vector<EbpfMapDescriptor>& descriptors, std::ostream& o);

std::ostream& operator<<(std::ostream& os, const btf_line_info_t& line_info);

} // namespace prevail
