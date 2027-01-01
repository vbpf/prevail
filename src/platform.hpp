// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#pragma once

// This file provides a Platform Abstraction Layer where any environment
// that supports eBPF can have an ebpf_platform_t struct that the verifier
// can use to call platform-specific functions.

#include <optional>
#include <string>

#include <bpf_conformance_core/bpf_conformance.h>

#include "config.hpp"
#include "spec/function_prototypes.hpp"
#include "spec/type_descriptors.hpp"

namespace prevail {
struct Call;
struct ResolvedCall;

struct KsymBtfId {
    int32_t btf_id{};
    int16_t module{};
    constexpr bool operator==(const KsymBtfId&) const = default;
};

typedef EbpfProgramType (*ebpf_get_program_type_fn)(const std::string& section, const std::string& path);

typedef EbpfMapType (*ebpf_get_map_type_fn)(uint32_t platform_specific_type);

typedef EbpfHelperPrototype (*ebpf_get_helper_prototype_fn)(int32_t n, const EbpfProgramType& program_type);

typedef bool (*ebpf_is_helper_usable_fn)(int32_t n, const EbpfProgramType& program_type);

typedef std::optional<int32_t> (*ebpf_resolve_builtin_call_fn)(const std::string& name);
typedef std::optional<KsymBtfId> (*ebpf_resolve_ksym_btf_id_fn)(const std::string& name);
typedef std::optional<ResolvedCall> (*ebpf_get_builtin_call_fn)(int32_t id);

// `module` identifies the kernel module providing the kfunc (0 == vmlinux),
// matching `CallBtf::module`. It is passed alongside `btf_id` because BTF ids
// are not unique across modules — two modules may legitimately use the same id
// for different kfuncs.
typedef std::optional<ResolvedCall> (*ebpf_resolve_kfunc_call_fn)(int32_t btf_id, int16_t module,
                                                                  const EbpfProgramType& program_type,
                                                                  std::string* why_not);

// Parse map records and allocate map fd's.
// In the future we may want to move map fd allocation after the verifier step.
typedef void (*ebpf_parse_maps_section_fn)(std::vector<EbpfMapDescriptor>& map_descriptors, const char* data,
                                           size_t map_record_size, int map_count, const ebpf_platform_t* platform,
                                           const VerifierOptions& options);
typedef void (*ebpf_resolve_inner_map_references_fn)(std::vector<EbpfMapDescriptor>& map_descriptors);

typedef const EbpfMapDescriptor& (*ebpf_get_map_descriptor_fn)(int map_fd,
                                                               const std::vector<EbpfMapDescriptor>& descriptors);

// What the safety of a program rests on is stated by the platform, here and in the types that these functions
// return. An attribute that can be put as something a program may do is put that way and defaults to false, so
// that what a platform does not grant is refused.
//
// Some attributes cannot be put that way, since they describe a hazard or a limit that only some programs, maps or
// helpers have. Left out, they mean that there is none, and nothing reports the omission. A platform must set them
// wherever they apply:
// - EbpfProgramType: is_sleepable, return_range;
// - EbpfMapType: is_array, one_per_program;
// - EbpfMapDescriptor: program_access;
// - EbpfHelperPrototype: reallocate_packet, zero_args_mask, allowed_map_types, modifies_map. The verifier does not
//   read might_sleep and unsupported: they are there for the platform's own is_helper_usable to act on.
struct ebpf_platform_t {
    ebpf_get_program_type_fn get_program_type;
    ebpf_get_helper_prototype_fn get_helper_prototype;
    ebpf_is_helper_usable_fn is_helper_usable;
    ebpf_resolve_builtin_call_fn resolve_builtin_call;
    ebpf_resolve_ksym_btf_id_fn resolve_ksym_btf_id;
    ebpf_get_builtin_call_fn get_builtin_call;
    ebpf_resolve_kfunc_call_fn resolve_kfunc_call;

    // Size of the platform's own record in the "maps" section of an ELF file. The ELF reader does not use it:
    // the record size of a section follows from the section's symbols.
    size_t map_record_size;

    ebpf_parse_maps_section_fn parse_maps_section;
    ebpf_get_map_descriptor_fn get_map_descriptor;
    ebpf_get_map_type_fn get_map_type;
    ebpf_resolve_inner_map_references_fn resolve_inner_map_references;
    // The loads that a program may make through a pointer to a socket, for each kind of socket that a helper may return
    // (EBPF_RETURN_TYPE_PTR_TO_SOCK_COMMON_OR_NULL, _SOCKET_OR_NULL and _TCP_SOCKET_OR_NULL). Without a layout, none.
    // An unsigned load of 1 or 2 bytes that a layout admits must yield a number of that width.
    const EbpfStructDescriptor* sock_common_layout{};
    const EbpfStructDescriptor* sock_layout{};
    const EbpfStructDescriptor* tcp_sock_layout{};
    bpf_conformance_groups_t supported_conformance_groups;

    // Whether the runtime runs a load or store through the context as it is written, on memory that is laid out as
    // the context descriptor says. A program type without a layout may then load from anywhere within its context,
    // and store there if it is ctx_writable. One with a layout is held to it all the same.
    //
    // A runtime that does not, such as Linux, replaces each load and store by an access to whatever backs the field
    // at the instruction's offset. It does so once per instruction, and sees only the offset in the instruction. So
    // unless this is set, the checker requires that
    // - the access is one that a field of EbpfProgramType::ctx_layout admits; without a layout, none is;
    // - the base register holds the context at offset zero, since the runtime does not see its offset;
    // - a base that is the context in one reachable state is the context in all of them, and likewise for each kind
    //   of socket, whose accesses are replaced the same way;
    // - an atomic instruction does not target the context, since only plain loads and stores are replaced.
    bool runs_ctx_access_as_written{};

    bool supports_group(const bpf_conformance_groups_t group) const {
        return (supported_conformance_groups & group) == group;
    }
};

/// Whether the context accesses of a program are replaced by the runtime (see runs_ctx_access_as_written), as they
/// must be taken to be where no platform says otherwise.
inline bool rewrites_ctx_access(const ProgramInfo& info) {
    return !info.platform || !info.platform->runs_ctx_access_as_written;
}

extern const ebpf_platform_t g_ebpf_platform_linux;
} // namespace prevail
