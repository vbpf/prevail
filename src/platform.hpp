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
    const EbpfStructDescriptor* sock_common_layout;
    bpf_conformance_groups_t supported_conformance_groups;

    // Some runtimes lower context fields using only the instruction offset,
    // not the effective address. Such accesses require an unshifted base.
    // The lowering is also chosen once per instruction, so a load or store
    // whose base is the context (or a socket, which is lowered the same way)
    // in one reachable state must have that kind of base in all of them.
    // Only plain loads and stores are lowered, so an atomic must not target
    // the context at all.
    bool context_access_requires_zero_offset{};

    bool supports_group(const bpf_conformance_groups_t group) const {
        return (supported_conformance_groups & group) == group;
    }
};

extern const ebpf_platform_t g_ebpf_platform_linux;
} // namespace prevail
