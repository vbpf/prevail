// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

#pragma once

#include <bitset>
#include <initializer_list>
#include <optional>
#include <string>
#include <vector>

namespace prevail {

// The fields that describe a value, beside its type. Which of them have a meaning depends on the type: see
// type_to_kinds.
enum class DataKind {
    svalues,
    uvalues,
    ctx_offsets,
    map_fds,
    map_fd_programs,
    packet_offsets,
    shared_offsets,
    stack_offsets,
    shared_region_sizes,
    shared_accesses,
    stack_numeric_sizes,
    stack_frame_tops,
    sock_common_offsets,
    sock_offsets,
    tcp_sock_offsets,
    btf_id_offsets,
    alloc_mem_offsets,
    alloc_mem_sizes,
    func_offsets,
};
constexpr auto KIND_MIN = DataKind::svalues;
constexpr auto KIND_MAX = DataKind::func_offsets;

std::string name_of(DataKind kind);
DataKind regkind(const std::string& s);
std::vector<DataKind> iterate_kinds(DataKind lb = KIND_MIN, DataKind ub = KIND_MAX);
std::ostream& operator<<(std::ostream& o, const DataKind& s);

enum class TypeEncoding {
    T_UNINIT = 0,
    T_MAP_PROGRAMS = 1,
    T_MAP = 2,
    T_NUM = 3,
    T_CTX = 4,
    T_PACKET = 5,
    T_STACK = 6,
    T_SHARED = 7,
    // A pointer to a socket, by the structure that the program sees behind it, as in Linux:
    T_SOCK_COMMON = 8, // PTR_TO_SOCK_COMMON: a bpf_sock of which only the fields that every socket has can be loaded
    T_SOCK = 9,        // PTR_TO_SOCKET: a bpf_sock
    T_TCP_SOCK = 10,   // PTR_TO_TCP_SOCK: a bpf_tcp_sock
    T_BTF_ID = 11,
    T_ALLOC_MEM = 12,
    T_FUNC = 13,
};
using enum TypeEncoding;
constexpr size_t NUM_TYPE_ENCODINGS = 14;

std::string typeset_to_string(const std::vector<TypeEncoding>& items);

std::ostream& operator<<(std::ostream& os, TypeEncoding s);
TypeEncoding string_to_type_encoding(const std::string& s);

// ============================================================================
// TypeSet — compact bitset over TypeEncoding values
// ============================================================================

/// Map a TypeEncoding to its bit position.
constexpr unsigned type_to_bit(const TypeEncoding te) { return static_cast<unsigned>(te); }

/// A compact bitset over the TypeEncoding values, backed by std::bitset.
/// Join = OR, Meet = AND, subsumption = subset.
class TypeSet {
    std::bitset<NUM_TYPE_ENCODINGS> bits_;

    explicit TypeSet(const std::bitset<NUM_TYPE_ENCODINGS> bits) : bits_{bits} {}

  public:
    TypeSet() = default;

    /// Build a TypeSet from one or more TypeEncoding values.
    /// Supports brace initialization: TypeSet{T_MAP, T_CTX}
    TypeSet(const std::initializer_list<TypeEncoding> types) {
        for (const auto te : types) {
            bits_.set(type_to_bit(te));
        }
    }

    /// The full set: every type.
    static TypeSet all() {
        TypeSet result;
        result.bits_.set();
        return result;
    }

    // Lattice operations
    TypeSet operator|(const TypeSet o) const { return TypeSet{bits_ | o.bits_}; }
    TypeSet operator&(const TypeSet o) const { return TypeSet{bits_ & o.bits_}; }
    TypeSet operator~() const { return TypeSet{~bits_}; }
    TypeSet& operator|=(const TypeSet o) {
        bits_ |= o.bits_;
        return *this;
    }

    bool operator==(const TypeSet o) const { return bits_ == o.bits_; }
    bool operator!=(const TypeSet o) const { return bits_ != o.bits_; }

    /// Whether this set is empty.
    [[nodiscard]]
    bool is_empty() const {
        return bits_.none();
    }

    /// Whether this set contains exactly one type.
    [[nodiscard]]
    bool is_singleton() const {
        return bits_.count() == 1;
    }

    /// Number of types in the set.
    [[nodiscard]]
    int count() const {
        return static_cast<int>(bits_.count());
    }

    /// Whether this set contains a given type.
    [[nodiscard]]
    bool contains(const TypeEncoding te) const {
        return bits_.test(type_to_bit(te));
    }

    /// Whether self is a subset of other.
    [[nodiscard]]
    bool is_subset_of(const TypeSet other) const {
        return (bits_ & other.bits_) == bits_;
    }

    /// Remove a single type from the set.
    [[nodiscard]]
    TypeSet remove(const TypeEncoding te) const {
        auto copy = bits_;
        copy.reset(type_to_bit(te));
        return TypeSet{copy};
    }

    /// Get the singleton type, if exactly one element.
    [[nodiscard]]
    std::optional<TypeEncoding> as_singleton() const;

    /// Iterate over all types in this set, in encoding order.
    [[nodiscard]]
    std::vector<TypeEncoding> to_vector() const;

    /// Format as string: singleton -> "typename", multi -> "{t1, t2, ...}".
    [[nodiscard]]
    std::string to_string() const;
};

// Named type sets for common semantic groups.
extern const TypeSet TS_NUM;
extern const TypeSet TS_MAP;
extern const TypeSet TS_POINTER;
extern const TypeSet TS_SINGLETON_PTR;
extern const TypeSet TS_MEM;
extern const TypeSet TS_DEREFERENCEABLE;
extern const TypeSet TS_SOCKET;
extern const TypeSet TS_BTF_ID;
extern const TypeSet TS_ALLOC_MEM;

// ============================================================================
// TypeGroup
// ============================================================================

enum class TypeGroup {
    number,
    map_fd,
    ctx,             ///< pointer to the special memory region named 'ctx'
    ctx_or_num,      ///< reg == T_NUM || reg == T_CTX
    packet,          ///< pointer to the packet
    stack,           ///< pointer to the stack
    stack_or_num,    ///< pointer to the stack or a null
    shared,          ///< pointer to shared memory
    map_fd_programs, ///< reg == T_MAP_PROGRAMS
    mem,             ///< shared | stack | packet
    mem_or_num,      ///< mem | number
    stack_or_shared, ///< shared | stack: mem that stays valid when the packet is reallocated
    stack_or_shared_or_num,
    dereferenceable, ///< types whose direct load/store access is modeled
    plain_mem,       ///< mem | alloc_mem: dereferenceable memory that no runtime lowers (unlike ctx)
    pointer,         ///< region pointers with modeled arithmetic (ctx | packet | stack | shared)
    ptr_or_num,      ///< pointer | number
    stack_or_packet, ///< stack | packet
    singleton_ptr,   ///< ctx | packet | stack: uniquely identifiable regions. Unrelated to TypeSet::is_singleton.
    socket,          ///< pointer to a socket of any kind: sock_common | sock | tcp_sock
    btf_id,          ///< pointer to a BTF-typed kernel object
    alloc_mem,       ///< pointer to helper-allocated memory
    func,            ///< pointer to a BPF function (callback)
};

/// Convert a TypeGroup to its corresponding TypeSet.
TypeSet to_typeset(TypeGroup group);

/// Whether the group has one name, as opposed to a list of types for a name.
bool has_single_name(TypeGroup t);
std::ostream& operator<<(std::ostream& os, TypeGroup ts);
} // namespace prevail
