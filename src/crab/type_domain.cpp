// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT

// This file is eBPF-specific, not derived from CRAB.
#include <algorithm>
#include <cassert>
#include <map>
#include <optional>
#include <set>
#include <sstream>

#include "crab/dsu.hpp"
#include "crab/location.hpp"
#include "crab/location_id_map.hpp"
#include "crab/type_domain.hpp"
#include "crab/type_encoding.hpp"
#include "crab_utils/debug.hpp"

#include <ranges>

namespace prevail {

// ============================================================================
// DataKind utilities
// ============================================================================

static void operator++(DataKind& t) { t = static_cast<DataKind>(1 + static_cast<std::underlying_type_t<DataKind>>(t)); }

std::vector<DataKind> iterate_kinds(const DataKind lb, const DataKind ub) {
    if (lb > ub) {
        CRAB_ERROR("lower bound ", lb, " is greater than upper bound ", ub);
    }
    if (lb < KIND_MIN || ub > KIND_MAX) {
        CRAB_ERROR("bounds ", lb, " and ", ub, " are out of range");
    }
    std::vector<DataKind> res;
    for (DataKind i = lb; i <= ub; ++i) {
        res.push_back(i);
    }
    return res;
}

// ============================================================================
// TypeSet constants
// ============================================================================

const TypeSet TS_NUM{T_NUM};
const TypeSet TS_MAP{T_MAP};
const TypeSet TS_POINTER{T_CTX, T_PACKET, T_STACK, T_SHARED};
const TypeSet TS_SINGLETON_PTR{T_CTX, T_PACKET, T_STACK};
const TypeSet TS_MEM{T_PACKET, T_STACK, T_SHARED};
const TypeSet TS_DEREFERENCEABLE{T_CTX, T_PACKET, T_STACK, T_SHARED, T_SOCK_COMMON, T_SOCK, T_TCP_SOCK, T_ALLOC_MEM};
const TypeSet TS_SOCKET{T_SOCK_COMMON, T_SOCK, T_TCP_SOCK};
const TypeSet TS_BTF_ID{T_BTF_ID};
const TypeSet TS_ALLOC_MEM{T_ALLOC_MEM};

// ============================================================================
// TypeEncoding utilities
// ============================================================================

static constexpr auto S_UNINIT = "uninit";
static constexpr auto S_STACK = "stack";
static constexpr auto S_PACKET = "packet";
static constexpr auto S_CTX = "ctx";
static constexpr auto S_MAP_PROGRAMS = "map_fd_programs";
static constexpr auto S_MAP = "map_fd";
static constexpr auto S_NUM = "number";
static constexpr auto S_SHARED = "shared";
static constexpr auto S_SOCK_COMMON = "sock_common";
static constexpr auto S_SOCK = "sock";
static constexpr auto S_TCP_SOCK = "tcp_sock";
static constexpr auto S_BTF_ID = "btf_id";
static constexpr auto S_ALLOC_MEM = "alloc_mem";
static constexpr auto S_FUNC = "func";

std::string name_of(const DataKind kind) {
    switch (kind) {
    case DataKind::ctx_offsets: return "ctx_offset";
    case DataKind::map_fds: return "map_fd";
    case DataKind::map_fd_programs: return "map_fd_programs";
    case DataKind::packet_offsets: return "packet_offset";
    case DataKind::shared_offsets: return "shared_offset";
    case DataKind::shared_region_sizes: return "shared_region_size";
    case DataKind::shared_accesses: return "shared_access";
    case DataKind::stack_numeric_sizes: return "stack_numeric_size";
    case DataKind::stack_frame_tops: return "stack_frame_top";
    case DataKind::stack_offsets: return "stack_offset";
    case DataKind::sock_common_offsets: return "sock_common_offset";
    case DataKind::sock_offsets: return "sock_offset";
    case DataKind::tcp_sock_offsets: return "tcp_sock_offset";
    case DataKind::btf_id_offsets: return "btf_id_offset";
    case DataKind::alloc_mem_offsets: return "alloc_mem_offset";
    case DataKind::alloc_mem_sizes: return "alloc_mem_size";
    case DataKind::func_offsets: return "func_offset";
    case DataKind::svalues: return "svalue";
    case DataKind::uvalues: return "uvalue";
    }
    return {};
}

DataKind regkind(const std::string& s) {
    static const std::map<std::string, DataKind> string_to_kind{
        {"ctx_offset", DataKind::ctx_offsets},
        {"map_fd", DataKind::map_fds},
        {"map_fd_programs", DataKind::map_fd_programs},
        {"packet_offset", DataKind::packet_offsets},
        {"shared_offset", DataKind::shared_offsets},
        {"stack_offset", DataKind::stack_offsets},
        {"shared_region_size", DataKind::shared_region_sizes},
        {"shared_access", DataKind::shared_accesses},
        {"stack_numeric_size", DataKind::stack_numeric_sizes},
        {"stack_frame_top", DataKind::stack_frame_tops},
        {"sock_common_offset", DataKind::sock_common_offsets},
        {"sock_offset", DataKind::sock_offsets},
        {"tcp_sock_offset", DataKind::tcp_sock_offsets},
        {"btf_id_offset", DataKind::btf_id_offsets},
        {"alloc_mem_offset", DataKind::alloc_mem_offsets},
        {"alloc_mem_size", DataKind::alloc_mem_sizes},
        {"func_offset", DataKind::func_offsets},
        {"svalue", DataKind::svalues},
        {"uvalue", DataKind::uvalues},
    };
    if (string_to_kind.contains(s)) {
        return string_to_kind.at(s);
    }
    throw RuntimeInputError(std::string() + "Bad kind: " + s);
}

std::ostream& operator<<(std::ostream& os, const TypeEncoding s) {
    switch (s) {
    case T_SHARED: return os << S_SHARED;
    case T_STACK: return os << S_STACK;
    case T_PACKET: return os << S_PACKET;
    case T_CTX: return os << S_CTX;
    case T_NUM: return os << S_NUM;
    case T_MAP: return os << S_MAP;
    case T_MAP_PROGRAMS: return os << S_MAP_PROGRAMS;
    case T_UNINIT: return os << S_UNINIT;
    case T_SOCK_COMMON: return os << S_SOCK_COMMON;
    case T_SOCK: return os << S_SOCK;
    case T_TCP_SOCK: return os << S_TCP_SOCK;
    case T_BTF_ID: return os << S_BTF_ID;
    case T_ALLOC_MEM: return os << S_ALLOC_MEM;
    case T_FUNC: return os << S_FUNC;
    }
    CRAB_ERROR("Unsupported type encoding");
}

TypeEncoding string_to_type_encoding(const std::string& s) {
    static std::map<std::string, TypeEncoding> string_to_type{
        {S_UNINIT, T_UNINIT},
        {S_MAP_PROGRAMS, T_MAP_PROGRAMS},
        {S_MAP, T_MAP},
        {S_NUM, T_NUM},
        {S_CTX, T_CTX},
        {S_STACK, T_STACK},
        {S_PACKET, T_PACKET},
        {S_SHARED, T_SHARED},
        {S_SOCK_COMMON, T_SOCK_COMMON},
        {S_SOCK, T_SOCK},
        {S_TCP_SOCK, T_TCP_SOCK},
        {S_BTF_ID, T_BTF_ID},
        {S_ALLOC_MEM, T_ALLOC_MEM},
        {S_FUNC, T_FUNC},
    };
    if (string_to_type.contains(s)) {
        return string_to_type[s];
    }
    throw RuntimeInputError(std::string("Unsupported type name: ") + s);
}

std::string typeset_to_string(const std::vector<TypeEncoding>& items) {
    std::stringstream ss;
    ss << "{";
    for (auto it = items.begin(); it != items.end(); ++it) {
        ss << *it;
        if (std::next(it) != items.end()) {
            ss << ", ";
        }
    }
    ss << "}";
    return ss.str();
}

// ============================================================================
// TypeSet methods
// ============================================================================

std::optional<TypeEncoding> TypeSet::as_singleton() const {
    if (!is_singleton()) {
        return std::nullopt;
    }
    for (unsigned i = 0; i < NUM_TYPE_ENCODINGS; i++) {
        if (contains(static_cast<TypeEncoding>(i))) {
            return static_cast<TypeEncoding>(i);
        }
    }
    return std::nullopt; // unreachable
}

std::vector<TypeEncoding> TypeSet::to_vector() const {
    std::vector<TypeEncoding> result;
    for (unsigned i = 0; i < NUM_TYPE_ENCODINGS; i++) {
        if (contains(static_cast<TypeEncoding>(i))) {
            result.push_back(static_cast<TypeEncoding>(i));
        }
    }
    return result;
}

std::string TypeSet::to_string() const {
    const auto items = to_vector();
    if (items.size() == 1) {
        std::stringstream ss;
        ss << items[0];
        return ss.str();
    }
    return typeset_to_string(items);
}

// ============================================================================
// TypeGroup utilities
// ============================================================================

TypeSet to_typeset(const TypeGroup group) {
    switch (group) {
    case TypeGroup::number: return TypeSet{T_NUM};
    case TypeGroup::map_fd: return TypeSet{T_MAP};
    case TypeGroup::ctx: return TypeSet{T_CTX};
    case TypeGroup::packet: return TypeSet{T_PACKET};
    case TypeGroup::stack: return TypeSet{T_STACK};
    case TypeGroup::shared: return TypeSet{T_SHARED};
    case TypeGroup::map_fd_programs: return TypeSet{T_MAP_PROGRAMS};
    case TypeGroup::socket: return TS_SOCKET;
    case TypeGroup::btf_id: return TypeSet{T_BTF_ID};
    case TypeGroup::alloc_mem: return TypeSet{T_ALLOC_MEM};
    case TypeGroup::func: return TypeSet{T_FUNC};
    case TypeGroup::ctx_or_num: return TypeSet{T_NUM, T_CTX};
    case TypeGroup::stack_or_num: return TypeSet{T_NUM, T_STACK};
    case TypeGroup::mem: return TS_MEM;
    case TypeGroup::mem_or_num: return TS_MEM | TS_NUM;
    case TypeGroup::stack_or_shared: return TypeSet{T_STACK, T_SHARED};
    case TypeGroup::stack_or_shared_or_num: return TypeSet{T_NUM, T_STACK, T_SHARED};
    case TypeGroup::dereferenceable: return TS_DEREFERENCEABLE;
    case TypeGroup::plain_mem: return TS_MEM | TS_ALLOC_MEM;
    case TypeGroup::pointer: return TS_POINTER;
    case TypeGroup::ptr_or_num: return TS_POINTER | TS_NUM;
    case TypeGroup::stack_or_packet: return TypeSet{T_STACK, T_PACKET};
    case TypeGroup::singleton_ptr: return TS_SINGLETON_PTR;
    }
    CRAB_ERROR("Unsupported type group");
}

/// This is about how messages put it: `r1.type == shared`, but `r1.type in {stack, packet, shared}`. It holds of the
/// groups of one TypeEncoding, and of TypeGroup::socket: a socket is one kind of thing to the reader, although it has
/// three types. It does not say whether there is a single memory region of that type.
bool has_single_name(const TypeGroup t) {
    switch (t) {
    case TypeGroup::number:
    case TypeGroup::map_fd:
    case TypeGroup::map_fd_programs:
    case TypeGroup::ctx:
    case TypeGroup::packet:
    case TypeGroup::stack:
    case TypeGroup::shared:
    case TypeGroup::socket:
    case TypeGroup::btf_id:
    case TypeGroup::alloc_mem:
    case TypeGroup::func: return true;
    default: return false;
    }
}

std::ostream& operator<<(std::ostream& os, const TypeGroup ts) {
    using namespace prevail;
    static const std::map<TypeGroup, std::string> string_to_type{
        {TypeGroup::number, S_NUM},
        {TypeGroup::map_fd, S_MAP},
        {TypeGroup::map_fd_programs, S_MAP_PROGRAMS},
        {TypeGroup::ctx, S_CTX},
        {TypeGroup::ctx_or_num, typeset_to_string({T_NUM, T_CTX})},
        {TypeGroup::packet, S_PACKET},
        {TypeGroup::stack, S_STACK},
        {TypeGroup::stack_or_num, typeset_to_string({T_NUM, T_STACK})},
        {TypeGroup::shared, S_SHARED},
        {TypeGroup::socket, "socket"},
        {TypeGroup::btf_id, S_BTF_ID},
        {TypeGroup::alloc_mem, S_ALLOC_MEM},
        {TypeGroup::func, S_FUNC},
        {TypeGroup::mem, typeset_to_string({T_STACK, T_PACKET, T_SHARED})},
        {TypeGroup::dereferenceable, "{ctx, stack, packet, shared, socket, alloc_mem}"},
        {TypeGroup::pointer, typeset_to_string({T_CTX, T_STACK, T_PACKET, T_SHARED})},
        {TypeGroup::ptr_or_num, typeset_to_string({T_NUM, T_CTX, T_STACK, T_PACKET, T_SHARED})},
        {TypeGroup::stack_or_packet, typeset_to_string({T_STACK, T_PACKET})},
        {TypeGroup::singleton_ptr, typeset_to_string({T_CTX, T_STACK, T_PACKET})},
        {TypeGroup::mem_or_num, typeset_to_string({T_NUM, T_STACK, T_PACKET, T_SHARED})},
        {TypeGroup::stack_or_shared, typeset_to_string({T_STACK, T_SHARED})},
        {TypeGroup::stack_or_shared_or_num, typeset_to_string({T_NUM, T_STACK, T_SHARED})},
        {TypeGroup::plain_mem, typeset_to_string({T_STACK, T_PACKET, T_SHARED, T_ALLOC_MEM})},
    };
    if (string_to_type.contains(ts)) {
        return os << string_to_type.at(ts);
    }
    CRAB_ERROR("Unsupported type group");
}

// ============================================================================
// TypeDomain -- DSU-based implementation
// ============================================================================

// -- State definition --------------------------------------------------------

struct TypeDomain::State {
    DisjointSetUnion dsu;
    LocationIdMap ids;
    std::vector<TypeSet> class_types;

    State();

    // Internal helpers
    void merge_if_singleton(size_t id);
    size_t ensure_location(Location v);
    void detach(Location v);

    // Queries
    [[nodiscard]]
    TypeSet get_typeset(Location v) const;
    [[nodiscard]]
    bool same_type(Location a, Location b) const;
    [[nodiscard]]
    StringInvariant to_set() const;

    // Mutations returning false on empty TypeSet (caller sets bottom)
    bool restrict_to(Location v, TypeSet mask);
    bool assume_eq(Location v1, Location v2);

    // Mutations that never produce bottom
    void assign_copy(Location lhs, Location rhs);
    void assign_typeset(Location v, TypeSet ts);

    // Lattice
    [[nodiscard]]
    static State join(const State& a, const State& b);
    [[nodiscard]]
    std::optional<State> meet(const State& other) const;
    [[nodiscard]]
    bool is_subsumed_by(const State& other) const;
};

TypeDomain::State::State() {
    dsu = DisjointSetUnion{NUM_TYPE_ENCODINGS};
    ids = LocationIdMap{};
    class_types.resize(NUM_TYPE_ENCODINGS);
    for (const TypeEncoding te : TypeSet::all().to_vector()) {
        class_types[type_to_bit(te)] = TypeSet{te};
    }
}

// -- Special member functions ------------------------------------------------

TypeDomain::TypeDomain() : state_(std::make_unique<State>()) {}

TypeDomain::~TypeDomain() = default;

TypeDomain::TypeDomain(const TypeDomain& other)
    : state_(other.state_ ? std::make_unique<State>(*other.state_) : nullptr) {}

TypeDomain::TypeDomain(TypeDomain&& other) noexcept = default;

TypeDomain& TypeDomain::operator=(const TypeDomain& other) {
    if (this != &other) {
        state_ = other.state_ ? std::make_unique<State>(*other.state_) : nullptr;
    }
    return *this;
}

TypeDomain& TypeDomain::operator=(TypeDomain&& other) noexcept = default;

// -- State: internal helpers -------------------------------------------------

void TypeDomain::State::merge_if_singleton(const size_t id) {
    const size_t rep = dsu.find(id);
    const TypeSet ts = class_types[rep];
    if (const auto te = ts.as_singleton()) {
        const size_t sentinel = type_to_bit(*te);
        const size_t sentinel_rep = dsu.find(sentinel);
        if (rep != sentinel_rep) {
            const size_t new_rep = dsu.unite(rep, sentinel);
            class_types[new_rep] = ts;
        }
    }
}

size_t TypeDomain::State::ensure_location(const Location v) {
    if (const auto existing = ids.find_id(v)) {
        return *existing;
    }
    const size_t id = dsu.push();
    ids.insert(v, id);
    class_types.push_back(TypeSet::all());
    assert(class_types.size() == dsu.size());
    assert(ids.id_capacity() == dsu.size());
    return id;
}

void TypeDomain::State::detach(const Location v) {
    ids.orphan_location(v);
    const size_t new_id = dsu.push();
    ids.insert(v, new_id);
    class_types.push_back(TypeSet::all());
    assert(class_types.size() == dsu.size());
    assert(ids.id_capacity() == dsu.size());
}

// -- State: queries ----------------------------------------------------------

TypeSet TypeDomain::State::get_typeset(const Location v) const {
    if (const auto id = ids.find_id(v)) {
        const size_t rep = dsu.find_const(*id);
        return class_types[rep];
    }
    return TypeSet::all(); // untracked location = top
}

bool TypeDomain::State::same_type(const Location a, const Location b) const {
    const auto id_a = ids.find_id(a);
    const auto id_b = ids.find_id(b);
    if (id_a && id_b) {
        return dsu.find_const(*id_a) == dsu.find_const(*id_b);
    }
    return false;
}

StringInvariant TypeDomain::State::to_set() const {
    // Group locations by DSU representative.
    std::map<size_t, std::vector<Location>> classes;
    for (const auto& [v, id] : ids.locations()) {
        const size_t rep = dsu.find_const(id);
        classes[rep].push_back(v);
    }

    std::set<std::string> result;

    for (const auto& members : classes | std::views::values) {
        const TypeSet ts = get_typeset(members[0]);
        if (ts == TypeSet::all()) {
            continue; // top = no constraint
        }

        // Sort members for deterministic output
        std::vector<Location> sorted = members;
        std::ranges::sort(sorted, {}, type_name);

        if (const auto te = ts.as_singleton()) {
            for (const Location& m : sorted) {
                // The numbers on the stack are printed as ranges of bytes (see ArrayDomain)
                if (*te == T_NUM && m.cell_range()) {
                    continue;
                }
                result.insert(type_name(m) + "=" + ts.to_string());
            }
        } else {
            const std::string first_name = type_name(sorted[0]);
            result.insert(first_name + " in " + ts.to_string());

            for (size_t i = 1; i < sorted.size(); i++) {
                result.insert(type_name(sorted[i]) + "=" + first_name);
            }
        }
    }

    return StringInvariant{std::move(result)};
}

// -- State: mutations (return false → bottom) --------------------------------

bool TypeDomain::State::restrict_to(const Location v, const TypeSet mask) {
    const size_t id = ensure_location(v);
    const size_t rep = dsu.find(id);
    const TypeSet result = class_types[rep] & mask;
    class_types[rep] = result;
    if (result.is_empty()) {
        return false;
    }
    merge_if_singleton(id);
    return true;
}

bool TypeDomain::State::assume_eq(const Location v1, const Location v2) {
    const size_t id1 = ensure_location(v1);
    const size_t id2 = ensure_location(v2);
    const size_t rep1 = dsu.find(id1);
    const size_t rep2 = dsu.find(id2);
    const TypeSet ts = class_types[rep1] & class_types[rep2];
    const size_t new_rep = dsu.unite(id1, id2);
    class_types[new_rep] = ts;
    if (ts.is_empty()) {
        return false;
    }
    merge_if_singleton(id1);
    return true;
}

// -- State: mutations (never produce bottom) ---------------------------------

void TypeDomain::State::assign_copy(const Location lhs, const Location rhs) {
    detach(lhs);
    const size_t rhs_id = ensure_location(rhs);
    const size_t lhs_id = *ids.find_id(lhs);
    const TypeSet rhs_ts = class_types[dsu.find(rhs_id)];
    const size_t new_rep = dsu.unite(lhs_id, rhs_id);
    class_types[new_rep] = rhs_ts;
    merge_if_singleton(lhs_id);
}

void TypeDomain::State::assign_typeset(const Location v, const TypeSet ts) {
    assert(!ts.is_empty());
    detach(v);
    const size_t id = *ids.find_id(v);
    class_types[id] = ts;
    merge_if_singleton(id);
}

// -- State: lattice ----------------------------------------------------------

TypeDomain::State TypeDomain::State::join(const State& a, const State& b) {
    // With the singleton-merging invariant, all locations with singleton {te}
    // share the same DSU rep (the sentinel) in each operand. So raw DSU reps
    // partition correctly without a special singleton key.

    // Collect all locations from both operands.
    std::set<Location> all_seen;
    for (const auto& v : a.ids.locations() | std::views::keys) {
        all_seen.insert(v);
    }
    for (const auto& v : b.ids.locations() | std::views::keys) {
        all_seen.insert(v);
    }

    // Compute (rep_left, rep_right) for each location, group by key pair.
    // Locations absent from one side get unique keys (not nullopt) to avoid
    // falsely unifying unrelated locations that happen to share a rep on the
    // other side.
    size_t next_unique_a = a.dsu.size();
    size_t next_unique_b = b.dsu.size();
    std::map<std::pair<size_t, size_t>, std::vector<Location>> key_groups;
    for (const auto& v : all_seen) {
        size_t key_a;
        if (const auto id = a.ids.find_id(v)) {
            key_a = a.dsu.find_const(*id);
        } else {
            key_a = next_unique_a++;
        }
        size_t key_b;
        if (const auto id = b.ids.find_id(v)) {
            key_b = b.dsu.find_const(*id);
        } else {
            key_b = next_unique_b++;
        }
        key_groups[{key_a, key_b}].push_back(v);
    }

    // Build result
    State result;
    for (const auto& members : key_groups | std::views::values) {
        // TypeSet = union of per-location TypeSets from both operands
        TypeSet ts{};
        for (const Location& v : members) {
            ts |= a.get_typeset(v);
            ts |= b.get_typeset(v);
        }

        // Register all members in the result, unified
        std::optional<size_t> first_id;
        for (const Location& v : members) {
            const size_t id = result.ensure_location(v);
            if (first_id) {
                result.dsu.unite(*first_id, id);
            } else {
                first_id = id;
            }
        }
        // Set the TypeSet on the representative (after all unifications).
        if (first_id) {
            result.class_types[result.dsu.find(*first_id)] = ts;
            result.merge_if_singleton(*first_id);
        }
    }

    return result;
}

std::optional<TypeDomain::State> TypeDomain::State::meet(const State& other) const {
    State result = *this;

    // Ensure all other locations exist in result
    for (const auto& v : other.ids.locations() | std::views::keys) {
        result.ensure_location(v);
    }

    // Merge equalities from other
    std::map<size_t, std::vector<Location>> other_classes;
    for (const auto& [v, id] : other.ids.locations()) {
        const size_t rep = other.dsu.find_const(id);
        other_classes[rep].push_back(v);
    }
    for (const auto& members : other_classes | std::views::values) {
        for (size_t i = 1; i < members.size(); i++) {
            if (!result.assume_eq(members[0], members[i])) {
                return std::nullopt;
            }
        }
    }

    // Intersect TypeSets from other
    for (const auto& v : other.ids.locations() | std::views::keys) {
        if (!result.restrict_to(v, other.get_typeset(v))) {
            return std::nullopt;
        }
    }

    return result;
}

bool TypeDomain::State::is_subsumed_by(const State& other) const {
    // Check TypeSet refinement: S[v] in self must be subset of S[v] in other.
    for (const auto& [v, id] : ids.locations()) {
        const size_t rep = dsu.find_const(id);
        const TypeSet ts_self = class_types[rep];
        const TypeSet ts_other = other.get_typeset(v);
        if (!ts_self.is_subset_of(ts_other)) {
            return false;
        }
    }
    for (const auto& [v, id] : other.ids.locations()) {
        if (!ids.contains(v)) {
            const size_t rep = other.dsu.find_const(id);
            if (other.class_types[rep] != TypeSet::all()) {
                return false;
            }
        }
    }

    // Check equality preservation: other's equalities must hold in self.
    std::map<size_t, std::vector<Location>> other_classes;
    for (const auto& [v, id] : other.ids.locations()) {
        const size_t rep = other.dsu.find_const(id);
        other_classes[rep].push_back(v);
    }
    for (const auto& members : other_classes | std::views::values) {
        if (members.size() <= 1) {
            continue;
        }
        const auto id0 = ids.find_id(members[0]);
        if (!id0) {
            // other requires type(members[0]) == type(members[i]), but members[0] is
            // untracked in self and therefore an independent top -- self does not
            // enforce this equality, so it is not subsumed by other.
            return false;
        }
        const size_t rep0 = dsu.find_const(*id0);
        for (size_t i = 1; i < members.size(); i++) {
            const auto id_i = ids.find_id(members[i]);
            if (!id_i) {
                return false;
            }
            if (dsu.find_const(*id_i) != rep0) {
                return false;
            }
        }
    }

    return true;
}

// ============================================================================
// TypeDomain — thin WithBottom wrappers
// ============================================================================

void TypeDomain::set_to_top() { state_ = std::make_unique<State>(); }
void TypeDomain::set_to_bottom() { state_.reset(); }

// -- Lattice -----------------------------------------------------------------

TypeDomain TypeDomain::join(const TypeDomain& other) const {
    if (!state_) {
        return other;
    }
    if (!other.state_) {
        return *this;
    }
    TypeDomain result;
    result.state_ = std::make_unique<State>(State::join(*state_, *other.state_));
    return result;
}

void TypeDomain::operator|=(const TypeDomain& other) {
    if (!other.state_) {
        return;
    }
    if (!state_) {
        *this = other;
        return;
    }
    *this = join(other);
}

TypeDomain TypeDomain::operator|(const TypeDomain& other) const { return join(other); }

std::optional<TypeDomain> TypeDomain::meet(const TypeDomain& other) const {
    if (!state_ || !other.state_) {
        return std::nullopt;
    }
    if (auto result = state_->meet(*other.state_)) {
        TypeDomain td;
        td.state_ = std::make_unique<State>(std::move(*result));
        return td;
    }
    return std::nullopt;
}

bool TypeDomain::operator<=(const TypeDomain& other) const {
    if (!state_) {
        return true;
    }
    if (!other.state_) {
        return false;
    }
    return state_->is_subsumed_by(*other.state_);
}

TypeDomain TypeDomain::narrow(const TypeDomain& other) const {
    if (auto res = meet(other)) {
        return std::move(*res);
    }
    TypeDomain res;
    res.set_to_bottom();
    return res;
}

// -- Assignment --------------------------------------------------------------

void TypeDomain::assign_type(const Location& lhs, const Location& rhs) {
    if (state_ && lhs != rhs) {
        state_->assign_copy(lhs, rhs);
    }
}

void TypeDomain::assign_type(const Location& lhs, const TypeEncoding type) { assign_type(lhs, TypeSet{type}); }

void TypeDomain::assign_type(const Location& lhs, const TypeSet types) {
    if (state_) {
        state_->assign_typeset(lhs, types);
    }
}

// -- Constraint handling -----------------------------------------------------

void TypeDomain::restrict_to(const Location& location, const TypeSet mask) {
    if (state_ && !state_->restrict_to(location, mask)) {
        set_to_bottom();
    }
}

void TypeDomain::assume_eq(const Location& a, const Location& b) {
    if (state_ && !state_->assume_eq(a, b)) {
        set_to_bottom();
    }
}

// -- Havoc -------------------------------------------------------------------

void TypeDomain::havoc_type(const Location& location) {
    if (state_) {
        state_->detach(location);
    }
}

void TypeDomain::rename(const std::vector<std::pair<Location, Location>>& renaming) {
    if (state_) {
        state_->ids.rename(renaming);
    }
}

// -- Query methods -----------------------------------------------------------

std::vector<Location> TypeDomain::locations() const {
    if (!state_) {
        return {};
    }
    std::vector<Location> res;
    res.reserve(state_->ids.locations().size());
    for (const auto& location : state_->ids.locations() | std::views::keys) {
        res.push_back(location);
    }
    return res;
}

std::vector<Location> TypeDomain::locations_with_type(const TypeEncoding type) const {
    std::vector<Location> res = locations();
    std::erase_if(res, [&](const Location& location) { return !may_have_type(location, type); });
    return res;
}

std::vector<Location> TypeDomain::locations_of_same_type(const Location& location) const {
    std::vector<Location> res = locations();
    std::erase_if(res, [&](const Location& other) { return other == location || !same_type(location, other); });
    res.push_back(location);
    return res;
}

TypeSet TypeDomain::types_of(const Location& location) const {
    return state_ ? state_->get_typeset(location) : TypeSet{};
}

std::vector<TypeEncoding> TypeDomain::iterate_types(const Location& location) const {
    const TypeSet ts = types_of(location);
    if (ts.contains(T_UNINIT)) {
        return {T_UNINIT};
    }
    return ts.to_vector();
}

bool TypeDomain::same_type(const Location& a, const Location& b) const {
    return !state_ || state_->same_type(a, b); // Bottom entails everything.
}

// -- Serialization -----------------------------------------------------------

StringInvariant TypeDomain::to_set() const {
    if (!state_) {
        return StringInvariant::bottom();
    }
    return state_->to_set();
}

std::ostream& operator<<(std::ostream& o, const TypeDomain& dom) { return o << dom.to_set(); }

} // namespace prevail
