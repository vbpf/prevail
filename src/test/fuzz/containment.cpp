// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <sstream>
#include <stdexcept>

#include "arith/dsl_syntax.hpp"
#include "crab/type_to_num.hpp"
#include "crab/var_registry.hpp"
#include "string_constraints.hpp"
#include "test/fuzz/containment.hpp"

namespace prevail::fuzz {

/// The value of a field of `value`, or nothing if the field has no meaning for a value of its type.
/// Throws std::logic_error for a field that belongs to no type of the machine.
static std::optional<Number> field_of(const ConcreteState& state, const ConcreteValue& value, const DataKind field) {
    switch (field) {
    case DataKind::svalues: return value.type == T_NUM ? std::optional<Number>{value.position()} : std::nullopt;
    case DataKind::uvalues: return value.type == T_NUM ? std::optional<Number>{value.bits} : std::nullopt;
    case DataKind::ctx_offsets: return value.type == T_CTX ? std::optional<Number>{value.position()} : std::nullopt;
    case DataKind::packet_offsets:
        return value.type == T_PACKET ? std::optional<Number>{value.position()} : std::nullopt;
    case DataKind::shared_offsets:
        return value.type == T_SHARED ? std::optional<Number>{value.position()} : std::nullopt;
    case DataKind::shared_region_sizes:
        return value.type == T_SHARED ? std::optional<Number>{value.region_size} : std::nullopt;
    // The machine has no map that is read-only or write-only.
    case DataKind::shared_accesses: return value.type == T_SHARED ? std::optional<Number>{0} : std::nullopt;
    case DataKind::stack_offsets: return value.type == T_STACK ? std::optional<Number>{value.position()} : std::nullopt;
    // The machine has one frame, that of the program, and r10 is always at its top.
    case DataKind::stack_frame_tops:
        return value.type == T_STACK ? std::optional<Number>{state.registers.at(R10_STACK_POINTER).position()}
                                     : std::nullopt;
    case DataKind::stack_numeric_sizes:
        return value.type == T_STACK ? std::optional<Number>{state.numeric_bytes_from(value.position())} : std::nullopt;
    // Were a field of a pointer left out of the states that describe() makes, the checks would refuse most accesses,
    // and the fuzzer would silently test less than it seems to.
    default: throw std::logic_error("the concrete machine gives no value to the field " + name_of(field));
    }
}

EbpfDomain describe(const ConcreteState& state, const AnalysisContext& context) {
    using namespace dsl_syntax;
    ParsedConstraints constraints;
    const auto describe_location = [&](const Location& location, const ConcreteValue& value) {
        constraints.type_restrictions.push_back({location, TypeSet{value.type}});
        for (const DataKind field : type_to_kinds.at(value.type)) {
            if (const auto n = field_of(state, value, field)) {
                constraints.value_csts.push_back(location[field] == *n);
            }
        }
        if (TS_REFERENCE.contains(value.type)) {
            constraints.targets.push_back({location, value.type, {static_cast<int32_t>(value.position())}});
        }
    };
    for (size_t i = 0; i < state.registers.size(); i++) {
        if (state.registers[i].type != T_UNINIT) {
            describe_location(Reg{static_cast<uint8_t>(i)}, state.registers[i]);
        }
    }
    constraints.value_csts.push_back(variable_registry.packet_size() == Number{state.packet_size});
    constraints.value_csts.push_back(variable_registry.meta_offset() == Number{state.meta_offset});
    constraints.value_csts.push_back(variable_registry.data_meta_offset() == Number{state.data_meta_offset});
    for (auto it = state.stack.begin(); it != state.stack.end();) {
        const int64_t offset = it->first;
        const int64_t numbers = state.numeric_bytes_from(offset);
        if (numbers > 0) {
            constraints.numeric_ranges.push_back(Interval{offset, offset + numbers - 1});
        }
        it = state.stack.upper_bound(offset + std::max<int64_t>(numbers, 1) - 1);
    }
    for (const auto& [offset, byte] : state.stack) {
        if (offset % 8 == 0) {
            if (const auto value = state.cell(offset, 8); value && value->type != T_UNINIT) {
                describe_location(Location::cell(static_cast<uint64_t>(offset), 8), *value);
            }
        }
    }
    return EbpfDomain::from_constraints(constraints, context);
}

/// The state prints a lower bound of these as if it were their value (see is_min_only).
static bool has_no_upper_bound(const std::string& name) {
    return name == "packet_size" || name.ends_with(".stack_numeric_size") || name.ends_with(".shared_region_size");
}

/// Splits `s` at the first `separator`.
static std::optional<std::pair<std::string, std::string>> split(const std::string& s, const std::string& separator) {
    const size_t at = s.find(separator);
    if (at == std::string::npos) {
        return {};
    }
    return std::pair{s.substr(0, at), s.substr(at + separator.size())};
}

static bool is_number(const std::string& s) { return !s.empty() && s.find_first_not_of("-0123456789") == s.npos; }

size_t PrintedState::variable(const std::string& name) {
    const auto [it, is_new] = index.emplace(name, variables.size());
    if (is_new) {
        variables.push_back(name);
    }
    return it->second;
}

void PrintedState::read(const std::string& constraint, std::vector<Difference>& differences) {
    constexpr size_t zero = 0;
    const std::string type_suffix = ".type";
    if (const auto alternatives = split(constraint, ".type in {")) { // r1.type in {ctx, stack}
        std::set<std::string> names;
        std::stringstream list{alternatives->second.substr(0, alternatives->second.size() - 1)};
        for (std::string name; std::getline(list >> std::ws, name, ',');) {
            names.insert(name);
        }
        types.emplace_back(alternatives->first, std::move(names));
    } else if (const auto type = split(constraint, ".type=")) {
        if (type->second.ends_with(type_suffix)) { // r1.type=r2.type
            same_types.emplace_back(type->first, type->second.substr(0, type->second.size() - type_suffix.size()));
        } else { // r1.type=number
            types.emplace_back(type->first, std::set{type->second});
        }
    } else if (const auto set = split(constraint, ".map_fd in {")) { // r1.map_fd in {1, 3}
        std::set<int64_t> fds;
        std::stringstream list{set->second.substr(0, set->second.size() - 1)};
        for (std::string fd; std::getline(list, fd, ',');) {
            fds.insert(std::stoll(fd));
        }
        maps.emplace_back(set->first, std::move(fds));
    } else if (const auto fd = split(constraint, ".map_fd=")) { // r1.map_fd=1
        maps.emplace_back(fd->first, std::set<int64_t>{std::stoll(fd->second)});
    } else if (const auto bound = split(constraint, "<=")) { // x-y<=1
        const auto difference = split(bound->first, "-");
        if (!difference || !is_number(bound->second)) {
            throw std::invalid_argument("cannot read the constraint " + constraint);
        }
        const size_t from = variable(difference->first);
        const size_t to = variable(difference->second);
        differences.push_back({from, to, Number{bound->second}});
    } else if (const auto value = split(constraint, "=")) {
        const size_t left = variable(value->first);
        std::string lower;
        std::string upper;
        if (value->second.starts_with("[")) { // x=[1, 2]
            std::tie(lower, upper) = split(value->second.substr(1, value->second.size() - 2), ", ").value();
        } else if (is_number(value->second)) { // x=1
            lower = upper = value->second;
        } else { // x=y, x=y+1
            const auto sum = split(value->second, "+");
            const size_t right = variable(sum ? sum->first : value->second);
            const Number distance = sum ? Number{sum->second} : Number{0};
            differences.push_back({left, right, distance});
            differences.push_back({right, left, -distance});
            return;
        }
        if (is_number(lower)) {
            differences.push_back({zero, left, -Number{lower}});
        }
        if (is_number(upper) && !has_no_upper_bound(value->first)) {
            differences.push_back({left, zero, Number{upper}});
        }
    } else {
        throw std::invalid_argument("cannot read the constraint " + constraint);
    }
}

void PrintedState::close(const std::vector<Difference>& differences) {
    const size_t n = variables.size();
    bounds.assign(n * n, std::nullopt);
    const auto tighten = [&](const size_t from, const size_t to, const Number& weight) {
        auto& bound = bounds[from * n + to];
        if (!bound || weight < *bound) {
            bound = weight;
        }
    };
    for (size_t i = 0; i < n; i++) {
        tighten(i, i, Number{0});
    }
    for (const auto& [from, to, weight] : differences) {
        tighten(from, to, weight);
    }
    for (size_t k = 0; k < n; k++) {
        for (size_t i = 0; i < n; i++) {
            // A copy, since the row may change below.
            if (const std::optional<Number> to_k = bounds[i * n + k]) {
                for (size_t j = 0; j < n; j++) {
                    if (const auto& from_k = bounds[k * n + j]) {
                        tighten(i, j, *to_k + *from_k);
                    }
                }
            }
        }
    }
}

PrintedState::PrintedState(const EbpfDomain& state) {
    if (state.is_bottom()) {
        bottom = true;
        return;
    }
    std::vector<Difference> differences;
    // Not a temporary in the loop: only C++23 keeps it alive there, and not all compilers do it yet.
    const StringInvariant invariant = state.to_set();
    for (const std::string& constraint : invariant.value()) {
        read(constraint, differences);
    }
    close(differences);
}

/// The first and the last byte of `s[1...8]` or `s[1]`, or nothing for a register.
static std::optional<std::pair<int64_t, int64_t>> stack_range(const std::string& location) {
    if (!location.starts_with("s[")) {
        return {};
    }
    const std::string range = location.substr(2, location.size() - 3);
    const auto ends = split(range, "...");
    return ends ? std::pair{std::stoll(ends->first), std::stoll(ends->second)}
                : std::pair{std::stoll(range), std::stoll(range)};
}

/// What `run` has at a location. A cell that holds neither a number nor a whole pointer has a value without a type.
static ConcreteValue value_at(const ConcreteState& run, const std::string& location) {
    if (const auto range = stack_range(location)) {
        return run.cell(range->first, static_cast<int>(range->second - range->first + 1)).value_or(ConcreteValue{});
    }
    return run.registers.at(std::stoul(location.substr(1)));
}

static std::string type_name(const ConcreteValue& value) {
    std::stringstream ss;
    ss << value.type;
    return ss.str();
}

/// The value of a numeric variable in `run`, or nothing if it has no meaning there.
static std::optional<Number> value_of(const ConcreteState& run, const std::string& variable) {
    if (variable == "0") {
        return Number{0};
    }
    if (variable == "packet_size") {
        return Number{run.packet_size};
    }
    if (variable == "meta_offset") {
        return Number{run.meta_offset};
    }
    if (variable == "data_meta_offset") {
        return Number{run.data_meta_offset};
    }
    const size_t dot = variable.rfind('.');
    return field_of(run, value_at(run, variable.substr(0, dot)), regkind(variable.substr(dot + 1)));
}

std::optional<std::string> PrintedState::untrue_of(const ConcreteState& run) const {
    if (bottom) {
        return "that there is no run";
    }
    for (const auto& [location, names] : types) {
        const auto range = stack_range(location);
        if (range && names == std::set<std::string>{"number"}) {
            // This may be a range of any length.
            if (run.numeric_bytes_from(range->first) <= range->second - range->first) {
                return location + ".type=number";
            }
        } else if (!names.contains(type_name(value_at(run, location)))) {
            return "the type of " + location;
        }
    }
    for (const auto& [a, b] : same_types) {
        if (value_at(run, a).type != value_at(run, b).type) {
            return a + ".type=" + b + ".type";
        }
    }
    for (const auto& [location, fds] : maps) {
        const ConcreteValue value = value_at(run, location);
        if (value.type == T_MAP && !fds.contains(value.position())) {
            return "the map at " + location;
        }
    }
    // A variable without a meaning in the run may have any value: the state contains the run if there are values for
    // all of them with which every constraint holds. That is so if the constraints agree with each other, and every
    // bound that follows from them on the difference of two variables that do have a meaning is true.
    const size_t n = variables.size();
    std::vector<std::optional<Number>> values;
    for (const std::string& variable : variables) {
        values.push_back(value_of(run, variable));
    }
    for (size_t i = 0; i < n; i++) {
        if (*bounds[i * n + i] < Number{0}) {
            return "a contradiction about " + variables[i];
        }
        for (size_t j = 0; j < n; j++) {
            const auto& bound = bounds[i * n + j];
            if (bound && values[i] && values[j] && *values[i] - *values[j] > *bound) {
                std::stringstream ss;
                ss << variables[i] << "-" << variables[j] << "<=" << *bound << ", but they are " << *values[i]
                   << " and " << *values[j];
                return ss.str();
            }
        }
    }
    return {};
}

} // namespace prevail::fuzz
