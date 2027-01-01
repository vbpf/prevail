// Copyright (c) Prevail Verifier contributors.
// SPDX-License-Identifier: MIT
#include <algorithm>
#include <cassert>
#include <iterator>
#include <sstream>

#include "crab/target_domain.hpp"

namespace prevail {

const TargetDomain::Targets* TargetDomain::find(const Location& location, const TypeEncoding type) const {
    const auto it = targets_.find({location, type});
    return it == targets_.end() ? nullptr : &it->second;
}

void TargetDomain::set(const Location& location, const TypeEncoding type, Targets targets) {
    assert(TS_REFERENCE.contains(type));
    assert(!targets.empty());
    std::ranges::sort(targets);
    const auto duplicates = std::ranges::unique(targets);
    targets.erase(duplicates.begin(), duplicates.end());
    if (targets.size() > MAX_TARGETS) {
        targets_.erase({location, type});
    } else {
        targets_.insert_or_assign({location, type}, std::move(targets));
    }
}

void TargetDomain::forget(const Location& location, const TypeSet types) {
    for (const TypeEncoding type : (types & TS_REFERENCE).to_vector()) {
        targets_.erase({location, type});
    }
}

void TargetDomain::copy(const Location& lhs, const Location& rhs) {
    for (const TypeEncoding type : TS_REFERENCE.to_vector()) {
        assert(!find(lhs, type));
        if (const Targets* targets = find(rhs, type)) {
            targets_.emplace(Reference{lhs, type}, *targets);
        }
    }
}

void TargetDomain::rename(const std::vector<std::pair<Location, Location>>& renaming) {
    for (const auto& [from, to] : renaming) {
        for (const TypeEncoding type : TS_REFERENCE.to_vector()) {
            if (auto node = targets_.extract({from, type})) {
                node.key().first = to;
                [[maybe_unused]]
                const auto inserted = targets_.insert(std::move(node));
                assert(inserted.inserted);
            }
        }
    }
}

TargetDomain TargetDomain::join(const TypeDomain& types, const TargetDomain& other,
                                const TypeDomain& other_types) const {
    TargetDomain res;
    for (const auto& [reference, targets] : targets_) {
        const auto& [location, type] = reference;
        if (const Targets* other_targets = other.find(location, type)) {
            Targets all;
            std::ranges::set_union(targets, *other_targets, std::back_inserter(all));
            res.set(location, type, std::move(all));
        } else if (!other_types.may_have_type(location, type)) {
            res.targets_.emplace(reference, targets);
        }
    }
    for (const auto& [reference, targets] : other.targets_) {
        const auto& [location, type] = reference;
        if (!types.may_have_type(location, type)) {
            res.targets_.emplace(reference, targets);
        }
    }
    return res;
}

TargetDomain TargetDomain::meet(const TargetDomain& other, std::vector<Reference>& refuted) const {
    TargetDomain res = *this;
    for (const auto& [reference, other_targets] : other.targets_) {
        const auto [it, inserted] = res.targets_.emplace(reference, other_targets);
        if (inserted) {
            continue;
        }
        Targets common;
        std::ranges::set_intersection(it->second, other_targets, std::back_inserter(common));
        if (common.empty()) {
            refuted.push_back(reference);
            res.targets_.erase(it);
        } else {
            it->second = std::move(common);
        }
    }
    return res;
}

bool TargetDomain::is_included_in(const TypeDomain& types, const TargetDomain& other) const {
    return std::ranges::all_of(other.targets_, [&](const auto& entry) {
        const auto& [location, type] = entry.first;
        if (!types.may_have_type(location, type)) {
            return true;
        }
        const Targets* targets = find(location, type);
        return targets && std::ranges::includes(entry.second, *targets);
    });
}

StringInvariant TargetDomain::to_set() const {
    std::set<std::string> res;
    for (const auto& [reference, targets] : targets_) {
        std::stringstream ss;
        ss << reference.first << "." << reference.second;
        if (targets.size() == 1) {
            ss << "=" << targets.front();
        } else {
            const char* separator = " in {";
            for (const int32_t target : targets) {
                ss << separator << target;
                separator = ", ";
            }
            ss << "}";
        }
        res.insert(ss.str());
    }
    return StringInvariant{std::move(res)};
}

} // namespace prevail
